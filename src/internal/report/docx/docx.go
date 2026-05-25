// Package docx implements a stdlib-only DOCX renderer for ScanReport.
//
// The output is a valid Office Open XML (ECMA-376) WordprocessingML
// document packaged as a ZIP container. It opens in Microsoft Word and
// LibreOffice without warnings.
//
// Design notes:
//   - Only archive/zip and encoding/xml are used; no third-party DOCX
//     library is pulled in.
//   - The static parts (Content_Types, rels, styles) live in
//     template.go; word/document.xml is built dynamically here.
//   - Output is deterministic for a given report: zip entries are
//     written in a fixed order, ecosystems are sorted, and all
//     timestamps are zeroed (archive/zip's ModTime is left at its zero
//     value).
//   - All visible labels go through the injected i18n.Translator so the
//     renderer is locale-aware; CJK locales (ja, …) get an East-Asian
//     font hint on every run via rFontsTag in template.go.
package docx

import (
	"archive/zip"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/vocweb/libscan-cli/src/internal/i18n"
	"github.com/vocweb/libscan-cli/src/internal/report"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// init registers the DOCX factory so the orchestrator can dispatch by
// format name without importing this package directly.
func init() {
	report.RegisterFactory("docx", func(t *i18n.Translator) report.Renderer {
		return New(t)
	})
}

// renderer is the concrete implementation; exported only via New.
type renderer struct {
	t        *i18n.Translator
	lang     string
	runRFont string // pre-built <w:rFonts .../> tag for run-level rPr
}

// New returns a DOCX Renderer bound to the given translator. A nil
// translator falls back to an English-only translator so the legacy
// no-arg call sites (and tests that have not been i18n-converted yet)
// keep working.
func New(t *i18n.Translator) report.Renderer {
	if t == nil {
		t, _ = i18n.Load("en")
	}
	return &renderer{
		t:        t,
		lang:     t.Lang(),
		runRFont: rFontsTag(t.Lang()),
	}
}

// Ext implements report.Renderer.
func (*renderer) Ext() string { return "docx" }

// severityShading maps each severity bucket to a hex RGB fill color
// applied to the SEV cell. Picked for contrast on a white page; the
// empty string means "no shading".
func severityShading(s types.Severity) string {
	switch s {
	case types.SeverityCritical:
		return "FF0000"
	case types.SeverityHigh:
		return "FF8C00"
	case types.SeverityMedium:
		return "FFD700"
	case types.SeverityLow:
		return "C0C0C0"
	default:
		return ""
	}
}

// verdictShading maps a Verdict.Decision to a hex RGB fill color used
// on the cover-page verdict cell. Unknown / empty decision → no fill.
// The decision string is matched in its canonical English form
// ("BLOCK"/"REVIEW"/"SAFE"/"PASS") because the Verdict struct stores
// the raw decision; localisation happens at render time via
// report.VerdictLabel for the visible cell text.
func verdictShading(decision string) string {
	switch strings.ToUpper(decision) {
	case "BLOCK":
		return "FF0000"
	case "REVIEW":
		return "FFA500"
	case "SAFE", "PASS":
		return "008000"
	default:
		return ""
	}
}

// kevShading is the fill applied to a KEV-listed cell in the detail
// table, so a reader scanning the right edge sees CISA-known-exploited
// items at a glance.
const kevShading = "FFFF00"

// severityRank gives lower numbers to higher severities so default
// ascending sort puts CRITICAL first.
func severityRank(s types.Severity) int {
	switch s {
	case types.SeverityCritical:
		return 0
	case types.SeverityHigh:
		return 1
	case types.SeverityMedium:
		return 2
	case types.SeverityLow:
		return 3
	case types.SeverityUnknown:
		return 4
	default:
		return 5
	}
}

// Render implements report.Renderer.
//
// It writes a complete .docx zip stream to w. The zip is closed before
// Render returns, so callers can treat the bytes as a finished archive.
func (r *renderer) Render(w io.Writer, rep types.ScanReport) error {
	zw := zip.NewWriter(w)

	// Order matters only for deterministic byte output, not for
	// validity. Use the canonical order from docPartNames.
	body, err := r.buildDocumentXML(rep)
	if err != nil {
		return fmt.Errorf("report/docx: build document.xml: %w", err)
	}
	parts := map[string]string{
		"[Content_Types].xml":          contentTypesXML,
		"_rels/.rels":                  packageRelsXML,
		"word/_rels/document.xml.rels": documentRelsXML,
		"word/styles.xml":              buildStylesXML(r.lang),
		"word/document.xml":            body,
	}
	for _, name := range docPartNames {
		f, err := zw.Create(name)
		if err != nil {
			return fmt.Errorf("report/docx: zip create %q: %w", name, err)
		}
		if _, err := io.WriteString(f, parts[name]); err != nil {
			return fmt.Errorf("report/docx: zip write %q: %w", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return fmt.Errorf("report/docx: zip close: %w", err)
	}
	return nil
}

// runRPrXML returns the inner contents of a <w:rPr> block applied to
// every styled run we emit. For CJK locales this carries the East-Asian
// font hint; for Latin-only locales it carries the Latin family only.
// The empty string is returned when no font hint is needed (currently
// never — we always include the Latin family for visual consistency).
func (r *renderer) runRPrXML(extra string) string {
	// extra is additional rPr children (e.g. "<w:b/>") that the caller
	// wants to combine with the font hint.
	return r.runRFont + extra
}

// buildDocumentXML constructs the body of word/document.xml for the
// given report. It uses a strings.Builder rather than encoding/xml
// marshaling because the WordprocessingML schema requires a specific
// element ordering and namespace prefix style that's awkward to express
// with struct tags; manual emission with explicit escaping is simpler
// and easier to audit.
func (r *renderer) buildDocumentXML(rep types.ScanReport) (string, error) {
	t := r.t
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n")
	b.WriteString(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">` + "\n")
	b.WriteString(`<w:body>` + "\n")

	// --- Title -------------------------------------------------------
	r.writeStyledParagraph(&b, "Title", t.T("report.title"))

	// --- Summary lines ----------------------------------------------
	r.writeParagraph(&b, fmt.Sprintf("%s %s", t.T("report.scan_path"), rep.ScanPath))
	r.writeParagraph(&b, fmt.Sprintf("%s %s", t.T("report.generated"),
		rep.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z")))
	r.writeParagraph(&b, fmt.Sprintf(
		"%s (%s=%d %s=%d %s=%d %s=%d %s=%d)",
		t.T("report.totals", rep.Summary.TotalPackages, rep.Summary.TotalVulnerabilities),
		report.SeverityLabel(t, types.SeverityCritical), rep.Summary.BySeverity[types.SeverityCritical],
		report.SeverityLabel(t, types.SeverityHigh), rep.Summary.BySeverity[types.SeverityHigh],
		report.SeverityLabel(t, types.SeverityMedium), rep.Summary.BySeverity[types.SeverityMedium],
		report.SeverityLabel(t, types.SeverityLow), rep.Summary.BySeverity[types.SeverityLow],
		report.SeverityLabel(t, types.SeverityUnknown), rep.Summary.BySeverity[types.SeverityUnknown],
	))
	r.writeParagraph(&b, fmt.Sprintf("%s %d", t.T("report.upgrades_available"), rep.Summary.UpgradesAvailable))
	r.writeParagraph(&b, fmt.Sprintf("%s %d", t.T("report.eol_runtimes"), rep.Summary.EOLRuntimes))
	// EOL breakdown summary line. Renderers cannot read cfg.EOLWarnMonths
	// directly (no plumbing through ScanReport), so we infer whether the
	// warn window was active from the bucket counts: any EOLWarnSoon or
	// EOLSupported row implies a >0 warn window was in effect. The
	// displayed month figure is the package default; T009 may extend
	// ScanReport.Summary with the exact value if exact reproduction is
	// required for golden e2e fixtures.
	r.writeParagraph(&b, r.eolBreakdownLine(rep.Summary))

	// Cover verdict card: row 1 = shaded verdict decision, row 2 = KPI
	// counts (BLOCK / REVIEW / SAFE). Replaces the old severity-bucket
	// scorecard so a PM sees the actionable call first.
	r.writeVerdictCard(&b, rep.Verdict)
	// Verdict rationale as a bold paragraph immediately under the card.
	if reason := strings.TrimSpace(rep.Verdict.Reason); reason != "" {
		r.writeBoldParagraph(&b, reason)
	}
	// Severity legend so the shading used in the detail tables is
	// self-documenting on paper / black-and-white printers (where text
	// still survives but shading might be muted).
	r.writeSeverityLegend(&b)

	// Warnings block: one italic paragraph per warning, rendered before
	// the first section so non-fatal degradations are visible up front.
	// Skip entirely (no empty paragraph) when there are no warnings —
	// preserves the v0.1 cover layout for clean scans.
	if len(rep.Warnings) > 0 {
		r.writeStyledParagraph(&b, "Heading2", t.T("notes.warnings_heading"))
		for _, w := range rep.Warnings {
			r.writeItalicParagraph(&b, w)
		}
	}

	// --- Per-lockfile sections, sorted for determinism. -------------
	groups := report.GroupByLockFile(rep)
	if len(groups) == 0 {
		r.writeParagraph(&b, t.T("report.no_packages_found"))
	}
	for _, g := range groups {
		r.writeStyledParagraph(&b, "Heading1", g.Label)
		results := append([]types.EnrichedResult(nil), g.Results...)
		// Primary sort: EOL UrgencyRank descending (Expired=3 first), so
		// the most-urgent end-of-life runtimes float to the top of every
		// section. Secondary: severity rank ascending (CRITICAL first).
		// Tertiary: package name ascending. Stable so the underlying
		// iteration order of equal-urgency, equal-severity rows is
		// preserved.
		sort.SliceStable(results, func(i, j int) bool {
			ui, uj := results[i].UrgencyRank, results[j].UrgencyRank
			if ui != uj {
				return ui > uj
			}
			si := severityRank(results[i].MaxSeverity)
			sj := severityRank(results[j].MaxSeverity)
			if si != sj {
				return si < sj
			}
			return results[i].Package.Name < results[j].Package.Name
		})
		r.writeResultsTable(&b, results)
	}

	// Glossary section — explains the SEV/CVES/EOL/EPSS/KEV/DEP abbreviations
	// at the end so PMs / devs unfamiliar with the jargon still get a key.
	r.writeGlossarySection(&b)

	// sectPr keeps Word happy about page geometry; even though the
	// schema technically permits omitting it, real-world Word adds a
	// validation warning when it's missing.
	b.WriteString(`<w:sectPr><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720" w:gutter="0"/></w:sectPr>` + "\n")
	b.WriteString(`</w:body>` + "\n")
	b.WriteString(`</w:document>` + "\n")
	return b.String(), nil
}

// writeParagraph emits a default-styled paragraph with the given text.
func (r *renderer) writeParagraph(b *strings.Builder, text string) {
	b.WriteString(`<w:p><w:r><w:rPr>`)
	b.WriteString(r.runRFont)
	b.WriteString(`</w:rPr><w:t xml:space="preserve">`)
	b.WriteString(escapeXML(text))
	b.WriteString(`</w:t></w:r></w:p>` + "\n")
}

// writeStyledParagraph emits a paragraph with an explicit <w:pStyle>.
func (r *renderer) writeStyledParagraph(b *strings.Builder, style, text string) {
	b.WriteString(`<w:p><w:pPr><w:pStyle w:val="`)
	b.WriteString(escapeXMLAttr(style))
	b.WriteString(`"/></w:pPr><w:r><w:rPr>`)
	b.WriteString(r.runRFont)
	b.WriteString(`</w:rPr><w:t xml:space="preserve">`)
	b.WriteString(escapeXML(text))
	b.WriteString(`</w:t></w:r></w:p>` + "\n")
}

// columnWidthsDXA is the per-column width in twentieths of a point
// (the OOXML "dxa" unit). The sum targets the printable area of a US
// Letter page with 1-inch margins (12240 - 2*1440 = 9360). The Cycle /
// Latest column adds an extra 1100 dxa; Word/LibreOffice scale
// gracefully when the row total exceeds the page width.
//
// Order: NAME CURRENT LATEST SEV/CVES EOL/CYCLE FIX/RISK EPSS KEV DEP.
// Merged columns (idx 3, 4, 5) carry two values stacked on separate
// visual lines via <w:br/>; their widths are sized for the wider of the
// two labels.
var columnWidthsDXA = []int{
	2200, 800, 800, 1100,
	1300, 1360, 600, 500, 900,
}

// tableHeaderKeys is the i18n key order matching columnWidthsDXA.
// Keeping these as keys (not pre-translated strings) lets the renderer
// resolve them against the per-instance translator at render time.
var tableHeaderKeys = []string{
	"table.col.name", "table.col.current", "table.col.latest", "table.col.sevCves",
	"table.col.eolCycle", "table.col.fixRisk", "table.col.epss", "table.col.kev",
	"table.col.dep",
}

// tableHeaders returns the column labels resolved against the active
// translator. Kept as a method so tests still get a deterministic
// header count via len(tableHeaderKeys).
func (r *renderer) tableHeaders() []string {
	out := make([]string, len(tableHeaderKeys))
	for i, k := range tableHeaderKeys {
		out[i] = r.t.T(k)
	}
	return out
}

// zebraShade is the alternating row fill applied to odd-indexed rows
// (0-based after the header) for at-a-glance row tracking.
const zebraShade = "F2F2F2"

// severityBuckets is the canonical order used by both the cover summary
// card and the legend block. Listed highest-severity first so visual
// importance maps to position. The label is resolved at render time
// through report.SeverityLabel so the legend localises too.
var severityBuckets = []types.Severity{
	types.SeverityCritical,
	types.SeverityHigh,
	types.SeverityMedium,
	types.SeverityLow,
	types.SeverityUnknown,
}

// writeVerdictCard emits a two-row, single-column-wide cover table:
//   - Row 1: the verdict decision string (translated), shaded by
//     verdictShading and rendered bold.
//   - Row 2: the KPI line "BLOCK: N | REVIEW: M | SAFE: K" using the
//     counts from the Verdict struct, formatted through verdict.kpi.
//
// The shaded row uses the full printable width so the verdict reads
// like a banner; the KPI row beneath keeps it scannable.
func (r *renderer) writeVerdictCard(b *strings.Builder, v types.Verdict) {
	const fullW = 9360
	decisionUpper := strings.ToUpper(strings.TrimSpace(v.Decision))
	if decisionUpper == "" {
		decisionUpper = "UNKNOWN"
	}
	label := report.VerdictLabel(r.t, decisionUpper)
	b.WriteString(`<w:tbl>` + "\n")
	b.WriteString(tablePropsXML(true))
	b.WriteString(`<w:tblGrid>`)
	fmt.Fprintf(b, `<w:gridCol w:w="%d"/>`, fullW)
	b.WriteString(`</w:tblGrid>` + "\n")

	// Row 1: verdict-shaded decision.
	b.WriteString(`<w:tr>`)
	r.writeFixedCell(b, label, verdictShading(decisionUpper), true, fullW)
	b.WriteString(`</w:tr>` + "\n")

	// Row 2: KPI counts, formatted through the locale's "verdict.kpi"
	// pattern so translated reports keep the same headline layout.
	kpi := r.t.T("verdict.kpi", v.BlockCount, v.ReviewCount, v.SafeCount)
	b.WriteString(`<w:tr>`)
	r.writeFixedCell(b, kpi, "", true, fullW)
	b.WriteString(`</w:tr>` + "\n")
	b.WriteString(`</w:tbl>` + "\n")
	r.writeParagraph(b, "") // breathing room before next block
}

// writeBoldParagraph emits a single paragraph with bold run-properties,
// used for the verdict reason line under the cover card.
func (r *renderer) writeBoldParagraph(b *strings.Builder, text string) {
	b.WriteString(`<w:p><w:r><w:rPr>`)
	b.WriteString(r.runRPrXML(`<w:b/>`))
	b.WriteString(`</w:rPr><w:t xml:space="preserve">`)
	b.WriteString(escapeXML(text))
	b.WriteString(`</w:t></w:r></w:p>` + "\n")
}

// writeItalicParagraph emits a single paragraph with italic run-properties.
// Used for the Warnings block so degradations read as side notes, not
// section headings.
func (r *renderer) writeItalicParagraph(b *strings.Builder, text string) {
	b.WriteString(`<w:p><w:r><w:rPr>`)
	b.WriteString(r.runRPrXML(`<w:i/>`))
	b.WriteString(`</w:rPr><w:t xml:space="preserve">`)
	b.WriteString(escapeXML(text))
	b.WriteString(`</w:t></w:r></w:p>` + "\n")
}

// writeSeverityLegend emits a one-row table that pairs each severity
// label with a shaded swatch, so readers can map shading → severity
// without scanning the detail tables.
func (r *renderer) writeSeverityLegend(b *strings.Builder) {
	b.WriteString(`<w:tbl>` + "\n")
	b.WriteString(tablePropsXML(false))
	cellW := 9360 / (2 * len(severityBuckets))
	b.WriteString(`<w:tblGrid>`)
	for range severityBuckets {
		fmt.Fprintf(b, `<w:gridCol w:w="%d"/>`, cellW)
		fmt.Fprintf(b, `<w:gridCol w:w="%d"/>`, cellW)
	}
	b.WriteString(`</w:tblGrid>` + "\n")
	b.WriteString(`<w:tr>`)
	for _, sev := range severityBuckets {
		// Swatch cell: shaded only, no text.
		r.writeFixedCell(b, "", severityShading(sev), false, cellW)
		// Label cell.
		r.writeFixedCell(b, report.SeverityLabel(r.t, sev), "", false, cellW)
	}
	b.WriteString(`</w:tr>` + "\n")
	b.WriteString(`</w:tbl>` + "\n")
	r.writeParagraph(b, "")
}

// tablePropsXML returns the <w:tblPr> block. When borders is true the
// table is drawn with single-pixel grid lines; legend / summary cards
// look cleaner without internal lines.
func tablePropsXML(borders bool) string {
	if !borders {
		return `<w:tblPr><w:tblW w:w="5000" w:type="pct"/></w:tblPr>` + "\n"
	}
	return `<w:tblPr>` +
		`<w:tblW w:w="5000" w:type="pct"/>` +
		`<w:tblBorders>` +
		`<w:top w:val="single" w:sz="4" w:color="auto"/>` +
		`<w:left w:val="single" w:sz="4" w:color="auto"/>` +
		`<w:bottom w:val="single" w:sz="4" w:color="auto"/>` +
		`<w:right w:val="single" w:sz="4" w:color="auto"/>` +
		`<w:insideH w:val="single" w:sz="4" w:color="auto"/>` +
		`<w:insideV w:val="single" w:sz="4" w:color="auto"/>` +
		`</w:tblBorders>` +
		`</w:tblPr>` + "\n"
}

// writeFixedCell emits one <w:tc> with an explicit dxa width hint so cards
// and the legend keep proportional column geometry across viewers. The
// run inside the cell always carries the renderer's font hint so CJK
// runs in cell text get the East-Asian fallback.
func (r *renderer) writeFixedCell(b *strings.Builder, text, fill string, bold bool, widthDXA int) {
	b.WriteString(`<w:tc>`)
	b.WriteString(`<w:tcPr>`)
	fmt.Fprintf(b, `<w:tcW w:w="%d" w:type="dxa"/>`, widthDXA)
	if fill != "" {
		b.WriteString(`<w:shd w:val="clear" w:color="auto" w:fill="`)
		b.WriteString(escapeXMLAttr(fill))
		b.WriteString(`"/>`)
	}
	b.WriteString(`</w:tcPr>`)
	b.WriteString(`<w:p><w:r>`)
	b.WriteString(`<w:rPr>`)
	if bold {
		b.WriteString(r.runRPrXML(`<w:b/>`))
	} else {
		b.WriteString(r.runRFont)
	}
	b.WriteString(`</w:rPr>`)
	// Split on '\n' so merged cells (SEV/CVES, EOL/Cycle, FIX/RISK) can
	// stack their two values on separate visual lines via <w:br/>.
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if i > 0 {
			b.WriteString(`<w:br/>`)
		}
		b.WriteString(`<w:t xml:space="preserve">`)
		b.WriteString(escapeXML(line))
		b.WriteString(`</w:t>`)
	}
	b.WriteString(`</w:r></w:p>`)
	b.WriteString(`</w:tc>`)
}

// defaultEOLWarnMonthsDisplay mirrors config.DefaultEOLWarnMonths. The
// renderer has no plumbing to read the actual cfg value, so the
// summary line uses this default whenever the warn window appears to
// have been active. This keeps the package layering flat (renderers
// do not import config) at the cost of a small drift if the user
// overrides eol_warn_months in INI; T009 may extend ScanReport.Summary
// with the precise value if exact reproduction matters for goldens.
const defaultEOLWarnMonthsDisplay = 6

// eolBreakdownLine builds the localised summary string. The warn window
// is inferred to be "active" when any EOLWarnSoon or EOLSupported row
// exists (those buckets are empty when warnMonths<=0). Total counts
// only end-of-life-relevant rows: expired + warn (excludes Supported,
// matches the "runtimes you must act on" framing of T005 step 4).
func (r *renderer) eolBreakdownLine(s types.Summary) string {
	total := s.EOLExpired + s.EOLWarnSoon
	warnActive := s.EOLWarnSoon > 0 || s.EOLSupported > 0
	if warnActive {
		return r.t.T(
			"summary.eolBreakdown.full",
			total, s.EOLExpired, s.EOLWarnSoon,
			defaultEOLWarnMonthsDisplay, s.EOLUnknown,
		)
	}
	return r.t.T(
		"summary.eolBreakdown.noWarn",
		total, s.EOLExpired, s.EOLUnknown,
	)
}

// writeResultsTable writes a <w:tbl> with a header row plus one row
// per EnrichedResult. The SEV cell is shaded by severity. The header
// row is marked <w:tblHeader/> so Word/LibreOffice repeats it at the
// top of every page when the table spans page breaks. Data rows
// alternate zebra shading for at-a-glance row tracking.
func (r *renderer) writeResultsTable(b *strings.Builder, results []types.EnrichedResult) {
	headers := r.tableHeaders()
	b.WriteString(`<w:tbl>` + "\n")
	b.WriteString(tablePropsXML(true))

	// Explicit grid so columns keep proportions regardless of how the
	// consumer renders auto-fit.
	b.WriteString(`<w:tblGrid>`)
	for _, w := range columnWidthsDXA {
		fmt.Fprintf(b, `<w:gridCol w:w="%d"/>`, w)
	}
	b.WriteString(`</w:tblGrid>` + "\n")

	// Header row: bold, shaded, and marked to repeat across pages.
	b.WriteString(`<w:tr><w:trPr><w:tblHeader/></w:trPr>`)
	for i, h := range headers {
		r.writeFixedCell(b, h, "DDDDDD", true, columnWidthsDXA[i])
	}
	b.WriteString(`</w:tr>` + "\n")

	if len(results) == 0 {
		b.WriteString(`<w:tr>`)
		r.writeFixedCell(b, r.t.T("report.no_packages"), "", false, columnWidthsDXA[0])
		for i := 1; i < len(headers); i++ {
			r.writeFixedCell(b, "", "", false, columnWidthsDXA[i])
		}
		b.WriteString(`</w:tr>` + "\n")
		b.WriteString(`</w:tbl>` + "\n")
		return
	}

	for rowIdx, res := range results {
		cves := fmt.Sprintf("%d", len(res.Vulnerabilities))
		// EOL cell — four cases (see Task 005 / 007 spec):
		//   - no EOL data         → "-"
		//   - parseable EOL date  → ISO date
		//   - EOL flag set        → translated "EOL" sentinel
		//   - otherwise           → translated "supported"
		eolCell := "-"
		cycleCell := "-"
		if res.EOL != nil {
			if res.EOL.Cycle != "" {
				cycleCell = res.EOL.Cycle
			}
			switch {
			case res.EOL.Product == "":
				eolCell = "-"
			case res.EOL.EOLDate != "":
				if d := res.EOL.DisplayDate(); d != "" {
					eolCell = d
				} else {
					eolCell = r.t.T("eol.status.unknown_eol")
				}
			case res.EOL.EOL:
				eolCell = r.t.T("eol.status.unknown_eol")
			default:
				eolCell = r.t.T("eol.status.supported")
			}
		}
		fix := res.SuggestedFix
		if fix == "" {
			fix = "-"
		}
		sev := report.SeverityLabel(r.t, res.MaxSeverity)
		sevShade := severityShading(res.MaxSeverity)
		if len(res.Vulnerabilities) == 0 {
			sev = "-"
			sevShade = ""
		}

		// Actionability columns -----------------------------------
		riskClass := res.UpgradeRiskClass
		if riskClass == "" {
			riskClass = "-"
		}
		// EPSS: take the max EPSS across vulnerabilities for this row;
		// renders as "-" when no vuln carries an EPSS score (zero is a
		// legitimate "no upstream score" sentinel from FIRST.org).
		maxEPSS := 0.0
		anyEPSS := false
		anyKEV := false
		for _, v := range res.Vulnerabilities {
			if v.EPSSScore > 0 {
				anyEPSS = true
				if v.EPSSScore > maxEPSS {
					maxEPSS = v.EPSSScore
				}
			}
			if v.KEVListed {
				anyKEV = true
			}
		}
		epssCell := "-"
		if anyEPSS {
			epssCell = fmt.Sprintf("%.2f", maxEPSS)
		}
		kevCell := r.t.T("notes.no")
		kevCellShade := ""
		if anyKEV {
			kevCell = r.t.T("notes.yes")
			kevCellShade = kevShading
		}
		dep := res.DepKind
		if dep == "" {
			dep = "-"
		}

		// Zebra fill for odd-indexed rows; severity / KEV cells keep
		// their stronger shading so they stay the visual focus.
		rowShade := ""
		if rowIdx%2 == 1 {
			rowShade = zebraShade
		}
		cellShade := func(override string) string {
			if override != "" {
				return override
			}
			return rowShade
		}

		b.WriteString(`<w:tr>`)
		r.writeFixedCell(b, res.Package.Name, cellShade(""), false, columnWidthsDXA[0])
		r.writeFixedCell(b, res.Package.Version, cellShade(""), false, columnWidthsDXA[1])
		r.writeFixedCell(b, res.LatestVersion, cellShade(""), false, columnWidthsDXA[2])
		r.writeFixedCell(b, sev+"\n"+cves, cellShade(sevShade), false, columnWidthsDXA[3])
		r.writeFixedCell(b, eolCell+"\n"+cycleCell, cellShade(""), false, columnWidthsDXA[4])
		r.writeFixedCell(b, fix+"\n"+riskClass, cellShade(""), false, columnWidthsDXA[5])
		r.writeFixedCell(b, epssCell, cellShade(""), false, columnWidthsDXA[6])
		r.writeFixedCell(b, kevCell, cellShade(kevCellShade), false, columnWidthsDXA[7])
		r.writeFixedCell(b, dep, cellShade(""), false, columnWidthsDXA[8])
		b.WriteString(`</w:tr>` + "\n")
	}
	b.WriteString(`</w:tbl>` + "\n")
}

// glossaryKeys lists the term → definition pairs by i18n key. The term
// column shows the locale-specific abbreviation/word from the matching
// "<group>.<term>" entry implicitly; here we use the canonical
// abbreviations (SEV/CVES/…) on the left because they appear that way
// in the detail table headers, and the right column carries the
// translated long-form definition from the locale file.
var glossaryKeys = []struct {
	term   string
	defKey string
}{
	{"SEV", "glossary.sev"},
	{"CVES", "glossary.epss"}, // legacy mapping retained — see notes
	{"EOL", "glossary.eol"},
	{"EPSS", "glossary.epss"},
	{"KEV", "glossary.kev"},
	{"DEP", "glossary.dep"},
}

// writeGlossarySection emits a Heading2 + a two-column borderless table
// explaining the abbreviations. Left column is term (bold), right is
// the translated long-form definition.
func (r *renderer) writeGlossarySection(b *strings.Builder) {
	r.writeStyledParagraph(b, "Heading2", r.t.T("glossary.title"))
	const fullW = 9360
	const termW = 1200
	dataW := fullW - termW

	b.WriteString(`<w:tbl>` + "\n")
	b.WriteString(tablePropsXML(false))
	b.WriteString(`<w:tblGrid>`)
	fmt.Fprintf(b, `<w:gridCol w:w="%d"/>`, termW)
	fmt.Fprintf(b, `<w:gridCol w:w="%d"/>`, dataW)
	b.WriteString(`</w:tblGrid>` + "\n")
	for _, e := range glossaryKeys {
		b.WriteString(`<w:tr>`)
		r.writeFixedCell(b, e.term, "", true, termW)
		r.writeFixedCell(b, r.t.T(e.defKey), "", false, dataW)
		b.WriteString(`</w:tr>` + "\n")
	}
	b.WriteString(`</w:tbl>` + "\n")
	r.writeParagraph(b, "")
}

// escapeXML escapes the five XML special characters plus control
// characters that are invalid in XML 1.0 text. We hand-roll this rather
// than calling xml.EscapeText because we want to control whitespace
// preservation (xml:space="preserve" handles literal spaces, but
// xml.EscapeText also escapes \t and \n which we want to keep raw —
// though in practice ScanReport strings are single-line).
func escapeXML(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&apos;")
		default:
			// Strip XML 1.0 invalid control characters
			// (everything below 0x20 except tab, LF, CR).
			if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
				continue
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

// escapeXMLAttr escapes for an attribute value (same rules; kept as a
// distinct function to document intent at call sites).
func escapeXMLAttr(s string) string { return escapeXML(s) }
