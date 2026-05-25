// Package pdf renders a ScanReport as a PDF using go-pdf/fpdf with
// embedded NotoSans (Latin/Vietnamese) and NotoSansCJKjp (Japanese)
// TrueType fonts.
//
// The previous v0.1.1 renderer was a hand-rolled WinAnsi-only PDF writer
// that could not render Vietnamese diacritics or any CJK glyph. The
// refactor (T011) swaps the engine to fpdf, embeds two font families,
// and threads every label through an i18n.Translator. Layout intent —
// title → verdict banner → totals → per-lockfile tables → glossary →
// "page i of n" footer — is preserved; only the rendering primitive
// changed.
//
// Font choice per language (resolved at Render time):
//
//	"ja"           → NotoSansCJKjp (regular only — the upstream JP TTF
//	                  ships only one weight; bold headings fall back to
//	                  the regular face)
//	otherwise      → NotoSans Regular + NotoSans Bold (en, vi, …)
//
// JSON output is unaffected; this package only registers the "pdf"
// renderer factory.
package pdf

import (
	"embed"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"

	"github.com/vocweb/libscan-cli/src/internal/i18n"
	"github.com/vocweb/libscan-cli/src/internal/report"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

//go:embed fonts/NotoSans-Regular.ttf fonts/NotoSans-Bold.ttf fonts/NotoSansCJKjp-Regular.ttf
var fontFS embed.FS

// Font family identifiers used in fpdf.SetFont calls.
const (
	fontLatin = "NotoSans"
	fontCJK   = "NotoSansCJKjp"
)

// Renderer implements report.Renderer using fpdf. Stateless aside from
// the bound translator; safe for repeat invocations.
type Renderer struct {
	t *i18n.Translator
}

// init self-registers the "pdf" factory with the report orchestrator so
// report.PickRenderer("pdf", t) returns a translator-bound renderer.
func init() {
	report.RegisterFactory("pdf", func(t *i18n.Translator) report.Renderer {
		return &Renderer{t: t}
	})
}

// New returns a PDF Renderer bound to t. Passing nil falls back to the
// English translator so legacy callers (cli.go pre-T012) keep working.
func New(t *i18n.Translator) report.Renderer {
	if t == nil {
		t, _ = i18n.Load("en")
	}
	return &Renderer{t: t}
}

// Ext implements report.Renderer.
func (Renderer) Ext() string { return "pdf" }

// Page / layout constants. A4 landscape gives us enough horizontal room
// for the 11-column actionability table without truncating the suggested
// fix column.
const (
	pageOrientation = "L"
	pageUnit        = "mm"
	pageSize        = "A4"
	marginLeft      = 10.0
	marginTop       = 10.0
	marginRight     = 10.0
	fontSizeBody    = 8.0
	fontSizeHeading = 12.0
	fontSizeTitle   = 16.0
	lineHeight      = 4.5
)

// Column widths (mm) for the actionability table on A4 landscape (usable
// width ≈ 277mm). Order matches the text/docx renderers after the merge
// refactor: NAME CURRENT LATEST SEV/CVES EOL/Cycle FIX/RISK EPSS KEV DEP.
// Indices 3,4,5 are the stacked-line columns; their width must fit the
// wider of the two values rendered on separate physical lines.
var colWidths = []float64{55, 22, 22, 24, 30, 30, 14, 14, 30}

// bodyLineH is the per-line cell height (mm) inside data rows. Merged
// stacked cells render two lines of this height; plain cells use 2×
// this value so all cells in a logical row share the same outer height.
const bodyLineH = 5.0

// Render implements report.Renderer.
func (r *Renderer) Render(w io.Writer, rep types.ScanReport) error {
	t := r.t
	if t == nil {
		t, _ = i18n.Load("en")
	}

	p := fpdf.New(pageOrientation, pageUnit, pageSize, "")
	p.SetMargins(marginLeft, marginTop, marginRight)
	p.SetAutoPageBreak(true, 12)

	// Suppress fpdf's default modification timestamp so output stays
	// deterministic for golden-style tests. Empty string keeps the field
	// out of the trailer.
	p.SetCreationDate(zeroTime())
	p.SetModificationDate(zeroTime())

	// Load Latin faces (always, for the glossary + page footer which we
	// keep in Latin so abbreviations like "EPSS"/"KEV" render cleanly
	// even in the ja PDF). NotoSans covers Vietnamese diacritics.
	regular, err := fontFS.ReadFile("fonts/NotoSans-Regular.ttf")
	if err != nil {
		return fmt.Errorf("report/pdf: read embedded NotoSans Regular: %w", err)
	}
	bold, err := fontFS.ReadFile("fonts/NotoSans-Bold.ttf")
	if err != nil {
		return fmt.Errorf("report/pdf: read embedded NotoSans Bold: %w", err)
	}
	p.AddUTF8FontFromBytes(fontLatin, "", regular)
	p.AddUTF8FontFromBytes(fontLatin, "B", bold)

	// Pick the primary face by language. CJK text MUST use NotoSansCJKjp
	// because NotoSans has no kanji/hiragana/katakana coverage.
	primary := fontLatin
	if t.Lang() == "ja" {
		cjk, err := fontFS.ReadFile("fonts/NotoSansCJKjp-Regular.ttf")
		if err != nil {
			return fmt.Errorf("report/pdf: read embedded NotoSansCJKjp: %w", err)
		}
		// Register CJK font as the regular-weight face. The upstream TTF
		// only ships one weight; for bold spans we re-use the same bytes
		// under style "B" so SetFont(primary, "B", …) does not error.
		// Visually the bold and regular look identical in ja PDFs — an
		// accepted compromise documented in the package header.
		p.AddUTF8FontFromBytes(fontCJK, "", cjk)
		p.AddUTF8FontFromBytes(fontCJK, "B", cjk)
		primary = fontCJK
	}

	p.AddPage()

	// --- Title -----------------------------------------------------------
	p.SetFont(primary, "B", fontSizeTitle)
	p.CellFormat(0, 10, t.T("report.title"), "", 1, "L", false, 0, "")

	p.SetFont(primary, "", fontSizeBody)
	p.CellFormat(0, lineHeight, fmt.Sprintf("%s %s", t.T("report.scan_path"), rep.ScanPath),
		"", 1, "L", false, 0, "")
	p.CellFormat(0, lineHeight, fmt.Sprintf("%s %s", t.T("report.generated"),
		rep.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z")),
		"", 1, "L", false, 0, "")
	p.Ln(2)

	// --- Verdict banner --------------------------------------------------
	if v := rep.Verdict; strings.TrimSpace(v.Decision) != "" {
		p.SetFont(primary, "B", fontSizeHeading)
		decisionLabel := report.VerdictLabel(t, v.Decision)
		p.CellFormat(0, 7, t.T("verdict.label", decisionLabel), "", 1, "L", false, 0, "")

		p.SetFont(primary, "", fontSizeBody)
		reason := strings.TrimSpace(v.Reason)
		if reason == "" {
			reason = t.T("verdict.no_reason")
		}
		writeWrappedLine(p, fmt.Sprintf("Reason: %s", reason))

		if v.EnrichSkipped {
			writeWrappedLine(p, t.T("notes.cvss_only"))
		}

		p.SetFont(primary, "B", fontSizeBody)
		p.CellFormat(0, lineHeight, t.T("verdict.kpi", v.BlockCount, v.ReviewCount, v.SafeCount),
			"", 1, "L", false, 0, "")
		p.Ln(2)
	}

	// --- Warnings --------------------------------------------------------
	if len(rep.Warnings) > 0 {
		warnLabel := t.T("notes.warning")
		for _, msg := range rep.Warnings {
			p.SetFont(primary, "B", fontSizeBody)
			p.CellFormat(0, lineHeight, warnLabel, "", 1, "L", false, 0, "")
			p.SetFont(primary, "", fontSizeBody)
			writeWrappedLine(p, msg)
		}
		p.Ln(2)
	}

	// --- Totals + summary -----------------------------------------------
	p.SetFont(primary, "", fontSizeBody)
	totals := t.T("report.totals", rep.Summary.TotalPackages, rep.Summary.TotalVulnerabilities)
	p.CellFormat(0, lineHeight, totals, "", 1, "L", false, 0, "")
	sevLine := fmt.Sprintf("  %s=%d  %s=%d  %s=%d  %s=%d  %s=%d",
		report.SeverityLabel(t, types.SeverityCritical), rep.Summary.BySeverity[types.SeverityCritical],
		report.SeverityLabel(t, types.SeverityHigh), rep.Summary.BySeverity[types.SeverityHigh],
		report.SeverityLabel(t, types.SeverityMedium), rep.Summary.BySeverity[types.SeverityMedium],
		report.SeverityLabel(t, types.SeverityLow), rep.Summary.BySeverity[types.SeverityLow],
		report.SeverityLabel(t, types.SeverityUnknown), rep.Summary.BySeverity[types.SeverityUnknown],
	)
	p.CellFormat(0, lineHeight, sevLine, "", 1, "L", false, 0, "")
	p.CellFormat(0, lineHeight, fmt.Sprintf("%s %d",
		t.T("report.upgrades_available"), rep.Summary.UpgradesAvailable),
		"", 1, "L", false, 0, "")
	p.CellFormat(0, lineHeight, fmt.Sprintf("%s %d",
		t.T("report.eol_runtimes"), rep.Summary.EOLRuntimes),
		"", 1, "L", false, 0, "")

	// EOL breakdown line — only render when at least one EOL bucket
	// carries a count, so reports run against codebases with no runtime
	// data do not pick up an empty "0 EOL runtimes" trailer.
	//
	// Renderer cannot read EOLWarnMonths from the ScanReport (the value
	// lives in config and isn't propagated downstream); we fall back to
	// the `noWarn` template which omits the months token. This keeps the
	// line readable in every locale without re-plumbing config through
	// the report. The full-template variant is left to a later task that
	// threads warnMonths into types.Summary.
	totalEOL := rep.Summary.EOLExpired + rep.Summary.EOLWarnSoon
	if totalEOL > 0 || rep.Summary.EOLUnknown > 0 {
		line := t.T("summary.eolBreakdown.noWarn",
			totalEOL, rep.Summary.EOLExpired, rep.Summary.EOLUnknown)
		writeWrappedLine(p, line)
	}
	p.Ln(3)

	// --- Per-lockfile tables --------------------------------------------
	groups := report.GroupByLockFile(rep)
	if len(groups) == 0 {
		p.SetFont(primary, "", fontSizeBody)
		p.CellFormat(0, lineHeight, t.T("report.no_packages_found"), "", 1, "L", false, 0, "")
	}
	for _, g := range groups {
		// Section header
		p.SetFont(primary, "B", fontSizeHeading)
		p.CellFormat(0, 7, fmt.Sprintf("== %s ==", g.Label), "", 1, "L", false, 0, "")

		results := append([]types.EnrichedResult(nil), g.Results...)
		// Sort: highest urgency first (Expired > Warn > Supported >
		// Unknown), then by severity, then alphabetically by name. The
		// urgency-first ordering mirrors the text/docx renderers and
		// matches AC: "expired runtimes surface at the top of every
		// section so PMs see EOL risk before scanning the table".
		sort.SliceStable(results, func(i, j int) bool {
			if results[i].UrgencyRank != results[j].UrgencyRank {
				return results[i].UrgencyRank > results[j].UrgencyRank
			}
			si := severityRank(results[i].MaxSeverity)
			sj := severityRank(results[j].MaxSeverity)
			if si != sj {
				return si < sj
			}
			return results[i].Package.Name < results[j].Package.Name
		})

		// Header row (single-line, taller than body for emphasis).
		headers := []string{
			t.T("table.col.name"),
			t.T("table.col.current"),
			t.T("table.col.latest"),
			t.T("table.col.sevCves"),
			t.T("table.col.eolCycle"),
			t.T("table.col.fixRisk"),
			t.T("table.col.epss"),
			t.T("table.col.kev"),
			t.T("table.col.dep"),
		}
		drawHeader := func() {
			p.SetFont(primary, "B", fontSizeBody)
			for i, h := range headers {
				p.CellFormat(colWidths[i], 6, h, "1", 0, "L", false, 0, "")
			}
			p.Ln(-1)
			p.SetFont(primary, "", fontSizeBody)
		}
		drawHeader()

		if len(results) == 0 {
			p.CellFormat(sumWidths(colWidths), 6, "  "+t.T("report.no_packages"),
				"1", 1, "L", false, 0, "")
		}
		// Data rows: stacked-line cells (SEV/CVES, EOL/Cycle, FIX/RISK)
		// render their two values on separate physical lines via MultiCell;
		// plain cells use 2× bodyLineH so all column cells in a logical
		// row share the same outer height.
		//
		// Disable auto-page-break around the loop: a mid-row AddPage would
		// invalidate the cached baseY and scatter remaining cells across
		// pages. Instead we pre-check space before each row and force a
		// page break (with header re-render) up-front.
		const rowH = 2 * bodyLineH
		const bottomMargin = 12.0
		pageH, _ := p.GetPageSize()
		p.SetAutoPageBreak(false, 0)
		for _, res := range results {
			if p.GetY()+rowH > pageH-bottomMargin {
				p.AddPage()
				drawHeader()
			}
			cves := fmt.Sprintf("%d", len(res.Vulnerabilities))
			eolCell := eolDisplayCell(t, res.EOL)
			cycleCell := "-"
			if res.EOL != nil && res.EOL.Cycle != "" {
				cycleCell = res.EOL.Cycle
			}
			fix := res.SuggestedFix
			if fix == "" {
				fix = "-"
			}
			sev := report.SeverityLabel(t, res.MaxSeverity)
			if len(res.Vulnerabilities) == 0 {
				sev = "-"
			}
			kevCell := ""
			if hasKEV(res) {
				kevCell = "KEV"
			}

			baseY := p.GetY()
			startX := p.GetX()

			// idx 0..2: single-line plain cells.
			plain := []string{res.Package.Name, res.Package.Version, res.LatestVersion}
			for i, c := range plain {
				p.CellFormat(colWidths[i], rowH, c, "1", 0, "L", false, 0, "")
			}
			// idx 3,4,5: stacked-line cells via MultiCell. MultiCell
			// advances Y, so capture the cursor before each one and
			// restore it after to keep the row on a single line.
			stacked := []struct {
				idx int
				top string
				bot string
			}{
				{3, sev, cves},
				{4, eolCell, cycleCell},
				{5, fix, formatRiskClass(res.UpgradeRiskClass)},
			}
			for _, s := range stacked {
				x := p.GetX()
				p.MultiCell(colWidths[s.idx], bodyLineH, s.top+"\n"+s.bot, "1", "L", false)
				p.SetXY(x+colWidths[s.idx], baseY)
			}
			// idx 6..8: remaining single-line plain cells.
			rest := []string{formatEPSS(t, maxEPSS(res)), kevCell, formatDep(t, res.DepKind)}
			for i, c := range rest {
				p.CellFormat(colWidths[6+i], rowH, c, "1", 0, "L", false, 0, "")
			}
			p.SetXY(startX, baseY+rowH)
		}
		p.SetAutoPageBreak(true, bottomMargin)
		p.Ln(2)
	}

	// --- Glossary --------------------------------------------------------
	p.SetFont(primary, "B", fontSizeBody)
	p.CellFormat(0, lineHeight, t.T("glossary.title"), "", 1, "L", false, 0, "")
	p.SetFont(primary, "", fontSizeBody)
	for _, k := range []string{
		"glossary.sev",
		"glossary.fix",
		"glossary.eol",
		"glossary.epss",
		"glossary.kev",
		"glossary.dep",
		"glossary.risk",
		"glossary.verdict",
	} {
		writeWrappedLine(p, "  "+t.T(k))
	}

	// --- Footer (page X of Y) --------------------------------------------
	// fpdf evaluates the footer callback during Output(); register it
	// here so every emitted page (including overflow pages from
	// SetAutoPageBreak) carries the marker.
	p.SetFooterFunc(func() {
		p.SetY(-10)
		p.SetFont(primary, "", fontSizeBody-1)
		footer := fmt.Sprintf("Page %d of {nb}", p.PageNo())
		p.AliasNbPages("")
		p.CellFormat(0, 5, footer, "", 0, "C", false, 0, "")
	})

	if err := p.Output(w); err != nil {
		return fmt.Errorf("report/pdf: output: %w", err)
	}
	return nil
}

// writeWrappedLine renders text that may exceed the page width by
// delegating to MultiCell, which breaks on whitespace. We use 0 for the
// cell width so it consumes the full usable line.
func writeWrappedLine(p *fpdf.Fpdf, text string) {
	p.MultiCell(0, lineHeight, text, "", "L", false)
}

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

// formatEPSS renders a probability in [0,1] as a 2-decimal string, or
// the localised "n/a" token when no EPSS score is known.
func formatEPSS(t *i18n.Translator, score float64) string {
	if score <= 0 {
		return t.T("notes.na")
	}
	return fmt.Sprintf("%.2f", score)
}

// formatDep maps the EnrichedResult.DepKind string to a translator-aware
// display token. "" (manifest reader not wired) renders as "-".
func formatDep(t *i18n.Translator, kind string) string {
	switch kind {
	case "direct":
		return t.T("notes.direct")
	case "transitive":
		return t.T("notes.transitive")
	case "":
		return "-"
	default:
		return kind
	}
}

// formatRiskClass maps the SemVer-derived upgrade risk class to a
// display token. Empty string (no fix available) renders as "-".
func formatRiskClass(class string) string {
	if class == "" {
		return "-"
	}
	return class
}

// hasKEV reports whether any vulnerability in res is listed in CISA's
// Known Exploited Vulnerabilities catalog.
func hasKEV(res types.EnrichedResult) bool {
	for _, v := range res.Vulnerabilities {
		if v.KEVListed {
			return true
		}
	}
	return false
}

// maxEPSS returns the highest EPSS score across res.Vulnerabilities,
// or 0 when none have a score.
func maxEPSS(res types.EnrichedResult) float64 {
	var m float64
	for _, v := range res.Vulnerabilities {
		if v.EPSSScore > m {
			m = v.EPSSScore
		}
	}
	return m
}

// sumWidths totals a width slice (used for the "no packages" full-width
// fallback row).
func sumWidths(ws []float64) float64 {
	var s float64
	for _, w := range ws {
		s += w
	}
	return s
}

// eolDisplayCell returns the localized text for the EOL column under
// the 4-case contract shared with the text/docx renderers:
//
//	nil EOL / Product==""     → "-"
//	parseable EOLDate         → that date (e.g. "2022-11-28")
//	EOL=true, no parsed date  → eol.status.unknown_eol (e.g. "EOL")
//	otherwise (future date,
//	   warn, supported)       → eol.status.supported
//
// Renderers prefer the raw date over a status word because PMs want to
// see WHEN end-of-life lands; the supported / unknown labels only kick
// in when no usable date exists.
func eolDisplayCell(t *i18n.Translator, e *types.EOLStatus) string {
	if e == nil || e.Product == "" {
		return "-"
	}
	if d := e.DisplayDate(); d != "" {
		return d
	}
	if e.EOL {
		return t.T("eol.status.unknown_eol")
	}
	return t.T("eol.status.supported")
}

// zeroTime returns the zero time.Time used to suppress fpdf's
// CreationDate / ModDate so identical reports produce identical bytes
// (helpful for diffing PDFs in tests, though fpdf may still include a
// stream-level timestamp).
func zeroTime() time.Time { return time.Time{} }
