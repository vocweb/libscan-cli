// Package text renders a ScanReport as a human-readable plain-text
// report with optional ANSI color coding by severity.
//
// Layout:
//
//	libscan report
//	  scan path: /abs/path
//	  generated: 2026-05-24T10:00:00Z
//	  totals: 12 packages, 3 vulns (CRITICAL=1 HIGH=1 MEDIUM=1 LOW=0 UNKNOWN=0)
//
//	VERDICT: [BLOCK]
//	Reason: 1 vulnerability at or above CVSS 9.0
//	BLOCK: 1 | REVIEW: 2 | SAFE: 3
//
//	== composer.lock ==
//	┌──────────────────────────────┬────────┬...
//	...
//
// Color is emitted via ANSI escapes when enabled; the body never leaks
// timestamps so golden tests can compare everything below the header.
package text

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/vocweb/libscan-cli/src/internal/i18n"
	"github.com/vocweb/libscan-cli/src/internal/report"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// ColorMode selects how ANSI color codes are emitted.
type ColorMode string

const (
	// ColorAuto enables color when the writer is a terminal.
	ColorAuto ColorMode = "auto"
	// ColorAlways forces ANSI escapes even when the writer is a pipe.
	ColorAlways ColorMode = "always"
	// ColorNever disables color unconditionally.
	ColorNever ColorMode = "never"
)

// renderer is the concrete text renderer; exported via New.
type renderer struct {
	mode ColorMode
	t    *i18n.Translator
	// warnMonths mirrors config.Report.EOLWarnMonths so the summary
	// breakdown line can choose between the "full" template (which
	// embeds the <Nmo window) and the "noWarn" template. The default
	// (0) selects the noWarn template; orchestration that knows the
	// configured value calls NewWithWarnMonths to opt in. Renderer
	// production wiring of cfg through PickRenderer is out of scope
	// for this task.
	warnMonths int
}

// init wires the orchestrator factory so report.PickRenderer("text", t)
// resolves to a translator-bound text renderer. Color defaults to Auto
// (the orchestrator path is used by main / tests that already chose a
// destination writer; TTY detection still happens inside Render).
func init() {
	report.RegisterFactory("text", func(t *i18n.Translator) report.Renderer {
		return &renderer{mode: ColorAuto, t: t}
	})
}

// New returns a text Renderer with the given color mode. Unknown values
// fall back to ColorAuto (the safest default). The renderer is bound to
// the English translator so legacy callers (cli.go pre-T012) keep their
// English output. For language-aware rendering, go through
// report.PickRenderer or use NewWithTranslator.
func New(mode string) report.Renderer {
	t, _ := i18n.Load("en")
	return NewWithTranslator(t, mode)
}

// NewWithTranslator returns a text Renderer bound to t with the given
// color mode. Unknown color values fall back to ColorAuto.
func NewWithTranslator(t *i18n.Translator, mode string) report.Renderer {
	return NewWithWarnMonths(t, mode, 0)
}

// NewWithWarnMonths is like NewWithTranslator but lets the caller pass
// the configured EOL warn window (months). When warnMonths > 0 the
// summary breakdown line uses the "full" template that surfaces the
// window (e.g. "<6mo"); when it is 0 the "noWarn" template is used.
// Negative values are clamped to 0.
func NewWithWarnMonths(t *i18n.Translator, mode string, warnMonths int) report.Renderer {
	m := ColorMode(mode)
	switch m {
	case ColorAlways, ColorNever, ColorAuto:
	default:
		m = ColorAuto
	}
	if t == nil {
		t, _ = i18n.Load("en")
	}
	if warnMonths < 0 {
		warnMonths = 0
	}
	return &renderer{mode: m, t: t, warnMonths: warnMonths}
}

// Ext implements report.Renderer.
func (renderer) Ext() string { return "txt" }

// ANSI escape codes. Keep as constants so callers can grep for them in
// golden tests.
const (
	ansiReset  = "\x1b[0m"
	ansiRed    = "\x1b[31m"
	ansiYellow = "\x1b[33m"
	ansiGreen  = "\x1b[32m"
	ansiOrange = "\x1b[38;5;208m"
	ansiGray   = "\x1b[90m"
	ansiBold   = "\x1b[1m"
)

// severityColor returns the ANSI prefix for a severity; empty when no
// color is appropriate.
func severityColor(s types.Severity) string {
	switch s {
	case types.SeverityCritical:
		return ansiRed
	case types.SeverityHigh:
		return ansiOrange
	case types.SeverityMedium:
		return ansiYellow
	case types.SeverityLow:
		return ansiGray
	default:
		return ""
	}
}

// verdictColor returns the ANSI prefix for a verdict decision string.
// Empty when the decision is unrecognized.
func verdictColor(decision string) string {
	switch strings.ToUpper(decision) {
	case "BLOCK":
		return ansiRed
	case "REVIEW":
		return ansiYellow
	case "SAFE", "PASS":
		return ansiGreen
	default:
		return ""
	}
}

// useColor decides whether to emit ANSI escapes for this render call.
// For ColorAuto, color is enabled only when the writer is *os.File
// pointing at a character device (TTY); pipes and bytes.Buffer never
// get color. This sidesteps the need for golang.org/x/term while still
// matching the spec's intent.
func (r *renderer) useColor(w io.Writer) bool {
	switch r.mode {
	case ColorAlways:
		return true
	case ColorNever:
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	// Honor the NO_COLOR convention (https://no-color.org/).
	if _, set := os.LookupEnv("NO_COLOR"); set {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// Render implements report.Renderer.
func (r *renderer) Render(w io.Writer, rep types.ScanReport) error {
	color := r.useColor(w)
	t := r.t
	if t == nil {
		t, _ = i18n.Load("en")
	}
	var b strings.Builder

	// --- Header (only place that emits the generated timestamp). ----
	b.WriteString(t.T("report.title"))
	b.WriteString("\n")
	fmt.Fprintf(&b, "  %s %s\n", t.T("report.scan_path"), rep.ScanPath)
	fmt.Fprintf(&b, "  %s %s\n", t.T("report.generated"),
		rep.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z"))
	// "totals: N packages, M vulns" from i18n, then append the per-severity
	// breakdown in a fixed form. The CRITICAL=/HIGH=/... tokens use the
	// translated severity labels so the line reads natively in every locale
	// while keeping the "key=count" shape that downstream grep/eyeball
	// checks rely on.
	totals := t.T("report.totals",
		rep.Summary.TotalPackages,
		rep.Summary.TotalVulnerabilities,
	)
	fmt.Fprintf(&b, "  %s (%s=%d %s=%d %s=%d %s=%d %s=%d)\n",
		totals,
		report.SeverityLabel(t, types.SeverityCritical), rep.Summary.BySeverity[types.SeverityCritical],
		report.SeverityLabel(t, types.SeverityHigh), rep.Summary.BySeverity[types.SeverityHigh],
		report.SeverityLabel(t, types.SeverityMedium), rep.Summary.BySeverity[types.SeverityMedium],
		report.SeverityLabel(t, types.SeverityLow), rep.Summary.BySeverity[types.SeverityLow],
		report.SeverityLabel(t, types.SeverityUnknown), rep.Summary.BySeverity[types.SeverityUnknown],
	)
	fmt.Fprintf(&b, "  %s %d\n", t.T("report.upgrades_available"), rep.Summary.UpgradesAvailable)
	fmt.Fprintf(&b, "  %s %d\n", t.T("report.eol_runtimes"), rep.Summary.EOLRuntimes)
	if line := eolBreakdownLine(t, rep.Summary, r.warnMonths); line != "" {
		fmt.Fprintf(&b, "  %s\n", line)
	}
	b.WriteString("\n")

	// --- Verdict banner + KPI strip --------------------------------
	writeVerdict(&b, t, rep.Verdict, color)
	b.WriteString("\n")

	// --- Warnings block (non-fatal messages) -----------------------
	if len(rep.Warnings) > 0 {
		writeWarnings(&b, rep.Warnings, color)
		b.WriteString("\n")
	}

	// Severity legend, so colors / labels are self-documenting.
	writeLegend(&b, t, color)
	b.WriteString("\n")

	// --- Per-lockfile sections, sorted for determinism. -------------
	groups := report.GroupByLockFile(rep)
	for _, g := range groups {
		results := append([]types.EnrichedResult(nil), g.Results...)
		// Sort results: highest severity first, then by name.
		// Aggregator already orders by RiskScore but we keep a stable
		// secondary sort here for legacy tests that pre-date risk
		// scoring; rows with identical severity remain stable.
		sort.SliceStable(results, func(i, j int) bool {
			// Primary: higher EOL UrgencyRank first (expired
			// runtimes float to the top). Secondary: severity
			// ascending (CRITICAL before LOW). Tertiary: alpha
			// by name for deterministic output within a bucket.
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

		fmt.Fprintf(&b, "== %s ==\n", g.Label)
		writeTable(&b, t, results, color)
		b.WriteString("\n")
	}

	if len(groups) == 0 {
		b.WriteString(t.T("report.no_packages_found"))
		b.WriteString("\n\n")
	}

	// Glossary so abbreviations in the table columns are self-documenting.
	writeGlossary(&b, t)

	// Footer separator — visually marks "end of report" so output piped
	// into a pager doesn't look truncated.
	b.WriteString(t.T("report.end_marker"))
	b.WriteString("\n")

	_, err := io.WriteString(w, b.String())
	if err != nil {
		return fmt.Errorf("report/text: write: %w", err)
	}
	return nil
}

// writeVerdict emits the three-line verdict banner: decision label,
// human reason, and the BLOCK/REVIEW/SAFE KPI counts. A missing or
// blank Decision degrades to the literal "UNKNOWN" so the banner still
// renders rather than disappearing silently.
func writeVerdict(b *strings.Builder, t *i18n.Translator, v types.Verdict, color bool) {
	decision := strings.ToUpper(strings.TrimSpace(v.Decision))
	if decision == "" {
		decision = "UNKNOWN"
	}
	label := "[" + decision + "]"
	if color {
		if c := verdictColor(decision); c != "" {
			label = c + ansiBold + label + ansiReset
		}
	}
	fmt.Fprintln(b, t.T("verdict.label", label))

	reason := strings.TrimSpace(v.Reason)
	if reason == "" {
		reason = t.T("verdict.no_reason")
	}
	fmt.Fprintf(b, "Reason: %s\n", reason)

	if v.EnrichSkipped {
		b.WriteString(t.T("notes.cvss_only"))
		b.WriteString("\n")
	}

	fmt.Fprintln(b, t.T("verdict.kpi", v.BlockCount, v.ReviewCount, v.SafeCount))
}

// writeWarnings emits each non-fatal warning on its own line, prefixed
// with a small warning glyph. The block is printed only when at least
// one warning exists (caller checks).
func writeWarnings(b *strings.Builder, warnings []string, color bool) {
	prefix := "⚠ "
	for _, w := range warnings {
		line := prefix + w
		if color {
			line = ansiYellow + prefix + ansiReset + w
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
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

// columnHeaders define the column key + width used for padding. The
// header label itself is translator-resolved at render time so locale
// changes don't require a code edit. Widths chosen to fit typical
// package names without truncation; long names overflow rather than
// mis-align numeric cols. Widths are large enough to comfortably hold
// the longest CJK translation of each header.
// Columns are stacked-line where merged: the SEV/CVES, EOL/Cycle, and
// FIX/RISK cells render their two values on separate visual lines within
// a single column. Widths must accommodate the wider of the two stacked
// labels.
var columnHeaders = []struct {
	key   string
	width int
}{
	{"table.col.name", 28},
	{"table.col.current", 10},
	{"table.col.latest", 10},
	{"table.col.sevCves", 10},
	{"table.col.eolCycle", 14},
	{"table.col.fixRisk", 14},
	{"table.col.epss", 5},
	{"table.col.kev", 3},
	{"table.col.dep", 10},
}

// nameMaxWidth bounds package-name cells so monstrously long scoped
// names (e.g. "@scope/some-very-long-package-name") don't break the
// 80-column eyeball check. Anything longer is truncated with an
// ellipsis. Kept just under the NAME column width.
const nameMaxWidth = 28

// writeLegend prints a one-line severity legend right under the
// totals block, so the symbol/color vocabulary used in the table is
// self-explanatory even when piped to a file (where color drops out).
func writeLegend(b *strings.Builder, t *i18n.Translator, color bool) {
	items := []types.Severity{
		types.SeverityCritical,
		types.SeverityHigh,
		types.SeverityMedium,
		types.SeverityLow,
		types.SeverityUnknown,
	}
	b.WriteString("  ")
	b.WriteString(t.T("notes.legend"))
	for _, sev := range items {
		mark := "■"
		label := report.SeverityLabel(t, sev)
		token := mark + " " + label
		if color {
			if c := severityColor(sev); c != "" {
				token = c + mark + ansiReset + " " + label
			}
		}
		b.WriteString("  " + token)
	}
	b.WriteString("\n")
}

// glossaryKeys is the ordered list of glossary entries surfaced at the
// end of the report. Each key resolves through the active translator so
// the block reads natively in every locale.
var glossaryKeys = []string{
	"glossary.sev",
	"glossary.fix",
	"glossary.eol",
	"glossary.epss",
	"glossary.kev",
	"glossary.dep",
	"glossary.risk",
	"glossary.verdict",
}

// writeGlossary in một block giải thích các cột viết tắt ở cuối báo cáo.
// Đặt trước "end of report" để người đọc thấy ngay khi cuộn xuống cuối.
func writeGlossary(b *strings.Builder, t *i18n.Translator) {
	b.WriteString(t.T("glossary.title"))
	b.WriteString(":\n")
	for _, k := range glossaryKeys {
		fmt.Fprintf(b, "  %s\n", t.T(k))
	}
	b.WriteString("\n")
}

// Box-drawing glyphs used by writeTable. Kept as named constants so
// future ASCII-fallback work has one place to flip.
const (
	boxH  = "─"
	boxV  = "│"
	boxTL = "┌"
	boxTM = "┬"
	boxTR = "┐"
	boxML = "├"
	boxMM = "┼"
	boxMR = "┤"
	boxBL = "└"
	boxBM = "┴"
	boxBR = "┘"
)

// writeTable renders the per-section table inside Unicode box-drawing
// borders. Each cell is padded to its column width *before* color is
// applied so ANSI escape bytes do not throw off visible alignment.
//
// Layout (one space of inner padding on each side of every cell):
//
//	┌──┬──┐
//	│  │  │
//	├──┼──┤
//	│  │  │
//	└──┴──┘
func writeTable(b *strings.Builder, t *i18n.Translator, results []types.EnrichedResult, color bool) {
	widths := make([]int, len(columnHeaders))
	titles := make([]string, len(columnHeaders))
	for i, c := range columnHeaders {
		widths[i] = c.width
		titles[i] = t.T(c.key)
	}

	writeBoxBorder(b, widths, boxTL, boxTM, boxTR)
	writeBoxRow(b, titles, widths, -1, "")
	writeBoxBorder(b, widths, boxML, boxMM, boxMR)

	if len(results) == 0 {
		empty := make([]string, len(widths))
		empty[0] = t.T("report.no_packages")
		writeBoxRow(b, empty, widths, -1, "")
		writeBoxBorder(b, widths, boxBL, boxBM, boxBR)
		return
	}

	for _, res := range results {
		cves := fmt.Sprintf("%d", len(res.Vulnerabilities))
		eolCell, cycleCell := eolCells(t, res.EOL)
		fix := res.SuggestedFix
		if fix == "" {
			fix = "-"
		}
		// Severity cell: translated label, with em-dash shortcut when
		// there are no vulnerabilities (UNKNOWN there would mislead).
		sev := report.SeverityLabel(t, res.MaxSeverity)
		sevColor := ""
		if len(res.Vulnerabilities) == 0 {
			sev = "-"
		} else if color {
			sevColor = severityColor(res.MaxSeverity)
		}

		cells := []string{
			truncateName(res.Package.Name, nameMaxWidth),
			res.Package.Version,
			res.LatestVersion,
			sev + "\n" + cves,
			eolCell + "\n" + cycleCell,
			fix + "\n" + riskCell(res.UpgradeRiskClass),
			epssCell(t, maxEPSS(res.Vulnerabilities)),
			kevCell(anyKEV(res.Vulnerabilities)),
			depCell(t, res.DepKind),
		}
		writeBoxRow(b, cells, widths, 3, sevColor)
	}
	writeBoxBorder(b, widths, boxBL, boxBM, boxBR)
}

// truncateName trims a package name to width characters, appending an
// ellipsis when truncation occurred. Operates on runes so multi-byte
// scoped names (e.g. "@scope/…") don't get sliced mid-codepoint.
func truncateName(name string, width int) string {
	if width <= 1 {
		return name
	}
	runes := []rune(name)
	if len(runes) <= width {
		return name
	}
	return string(runes[:width-1]) + "…"
}

// eolBreakdownLine builds the "N EOL runtimes (E expired, W warn …)"
// line that follows the totals block. Returns the empty string when
// there is nothing actionable to report (no EOL data at all and no
// expired runtimes).
//
// Template choice:
//   - warnMonths > 0 → "summary.eolBreakdown.full" (5 args: total,
//     expired, warn, months, unknown)
//   - warnMonths == 0 → "summary.eolBreakdown.noWarn" (3 args: total,
//     expired, unknown)
//
// Total counts "actionable" buckets per task-005 spec note (EOL/sắp EOL),
// i.e. EOLExpired + EOLWarnSoon. Supported runtimes are excluded so the
// number matches the "EOL runtimes" framing.
func eolBreakdownLine(t *i18n.Translator, s types.Summary, warnMonths int) string {
	total := s.EOLExpired + s.EOLWarnSoon
	if total == 0 && s.EOLUnknown == 0 {
		return ""
	}
	if warnMonths > 0 {
		return t.T("summary.eolBreakdown.full",
			total, s.EOLExpired, s.EOLWarnSoon, warnMonths, s.EOLUnknown)
	}
	return t.T("summary.eolBreakdown.noWarn",
		total, s.EOLExpired, s.EOLUnknown)
}

// eolCells builds the (EOL, Cycle/Latest) pair for a runtime row.
// EOL cell semantics (per eol-enrichment T005 spec):
//
//   - no EOL data attached (eol == nil or Product == "")  → "-"
//   - EOLDate parses as ISO date                          → that date
//   - EOLDate present but unparseable, or EOL flag set    → "EOL" (i18n)
//   - product known, no date, EOL flag false              → "supported" (i18n)
//
// Cycle (second return) is the runtime cycle only (e.g. "8.1"); the
// LatestPatch field is intentionally omitted now that the table carries
// a dedicated LATEST column for the package's own latest version.
func eolCells(t *i18n.Translator, eol *types.EOLStatus) (string, string) {
	if eol == nil || eol.Product == "" {
		return "-", "-"
	}
	cycle := eol.Cycle
	if cycle == "" {
		cycle = "-"
	}
	switch {
	case eol.EOLDate != "":
		if d := eol.DisplayDate(); d != "" {
			return d, cycle
		}
		return t.T("eol.status.unknown_eol"), cycle
	case eol.EOL:
		return t.T("eol.status.unknown_eol"), cycle
	default:
		return t.T("eol.status.supported"), cycle
	}
}

// riskCell renders the UpgradeRiskClass, defaulting to em-dash when the
// classifier produced no answer (e.g. no suggested fix).
func riskCell(class string) string {
	if class == "" {
		return "—"
	}
	return class
}

// epssCell formats an EPSS score in the [0,1] range to two decimal
// places. Zero is treated as "unknown / not enriched" rather than a
// real probability and renders as the localized "n/a" token to match
// JSON-renderer semantics elsewhere in the report.
func epssCell(t *i18n.Translator, score float64) string {
	if score <= 0 {
		return t.T("notes.na")
	}
	return fmt.Sprintf("%.2f", score)
}

// kevCell renders a single-glyph KEV marker when the package has at
// least one CISA-listed advisory, blank otherwise. Keeps the column
// narrow because the only signal it carries is binary.
func kevCell(listed bool) string {
	if listed {
		return "⚠"
	}
	return ""
}

// depCell renders the DepKind (direct/transitive); falls back to an
// em-dash when no manifest reader was wired so the column never shows
// a misleading "transitive" by default. Labels are translator-resolved
// so non-English locales read natively.
func depCell(t *i18n.Translator, kind string) string {
	switch kind {
	case "direct":
		return t.T("notes.direct")
	case "transitive":
		return t.T("notes.transitive")
	case "":
		return "—"
	default:
		return kind
	}
}

// maxEPSS returns the highest EPSS score across a vulnerability list,
// or 0 when the list is empty / all scores are zero.
func maxEPSS(vs []types.Vulnerability) float64 {
	var m float64
	for _, v := range vs {
		if v.EPSSScore > m {
			m = v.EPSSScore
		}
	}
	return m
}

// anyKEV is true when at least one vulnerability is listed in CISA's
// Known Exploited Vulnerabilities catalog.
func anyKEV(vs []types.Vulnerability) bool {
	for _, v := range vs {
		if v.KEVListed {
			return true
		}
	}
	return false
}

// writeBoxBorder emits one horizontal border row (top, middle, or
// bottom). Each column segment is `─` repeated to (width + 2) so the
// inner cells get a one-space pad on each side.
func writeBoxBorder(b *strings.Builder, widths []int, left, mid, right string) {
	b.WriteString(left)
	for i, w := range widths {
		if i > 0 {
			b.WriteString(mid)
		}
		b.WriteString(strings.Repeat(boxH, w+2))
	}
	b.WriteString(right)
	b.WriteString("\n")
}

// writeBoxRow emits a single data or header row. Cells may contain '\n'
// to stack multiple lines vertically within a single column; the row's
// visual height is the max line count across cells, and shorter cells
// pad with blank lines so column borders stay aligned. colorIdx selects
// the column whose content is wrapped in ANSI escapes (use -1 to skip
// coloring). Padding is computed on the bare text so escape bytes stay
// outside the column width calculation.
func writeBoxRow(b *strings.Builder, cells []string, widths []int, colorIdx int, colorEsc string) {
	cellLines := make([][]string, len(cells))
	height := 1
	for i, c := range cells {
		lines := strings.Split(c, "\n")
		cellLines[i] = lines
		if len(lines) > height {
			height = len(lines)
		}
	}
	for row := 0; row < height; row++ {
		b.WriteString(boxV)
		for i, lines := range cellLines {
			line := ""
			if row < len(lines) {
				line = lines[row]
			}
			padded := " " + padRight(line, widths[i]) + " "
			if i == colorIdx && colorEsc != "" {
				padded = " " + colorEsc + padRight(line, widths[i]) + ansiReset + " "
			}
			b.WriteString(padded)
			b.WriteString(boxV)
		}
		b.WriteString("\n")
	}
}

// padRight pads s with spaces on the right to width. Width is measured
// in runes (visible characters) so multi-byte glyphs like "⚠" and "—"
// stay aligned with single-byte cells. When the rune count already
// meets or exceeds width the string is returned unchanged (no
// truncation — readability beats strict alignment for occasional long
// names).
func padRight(s string, width int) string {
	n := 0
	for range s {
		n++
	}
	if n >= width {
		return s
	}
	return s + strings.Repeat(" ", width-n)
}
