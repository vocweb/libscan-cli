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
//	== composer ==
//	NAME                  CURRENT  LATEST   SEV       CVES  EOL   FIX
//	laravel/framework     11.2.0   11.3.0   CRITICAL  2     -     11.3.0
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
}

// New returns a text Renderer with the given color mode. Unknown values
// fall back to ColorAuto (the safest default).
func New(mode string) report.Renderer {
	m := ColorMode(mode)
	switch m {
	case ColorAlways, ColorNever, ColorAuto:
	default:
		m = ColorAuto
	}
	return &renderer{mode: m}
}

// Ext implements report.Renderer.
func (renderer) Ext() string { return "txt" }

// ANSI escape codes. Keep as constants so callers can grep for them in
// golden tests.
const (
	ansiReset  = "\x1b[0m"
	ansiRed    = "\x1b[31m"
	ansiYellow = "\x1b[33m"
	ansiOrange = "\x1b[38;5;208m"
	ansiGray   = "\x1b[90m"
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
	var b strings.Builder

	// --- Header (only place that emits the generated timestamp). ----
	b.WriteString("libscan report\n")
	fmt.Fprintf(&b, "  scan path: %s\n", rep.ScanPath)
	fmt.Fprintf(&b, "  generated: %s\n", rep.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z"))
	fmt.Fprintf(&b, "  totals: %d packages, %d vulns (CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d UNKNOWN=%d)\n",
		rep.Summary.TotalPackages,
		rep.Summary.TotalVulnerabilities,
		rep.Summary.BySeverity[types.SeverityCritical],
		rep.Summary.BySeverity[types.SeverityHigh],
		rep.Summary.BySeverity[types.SeverityMedium],
		rep.Summary.BySeverity[types.SeverityLow],
		rep.Summary.BySeverity[types.SeverityUnknown],
	)
	fmt.Fprintf(&b, "  upgrades available: %d\n", rep.Summary.UpgradesAvailable)
	fmt.Fprintf(&b, "  EOL runtimes: %d\n", rep.Summary.EOLRuntimes)
	b.WriteString("\n")

	// --- Per-ecosystem sections, sorted for determinism. ------------
	ecoKeys := make([]types.Ecosystem, 0, len(rep.Ecosystems))
	for k := range rep.Ecosystems {
		ecoKeys = append(ecoKeys, k)
	}
	sort.Slice(ecoKeys, func(i, j int) bool { return string(ecoKeys[i]) < string(ecoKeys[j]) })

	for _, eco := range ecoKeys {
		results := append([]types.EnrichedResult(nil), rep.Ecosystems[eco]...)
		// Sort results: highest severity first, then by name.
		sort.SliceStable(results, func(i, j int) bool {
			si := severityRank(results[i].MaxSeverity)
			sj := severityRank(results[j].MaxSeverity)
			if si != sj {
				return si < sj
			}
			return results[i].Package.Name < results[j].Package.Name
		})

		fmt.Fprintf(&b, "== %s ==\n", eco)
		writeTable(&b, results, color)
		b.WriteString("\n")
	}

	if len(ecoKeys) == 0 {
		b.WriteString("(no packages found)\n")
	}

	_, err := io.WriteString(w, b.String())
	if err != nil {
		return fmt.Errorf("report/text: write: %w", err)
	}
	return nil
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

// columnHeaders define both the title row and the column widths used
// for padding. Widths chosen to fit typical package names without
// truncation; long names overflow rather than mis-align numeric cols.
var columnHeaders = []struct {
	title string
	width int
}{
	{"NAME", 28},
	{"CURRENT", 12},
	{"LATEST", 12},
	{"SEV", 10},
	{"CVES", 6},
	{"EOL", 6},
	{"FIX", 14},
}

// writeTable renders the per-ecosystem table. Color, when enabled, is
// applied only to the SEV cell so column alignment is preserved (ANSI
// escapes are zero-width visually but non-zero in byte count, and the
// padding here uses byte width — applying color last keeps the visible
// columns aligned in a real terminal).
func writeTable(b *strings.Builder, results []types.EnrichedResult, color bool) {
	// Header row.
	for i, c := range columnHeaders {
		if i > 0 {
			b.WriteString("  ")
		}
		b.WriteString(padRight(c.title, c.width))
	}
	b.WriteString("\n")

	if len(results) == 0 {
		b.WriteString("  (no packages)\n")
		return
	}

	for _, res := range results {
		cves := fmt.Sprintf("%d", len(res.Vulnerabilities))
		eolCell := "-"
		if res.EOL != nil && res.EOL.EOL {
			eolCell = "yes"
		} else if res.EOL != nil {
			eolCell = "no"
		}
		fix := res.SuggestedFix
		if fix == "" {
			fix = "-"
		}
		sev := string(res.MaxSeverity)
		if sev == "" {
			sev = string(types.SeverityUnknown)
		}
		// No vulns ⇒ MaxSeverity defaults to UNKNOWN, but that reads as
		// "we couldn't determine"; render "-" to signal "nothing to score".
		if len(res.Vulnerabilities) == 0 {
			sev = "-"
		}
		sevPadded := padRight(sev, columnHeaders[3].width)
		if color && len(res.Vulnerabilities) > 0 {
			if c := severityColor(res.MaxSeverity); c != "" {
				sevPadded = c + padRight(sev, columnHeaders[3].width) + ansiReset
			}
		}

		cells := []string{
			padRight(res.Package.Name, columnHeaders[0].width),
			padRight(res.Package.Version, columnHeaders[1].width),
			padRight(res.LatestVersion, columnHeaders[2].width),
			sevPadded,
			padRight(cves, columnHeaders[4].width),
			padRight(eolCell, columnHeaders[5].width),
			padRight(fix, columnHeaders[6].width),
		}
		for i, cell := range cells {
			if i > 0 {
				b.WriteString("  ")
			}
			b.WriteString(cell)
		}
		b.WriteString("\n")
	}
}

// padRight pads s with spaces on the right to width. If s is already
// >= width it is returned unchanged (no truncation — readability beats
// strict alignment for occasional long names).
func padRight(s string, width int) string {
	if len(s) >= width {
		return s
	}
	return s + strings.Repeat(" ", width-len(s))
}
