// Package pdf implements a stdlib-only PDF 1.4 renderer for
// ScanReport. The output is a minimal but spec-conformant PDF
// containing the scan report as plain text laid out across one or more
// pages.
//
// Why hand-rolled: per the task constraints, no third-party PDF library
// (e.g. gofpdf, unidoc) may be imported. PDF 1.4's text rendering
// requirements are modest enough that a single file is sufficient.
//
// What's emitted:
//   - %PDF-1.4 header + binary marker comment (helps file(1) detect).
//   - Catalog -> Pages -> N Page objects.
//   - One built-in Helvetica font (no embedding).
//   - One Content stream per page using BT/ET text objects.
//   - Cross-reference (xref) table + trailer + startxref + %%EOF.
//
// The renderer is deterministic for a given report (no timestamps in
// the trailer, no document ID derived from time).
package pdf

import (
	"bytes"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/vocweb/libscan-cli/src/internal/report"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// renderer is the concrete implementation; exported only via New.
type renderer struct{}

// New returns a PDF Renderer.
func New() report.Renderer { return &renderer{} }

// Ext implements report.Renderer.
func (renderer) Ext() string { return "pdf" }

// Page geometry: US Letter (612x792 pt) with 1-inch (72pt) margins.
const (
	pageWidth    = 612
	pageHeight   = 792
	marginLeft   = 72
	marginTop    = 720 // y origin from bottom; 792-72.
	marginBottom = 72
	lineHeight   = 14
	fontSize     = 10
)

// linesPerPage is how many lines fit between the top and bottom margin
// at lineHeight points per line.
const linesPerPage = (marginTop - marginBottom) / lineHeight

// severityRank gives lower numbers to higher severities.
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
func (renderer) Render(w io.Writer, rep types.ScanReport) error {
	lines := buildLines(rep)
	pages := paginate(lines, linesPerPage)
	if len(pages) == 0 {
		// Always emit at least one page so the PDF is structurally valid.
		pages = [][]string{{""}}
	}

	// PDF object model:
	//   1: Catalog
	//   2: Pages
	//   3: Font (Helvetica)
	//   4..(3+N): Page objects
	//   (4+N)..(3+2N): Content streams
	//
	// We emit objects sequentially into a buffer, recording the byte
	// offset of each so we can write the xref table afterwards.

	var body bytes.Buffer
	body.WriteString("%PDF-1.4\n")
	// Binary marker: four high-bit bytes in a comment. Some PDF tools
	// (file(1), poppler) heuristically use this to confirm the file is
	// not text-only.
	body.WriteString("%\xE2\xE3\xCF\xD3\n")

	n := len(pages)
	totalObjects := 3 + 2*n
	offsets := make([]int, totalObjects+1) // 1-indexed

	pagesObjID := 2
	fontObjID := 3
	pageObjIDs := make([]int, n)
	contentObjIDs := make([]int, n)
	for i := 0; i < n; i++ {
		pageObjIDs[i] = 4 + i
		contentObjIDs[i] = 4 + n + i
	}

	// --- Object 1: Catalog ------------------------------------------
	offsets[1] = body.Len()
	fmt.Fprintf(&body, "1 0 obj\n<< /Type /Catalog /Pages %d 0 R >>\nendobj\n", pagesObjID)

	// --- Object 2: Pages --------------------------------------------
	offsets[2] = body.Len()
	body.WriteString("2 0 obj\n<< /Type /Pages /Count ")
	fmt.Fprintf(&body, "%d /Kids [", n)
	for i, id := range pageObjIDs {
		if i > 0 {
			body.WriteByte(' ')
		}
		fmt.Fprintf(&body, "%d 0 R", id)
	}
	body.WriteString("] >>\nendobj\n")

	// --- Object 3: Font ---------------------------------------------
	offsets[3] = body.Len()
	body.WriteString("3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n")

	// --- Page objects -----------------------------------------------
	for i, id := range pageObjIDs {
		offsets[id] = body.Len()
		fmt.Fprintf(&body,
			"%d 0 obj\n<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d %d] "+
				"/Resources << /Font << /F1 %d 0 R >> >> /Contents %d 0 R >>\nendobj\n",
			id, pagesObjID, pageWidth, pageHeight, fontObjID, contentObjIDs[i])
	}

	// --- Content streams --------------------------------------------
	for i, id := range contentObjIDs {
		stream := buildContentStream(pages[i])
		offsets[id] = body.Len()
		fmt.Fprintf(&body, "%d 0 obj\n<< /Length %d >>\nstream\n", id, len(stream))
		body.WriteString(stream)
		body.WriteString("\nendstream\nendobj\n")
	}

	// --- xref -------------------------------------------------------
	xrefOffset := body.Len()
	fmt.Fprintf(&body, "xref\n0 %d\n", totalObjects+1)
	// Object 0 is always the free-list head.
	body.WriteString("0000000000 65535 f \n")
	for i := 1; i <= totalObjects; i++ {
		fmt.Fprintf(&body, "%010d 00000 n \n", offsets[i])
	}

	// --- trailer ----------------------------------------------------
	fmt.Fprintf(&body, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n",
		totalObjects+1, xrefOffset)

	if _, err := w.Write(body.Bytes()); err != nil {
		return fmt.Errorf("report/pdf: write: %w", err)
	}
	return nil
}

// buildContentStream constructs a PDF content stream that renders the
// given text lines using the F1 font (Helvetica) set up in the page's
// Resources dictionary.
//
// The text matrix is positioned at (marginLeft, marginTop). Each line
// drops by lineHeight points via T* (next-line operator).
func buildContentStream(lines []string) string {
	var b strings.Builder
	b.WriteString("BT\n")
	fmt.Fprintf(&b, "/F1 %d Tf\n", fontSize)
	fmt.Fprintf(&b, "%d TL\n", lineHeight) // leading for T*
	fmt.Fprintf(&b, "%d %d Td\n", marginLeft, marginTop)
	for i, line := range lines {
		if i > 0 {
			b.WriteString("T*\n")
		}
		b.WriteByte('(')
		b.WriteString(escapePDFString(line))
		b.WriteString(") Tj\n")
	}
	b.WriteString("ET\n")
	return b.String()
}

// escapePDFString escapes a string for inclusion inside a PDF literal
// string ( ... ). Per PDF 1.7 §7.3.4.2 the characters that must be
// escaped are \, (, and ). Non-ASCII bytes are passed through as-is —
// the WinAnsi encoding declared on the font handles the mapping for
// Latin-1 codepoints. Bytes that fall outside the WinAnsi printable
// range are replaced with '?'  so the literal stays balanced.
func escapePDFString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			b.WriteString(`\\`)
		case '(':
			b.WriteString(`\(`)
		case ')':
			b.WriteString(`\)`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 || c == 0x7f {
				b.WriteByte('?')
				continue
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}

// buildLines turns a ScanReport into the flat list of text lines that
// will be paginated and drawn. The layout mirrors the text renderer's
// general shape but is intentionally simpler so it survives PDF's
// fixed-width line model.
func buildLines(rep types.ScanReport) []string {
	var lines []string
	lines = append(lines, "libscan report")
	lines = append(lines, fmt.Sprintf("Scan path: %s", rep.ScanPath))
	lines = append(lines, fmt.Sprintf("Generated: %s",
		rep.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z")))
	lines = append(lines, fmt.Sprintf(
		"Totals: %d packages, %d vulns (CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d UNKNOWN=%d)",
		rep.Summary.TotalPackages,
		rep.Summary.TotalVulnerabilities,
		rep.Summary.BySeverity[types.SeverityCritical],
		rep.Summary.BySeverity[types.SeverityHigh],
		rep.Summary.BySeverity[types.SeverityMedium],
		rep.Summary.BySeverity[types.SeverityLow],
		rep.Summary.BySeverity[types.SeverityUnknown],
	))
	lines = append(lines, fmt.Sprintf("Upgrades available: %d", rep.Summary.UpgradesAvailable))
	lines = append(lines, fmt.Sprintf("EOL runtimes: %d", rep.Summary.EOLRuntimes))
	lines = append(lines, "")

	ecoKeys := make([]types.Ecosystem, 0, len(rep.Ecosystems))
	for k := range rep.Ecosystems {
		ecoKeys = append(ecoKeys, k)
	}
	sort.Slice(ecoKeys, func(i, j int) bool { return string(ecoKeys[i]) < string(ecoKeys[j]) })

	if len(ecoKeys) == 0 {
		lines = append(lines, "(no packages found)")
		return lines
	}

	for _, eco := range ecoKeys {
		lines = append(lines, fmt.Sprintf("== %s ==", eco))
		results := append([]types.EnrichedResult(nil), rep.Ecosystems[eco]...)
		sort.SliceStable(results, func(i, j int) bool {
			si := severityRank(results[i].MaxSeverity)
			sj := severityRank(results[j].MaxSeverity)
			if si != sj {
				return si < sj
			}
			return results[i].Package.Name < results[j].Package.Name
		})
		lines = append(lines, fmt.Sprintf("%-30s %-12s %-12s %-10s %-6s %-6s %s",
			"NAME", "CURRENT", "LATEST", "SEV", "CVES", "EOL", "FIX"))
		if len(results) == 0 {
			lines = append(lines, "  (no packages)")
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
			if len(res.Vulnerabilities) == 0 {
				sev = "-"
			}
			lines = append(lines, fmt.Sprintf("%-30s %-12s %-12s %-10s %-6s %-6s %s",
				truncate(res.Package.Name, 30),
				truncate(res.Package.Version, 12),
				truncate(res.LatestVersion, 12),
				sev, cves, eolCell, fix))
		}
		lines = append(lines, "")
	}
	return lines
}

// truncate clips s to at most n bytes, appending no ellipsis (the
// caller's padded format string handles spacing).
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 0 {
		return ""
	}
	return s[:n]
}

// paginate splits lines into chunks of at most perPage entries.
// Returns nil when lines is empty so the caller can synthesise a blank
// page.
func paginate(lines []string, perPage int) [][]string {
	if perPage <= 0 {
		perPage = 1
	}
	if len(lines) == 0 {
		return nil
	}
	var pages [][]string
	for i := 0; i < len(lines); i += perPage {
		end := i + perPage
		if end > len(lines) {
			end = len(lines)
		}
		pages = append(pages, lines[i:end])
	}
	return pages
}
