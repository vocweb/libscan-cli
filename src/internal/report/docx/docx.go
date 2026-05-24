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
package docx

import (
	"archive/zip"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/vocweb/libscan-cli/src/internal/report"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// renderer is the concrete implementation; exported only via New.
type renderer struct{}

// New returns a DOCX Renderer.
func New() report.Renderer { return &renderer{} }

// Ext implements report.Renderer.
func (renderer) Ext() string { return "docx" }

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
func (renderer) Render(w io.Writer, rep types.ScanReport) error {
	zw := zip.NewWriter(w)

	// Order matters only for deterministic byte output, not for
	// validity. Use the canonical order from docPartNames.
	body, err := buildDocumentXML(rep)
	if err != nil {
		return fmt.Errorf("report/docx: build document.xml: %w", err)
	}
	parts := map[string]string{
		"[Content_Types].xml":          contentTypesXML,
		"_rels/.rels":                  packageRelsXML,
		"word/_rels/document.xml.rels": documentRelsXML,
		"word/styles.xml":              stylesXML,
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

// buildDocumentXML constructs the body of word/document.xml for the
// given report. It uses a strings.Builder rather than encoding/xml
// marshaling because the WordprocessingML schema requires a specific
// element ordering and namespace prefix style that's awkward to express
// with struct tags; manual emission with explicit escaping is simpler
// and easier to audit.
func buildDocumentXML(rep types.ScanReport) (string, error) {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n")
	b.WriteString(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">` + "\n")
	b.WriteString(`<w:body>` + "\n")

	// --- Title -------------------------------------------------------
	writeStyledParagraph(&b, "Title", "libscan report")

	// --- Summary lines ----------------------------------------------
	writeParagraph(&b, fmt.Sprintf("Scan path: %s", rep.ScanPath))
	writeParagraph(&b, fmt.Sprintf("Generated: %s",
		rep.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z")))
	writeParagraph(&b, fmt.Sprintf(
		"Totals: %d packages, %d vulnerabilities (CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d UNKNOWN=%d)",
		rep.Summary.TotalPackages,
		rep.Summary.TotalVulnerabilities,
		rep.Summary.BySeverity[types.SeverityCritical],
		rep.Summary.BySeverity[types.SeverityHigh],
		rep.Summary.BySeverity[types.SeverityMedium],
		rep.Summary.BySeverity[types.SeverityLow],
		rep.Summary.BySeverity[types.SeverityUnknown],
	))
	writeParagraph(&b, fmt.Sprintf("Upgrades available: %d", rep.Summary.UpgradesAvailable))
	writeParagraph(&b, fmt.Sprintf("EOL runtimes: %d", rep.Summary.EOLRuntimes))

	// --- Per-ecosystem sections, sorted for determinism. ------------
	ecoKeys := make([]types.Ecosystem, 0, len(rep.Ecosystems))
	for k := range rep.Ecosystems {
		ecoKeys = append(ecoKeys, k)
	}
	sort.Slice(ecoKeys, func(i, j int) bool { return string(ecoKeys[i]) < string(ecoKeys[j]) })

	if len(ecoKeys) == 0 {
		writeParagraph(&b, "(no packages found)")
	}
	for _, eco := range ecoKeys {
		writeStyledParagraph(&b, "Heading1", string(eco))
		results := append([]types.EnrichedResult(nil), rep.Ecosystems[eco]...)
		sort.SliceStable(results, func(i, j int) bool {
			si := severityRank(results[i].MaxSeverity)
			sj := severityRank(results[j].MaxSeverity)
			if si != sj {
				return si < sj
			}
			return results[i].Package.Name < results[j].Package.Name
		})
		writeResultsTable(&b, results)
	}

	// sectPr keeps Word happy about page geometry; even though the
	// schema technically permits omitting it, real-world Word adds a
	// validation warning when it's missing.
	b.WriteString(`<w:sectPr><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720" w:gutter="0"/></w:sectPr>` + "\n")
	b.WriteString(`</w:body>` + "\n")
	b.WriteString(`</w:document>` + "\n")
	return b.String(), nil
}

// writeParagraph emits a default-styled paragraph with the given text.
func writeParagraph(b *strings.Builder, text string) {
	b.WriteString(`<w:p><w:r><w:t xml:space="preserve">`)
	b.WriteString(escapeXML(text))
	b.WriteString(`</w:t></w:r></w:p>` + "\n")
}

// writeStyledParagraph emits a paragraph with an explicit <w:pStyle>.
func writeStyledParagraph(b *strings.Builder, style, text string) {
	b.WriteString(`<w:p><w:pPr><w:pStyle w:val="`)
	b.WriteString(escapeXMLAttr(style))
	b.WriteString(`"/></w:pPr><w:r><w:t xml:space="preserve">`)
	b.WriteString(escapeXML(text))
	b.WriteString(`</w:t></w:r></w:p>` + "\n")
}

// tableHeaders is the column order used by the per-ecosystem table.
var tableHeaders = []string{"Name", "Current", "Latest", "Severity", "CVEs", "EOL", "Fix"}

// writeResultsTable writes a <w:tbl> with a header row plus one row
// per EnrichedResult. The SEV cell is shaded by severity.
func writeResultsTable(b *strings.Builder, results []types.EnrichedResult) {
	b.WriteString(`<w:tbl>` + "\n")
	// Table properties: full-width, single-pixel borders.
	b.WriteString(`<w:tblPr>` +
		`<w:tblW w:w="5000" w:type="pct"/>` +
		`<w:tblBorders>` +
		`<w:top w:val="single" w:sz="4" w:color="auto"/>` +
		`<w:left w:val="single" w:sz="4" w:color="auto"/>` +
		`<w:bottom w:val="single" w:sz="4" w:color="auto"/>` +
		`<w:right w:val="single" w:sz="4" w:color="auto"/>` +
		`<w:insideH w:val="single" w:sz="4" w:color="auto"/>` +
		`<w:insideV w:val="single" w:sz="4" w:color="auto"/>` +
		`</w:tblBorders>` +
		`</w:tblPr>` + "\n")

	// Header row.
	b.WriteString(`<w:tr>`)
	for _, h := range tableHeaders {
		writeCell(b, h, "DDDDDD", true)
	}
	b.WriteString(`</w:tr>` + "\n")

	if len(results) == 0 {
		b.WriteString(`<w:tr>`)
		writeCell(b, "(no packages)", "", false)
		for i := 1; i < len(tableHeaders); i++ {
			writeCell(b, "", "", false)
		}
		b.WriteString(`</w:tr>` + "\n")
		b.WriteString(`</w:tbl>` + "\n")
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
		sevShade := severityShading(res.MaxSeverity)
		if len(res.Vulnerabilities) == 0 {
			sev = "-"
			sevShade = ""
		}

		b.WriteString(`<w:tr>`)
		writeCell(b, res.Package.Name, "", false)
		writeCell(b, res.Package.Version, "", false)
		writeCell(b, res.LatestVersion, "", false)
		writeCell(b, sev, sevShade, false)
		writeCell(b, cves, "", false)
		writeCell(b, eolCell, "", false)
		writeCell(b, fix, "", false)
		b.WriteString(`</w:tr>` + "\n")
	}
	b.WriteString(`</w:tbl>` + "\n")
}

// writeCell emits one <w:tc>. fill is a 6-hex-char color or empty;
// bold marks the run as bold (used for header cells).
func writeCell(b *strings.Builder, text, fill string, bold bool) {
	b.WriteString(`<w:tc>`)
	b.WriteString(`<w:tcPr>`)
	if fill != "" {
		b.WriteString(`<w:shd w:val="clear" w:color="auto" w:fill="`)
		b.WriteString(escapeXMLAttr(fill))
		b.WriteString(`"/>`)
	}
	b.WriteString(`</w:tcPr>`)
	b.WriteString(`<w:p><w:r>`)
	if bold {
		b.WriteString(`<w:rPr><w:b/></w:rPr>`)
	}
	b.WriteString(`<w:t xml:space="preserve">`)
	b.WriteString(escapeXML(text))
	b.WriteString(`</w:t></w:r></w:p>`)
	b.WriteString(`</w:tc>`)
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
