package docx

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/i18n"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// loadT is a test helper that loads a translator and fails on error.
// Tests use lang="en" by default to preserve pre-i18n golden assertions.
func loadT(t *testing.T, lang string) *i18n.Translator {
	t.Helper()
	tr, err := i18n.Load(lang)
	if err != nil {
		t.Fatalf("i18n.Load(%q): %v", lang, err)
	}
	return tr
}

// sampleReport returns a small but non-trivial ScanReport useful for
// most assertions in this file.
func sampleReport() types.ScanReport {
	return types.ScanReport{
		GeneratedAt: time.Date(2026, 5, 24, 10, 0, 0, 0, time.UTC),
		ScanPath:    "/tmp/scan",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemComposer: {
				{
					Package: types.Package{
						Name: "laravel/framework", Version: "11.2.0", Ecosystem: types.EcosystemComposer,
						LockFile: "/tmp/scan/composer.lock",
					},
					LatestVersion:    "11.3.0",
					UpgradeAvailable: true,
					Vulnerabilities: []types.Vulnerability{
						{ID: "CVE-2024-1", Severity: types.SeverityCritical, CVSSScore: 9.8},
					},
					MaxSeverity:  types.SeverityCritical,
					SuggestedFix: "11.3.0",
				},
				{
					Package: types.Package{
						Name: "weird/<pkg>&\"name'", Version: "1.0.0", Ecosystem: types.EcosystemComposer,
						LockFile: "/tmp/scan/composer.lock",
					},
					LatestVersion: "1.0.0",
					MaxSeverity:   types.SeverityUnknown,
				},
			},
			types.EcosystemNPM: {
				{
					Package: types.Package{
						Name: "left-pad", Version: "1.3.0", Ecosystem: types.EcosystemNPM,
						LockFile: "/tmp/scan/package-lock.json",
					},
					LatestVersion: "1.3.0",
					MaxSeverity:   types.SeverityUnknown,
				},
			},
		},
		Summary: types.Summary{
			TotalPackages:        3,
			TotalVulnerabilities: 1,
			BySeverity: map[types.Severity]int{
				types.SeverityCritical: 1,
				types.SeverityUnknown:  2,
			},
			UpgradesAvailable: 1,
		},
	}
}

// renderToBytes renders with the default (English) translator.
func renderToBytes(t *testing.T, rep types.ScanReport) []byte {
	t.Helper()
	return renderToBytesLang(t, rep, "en")
}

// renderToBytesLang renders with the named locale.
func renderToBytesLang(t *testing.T, rep types.ScanReport, lang string) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := New(loadT(t, lang)).Render(&buf, rep); err != nil {
		t.Fatalf("Render(%s): %v", lang, err)
	}
	return buf.Bytes()
}

func TestExt(t *testing.T) {
	if got := New(loadT(t, "en")).Ext(); got != "docx" {
		t.Fatalf("Ext = %q, want %q", got, "docx")
	}
}

// TestNew_NilTranslator confirms the legacy nil-translator path falls
// back to English without panicking.
func TestNew_NilTranslator(t *testing.T) {
	var buf bytes.Buffer
	if err := New(nil).Render(&buf, sampleReport()); err != nil {
		t.Fatalf("Render(nil): %v", err)
	}
	if !bytes.HasPrefix(buf.Bytes(), []byte("PK\x03\x04")) {
		t.Fatal("nil-translator Render did not emit a zip")
	}
}

// TestRender_ZipMagic asserts the output begins with the ZIP local
// file header signature (PK\x03\x04). This is the cheapest validation
// that the file is at least a ZIP container.
func TestRender_ZipMagic(t *testing.T) {
	out := renderToBytes(t, sampleReport())
	if len(out) < 4 || string(out[:4]) != "PK\x03\x04" {
		t.Fatalf("output does not start with PK\\x03\\x04 magic; got %q", out[:min(len(out), 8)])
	}
}

// TestRender_AllPartsPresent unzips the output and asserts every part
// listed in docPartNames is present and non-empty.
func TestRender_AllPartsPresent(t *testing.T) {
	out := renderToBytes(t, sampleReport())
	zr, err := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	have := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		have[f.Name] = b
	}
	for _, name := range docPartNames {
		body, ok := have[name]
		if !ok {
			t.Errorf("missing part %q in DOCX", name)
			continue
		}
		if len(body) == 0 {
			t.Errorf("part %q is empty", name)
		}
	}
}

// TestRender_AllPartsParseXML asserts every part in the archive is
// well-formed XML. This is what Word/LibreOffice will do on open;
// well-formed parts are necessary (though not sufficient) for the file
// to open cleanly.
func TestRender_AllPartsParseXML(t *testing.T) {
	out := renderToBytes(t, sampleReport())
	zr, err := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		dec := xml.NewDecoder(rc)
		for {
			_, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				rc.Close()
				t.Fatalf("part %q is not well-formed XML: %v", f.Name, err)
			}
		}
		rc.Close()
	}
}

// TestRender_DocumentContainsContent asserts the rendered
// word/document.xml contains the title, ecosystem headings, package
// names, and table elements.
func TestRender_DocumentContainsContent(t *testing.T) {
	out := renderToBytes(t, sampleReport())
	body := extractDocumentXML(t, out)
	mustContain := []string{
		"libscan report",
		"composer.lock",
		"package-lock.json",
		"laravel/framework",
		// Visual polish: explicit column grid + repeating header row +
		// zebra shading + legend swatches must survive renders.
		"<w:tblGrid>",
		"<w:tblHeader/>",
		`w:fill="F2F2F2"`,
		// Severity legend labels appear independently of the detail tables.
		"MEDIUM", "LOW", "UNKNOWN",
		"left-pad",
		"<w:tbl>",
		"<w:tr>",
		"<w:tc>",
		// CRITICAL row should be shaded red.
		`w:fill="FF0000"`,
		// XML escaping must have neutralized the special chars in
		// "weird/<pkg>&\"name'".
		"weird/&lt;pkg&gt;&amp;&quot;name&apos;",
	}
	for _, s := range mustContain {
		if !strings.Contains(body, s) {
			t.Errorf("document.xml missing %q", s)
		}
	}
	// And the raw special chars must NOT leak into the body text.
	if strings.Contains(body, "<pkg>&\"name'") {
		t.Error("document.xml leaks unescaped special chars")
	}
}

// TestRender_EmptyReport ensures rendering a report with no ecosystems
// still produces a valid DOCX.
func TestRender_EmptyReport(t *testing.T) {
	rep := types.ScanReport{
		GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		ScanPath:    "/empty",
		Ecosystems:  map[types.Ecosystem][]types.EnrichedResult{},
		Summary:     types.Summary{BySeverity: map[types.Severity]int{}},
	}
	out := renderToBytes(t, rep)
	if string(out[:4]) != "PK\x03\x04" {
		t.Fatal("empty report did not produce a zip")
	}
	zr, err := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	for _, f := range zr.File {
		rc, _ := f.Open()
		dec := xml.NewDecoder(rc)
		for {
			_, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				rc.Close()
				t.Fatalf("empty-report part %q malformed: %v", f.Name, err)
			}
		}
		rc.Close()
	}
}

// TestRender_Deterministic asserts repeated renders of the same input
// produce identical bytes (important for golden-file diffing).
func TestRender_Deterministic(t *testing.T) {
	a := renderToBytes(t, sampleReport())
	b := renderToBytes(t, sampleReport())
	if !bytes.Equal(a, b) {
		t.Fatal("docx output is not deterministic")
	}
}

// TestEscapeXML covers the escaper's special-character behavior,
// including stripped control bytes.
func TestEscapeXML(t *testing.T) {
	cases := map[string]string{
		"a&b":      "a&amp;b",
		"<>":       "&lt;&gt;",
		`"'`:       "&quot;&apos;",
		"plain":    "plain",
		"\x01bad":  "bad",      // control char stripped
		"keep\tit": "keep\tit", // tab preserved
	}
	for in, want := range cases {
		if got := escapeXML(in); got != want {
			t.Errorf("escapeXML(%q) = %q, want %q", in, got, want)
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// extractPart pulls an arbitrary part out of a rendered DOCX byte
// stream by its archive name.
func extractPart(t *testing.T, out []byte, name string) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		return string(b)
	}
	t.Fatalf("%s not found", name)
	return ""
}

// extractDocumentXML pulls word/document.xml out of a rendered DOCX byte
// stream. Centralised so each new assertion test stays under five lines.
func extractDocumentXML(t *testing.T, out []byte) string {
	t.Helper()
	return extractPart(t, out, "word/document.xml")
}

// actionabilityReport is sampleReport extended with a BLOCK verdict,
// a KEV-listed vulnerability, EPSS scores, an UpgradeRiskClass, a
// DepKind, and a Warnings entry — i.e. all v0.2 actionability fields.
func actionabilityReport() types.ScanReport {
	rep := sampleReport()
	// Decorate the laravel/framework row (the only one with a vuln) so
	// the new columns have non-default values to assert on.
	composer := rep.Ecosystems[types.EcosystemComposer]
	composer[0].UpgradeRiskClass = "minor"
	composer[0].DepKind = "direct"
	composer[0].Vulnerabilities[0].EPSSScore = 0.87
	composer[0].Vulnerabilities[0].KEVListed = true
	rep.Ecosystems[types.EcosystemComposer] = composer
	rep.Verdict = types.Verdict{
		Decision:    "BLOCK",
		Reason:      "1 critical CVE meets BLOCK threshold",
		BlockCount:  1,
		ReviewCount: 0,
		SafeCount:   2,
		BlockCVSS:   9.0,
		WarnCVSS:    7.0,
	}
	rep.Warnings = []string{"EPSS API unreachable; using stale cache"}
	return rep
}

// TestRender_VerdictCard_BLOCK asserts the cover-page verdict card
// renders BLOCK with the red fill, includes the KPI literal text, and
// emits the reason as a bold paragraph.
func TestRender_VerdictCard_BLOCK(t *testing.T) {
	body := extractDocumentXML(t, renderToBytes(t, actionabilityReport()))
	// Verdict cell shaded red. (sampleReport also has a CRITICAL row
	// shaded red, but the BLOCK verdict's shading happens before any
	// severity row — assert presence is sufficient for the spec.)
	if !strings.Contains(body, `w:fill="FF0000"`) {
		t.Error("missing BLOCK verdict shading w:fill=FF0000")
	}
	// KPI literal text on the second row of the cover card (English
	// formatting per verdict.kpi).
	if !strings.Contains(body, "BLOCK: 1") {
		t.Errorf("KPI row missing literal 'BLOCK: 1'")
	}
	if !strings.Contains(body, "REVIEW: 0") || !strings.Contains(body, "SAFE: 2") {
		t.Errorf("KPI row missing REVIEW/SAFE counts")
	}
	// Verdict reason rendered as a bold paragraph (still carries the
	// run font hint between rPr open/close).
	if !strings.Contains(body, "1 critical CVE meets BLOCK threshold") {
		t.Errorf("verdict reason text missing")
	}
	if !strings.Contains(body, `<w:b/></w:rPr><w:t xml:space="preserve">1 critical CVE`) {
		t.Errorf("verdict reason not emitted as bold paragraph")
	}
}

// TestRender_VerdictCard_Colors asserts each Decision maps to its
// documented fill colour on the cover card.
func TestRender_VerdictCard_Colors(t *testing.T) {
	cases := []struct {
		decision string
		fill     string
	}{
		{"BLOCK", "FF0000"},
		{"REVIEW", "FFA500"},
		{"SAFE", "008000"},
	}
	for _, c := range cases {
		rep := sampleReport()
		// Strip the CRITICAL vuln so its severity row doesn't also
		// emit FF0000 — this isolates the verdict shading assertion.
		rep.Ecosystems = map[types.Ecosystem][]types.EnrichedResult{}
		rep.Verdict = types.Verdict{Decision: c.decision, Reason: c.decision + " case"}
		body := extractDocumentXML(t, renderToBytes(t, rep))
		if !strings.Contains(body, `w:fill="`+c.fill+`"`) {
			t.Errorf("decision %q: missing fill %q", c.decision, c.fill)
		}
	}
}

// TestRender_KEVColumn_Shading asserts the KEV cell is shaded yellow
// (FFFF00) for a row whose vulnerabilities include a KEV-listed CVE,
// and that the EPSS / Dep / Risk Class data renders in the row.
func TestRender_KEVColumn_Shading(t *testing.T) {
	body := extractDocumentXML(t, renderToBytes(t, actionabilityReport()))
	if !strings.Contains(body, `w:fill="FFFF00"`) {
		t.Error("missing KEV cell shading w:fill=FFFF00")
	}
	// Header labels are English (en.json table.col.*) — values stay raw.
	for _, want := range []string{"RISK", "EPSS", "KEV", "DEP", "minor", "direct", "0.87"} {
		if !strings.Contains(body, want) {
			t.Errorf("results table missing %q", want)
		}
	}
}

// TestRender_GridColCount asserts the per-section results table emits
// exactly len(tableHeaderKeys) <w:gridCol> entries. After the merge
// refactor, SEV/CVES, EOL/Cycle and FIX/RISK collapse into single
// stacked-line columns, bringing the total to 9.
func TestRender_GridColCount(t *testing.T) {
	body := extractDocumentXML(t, renderToBytes(t, actionabilityReport()))
	total := strings.Count(body, "<w:gridCol ")
	// cover verdict card = 1, legend = 2 * 5 (severityBuckets) = 10,
	// glossary table = 2 (term + definition columns).
	const coverAndLegend = 1 + 10 + 2
	sectionCols := total - coverAndLegend
	if sectionCols != 2*len(tableHeaderKeys) {
		t.Errorf("section gridCol count = %d, want %d (=2 sections * %d headers)",
			sectionCols, 2*len(tableHeaderKeys), len(tableHeaderKeys))
	}
	if len(tableHeaderKeys) != 9 {
		t.Errorf("tableHeaderKeys len = %d, want 9 (NAME CURRENT LATEST SEV/CVES EOL/Cycle FIX/RISK EPSS KEV DEP)", len(tableHeaderKeys))
	}
}

// TestRender_NoWarnings_NoEmptyBlock asserts an empty Warnings slice
// does not emit a stray "Warnings" heading or empty paragraph (clean
// scans keep the v0.1 cover layout).
func TestRender_NoWarnings_NoEmptyBlock(t *testing.T) {
	rep := sampleReport() // Warnings is nil
	body := extractDocumentXML(t, renderToBytes(t, rep))
	if strings.Contains(body, ">Warnings<") {
		t.Error("empty Warnings should not emit a 'Warnings' heading")
	}
}

// TestRender_Warnings_Italic asserts each Warnings entry is rendered as
// an italic paragraph, and the heading "Warnings" appears.
func TestRender_Warnings_Italic(t *testing.T) {
	body := extractDocumentXML(t, renderToBytes(t, actionabilityReport()))
	if !strings.Contains(body, "Warnings") {
		t.Error("Warnings heading missing")
	}
	// The italic-run signature now includes the font-hint child between
	// rPr open and the italic tag; assert the suffix that's invariant.
	if !strings.Contains(body, `<w:i/></w:rPr><w:t xml:space="preserve">EPSS API unreachable`) {
		t.Error("warning entry not emitted as italic paragraph")
	}
}

// TestRenderer_DocxLang is the T008 acceptance test: rendering in en/ja/vi
// must produce translated text in word/document.xml, the styles part must
// carry the East-Asian font hint only for CJK locales, and run-level rPr
// blocks must follow the same rule.
func TestRenderer_DocxLang(t *testing.T) {
	cases := []struct {
		lang             string
		wantBodyContains []string
		wantEastAsia     bool
	}{
		{
			lang: "en",
			wantBodyContains: []string{
				"libscan report",
				"CRITICAL", // severity legend label
			},
			wantEastAsia: false,
		},
		{
			lang: "ja",
			wantBodyContains: []string{
				"libscan レポート",
				"緊急", // severity.critical in ja
			},
			wantEastAsia: true,
		},
		{
			lang: "vi",
			wantBodyContains: []string{
				"Báo cáo libscan",
				"NGHIÊM TRỌNG", // severity.critical in vi
				"An toàn",      // Title-case verdict.safe (case-insensitive check below handles upper form too)
			},
			wantEastAsia: false,
		},
	}
	for _, c := range cases {
		c := c
		t.Run(c.lang, func(t *testing.T) {
			out := renderToBytesLang(t, actionabilityReport(), c.lang)
			body := extractDocumentXML(t, out)
			styles := extractPart(t, out, "word/styles.xml")

			for _, want := range c.wantBodyContains {
				// vi: tests assert raw UTF-8 strings (no escape) — they
				// must survive XML escapeXML untouched.
				if want == "An toàn" {
					// "An toàn" is "AN TOÀN" upper-cased in the locale;
					// case-insensitive containment.
					if !strings.Contains(strings.ToUpper(body), strings.ToUpper(want)) {
						t.Errorf("[%s] document.xml missing %q (case-insensitive)", c.lang, want)
					}
					continue
				}
				if !strings.Contains(body, want) {
					t.Errorf("[%s] document.xml missing %q", c.lang, want)
				}
			}

			// East-Asian font hint check on the styles part. For CJK
			// locales every style rPr must carry it; for Latin-only
			// locales it must be absent everywhere.
			eastAsiaInStyles := strings.Contains(styles, `w:eastAsia="`+cjkFontFamily+`"`)
			if c.wantEastAsia && !eastAsiaInStyles {
				t.Errorf("[%s] styles.xml missing eastAsia hint for %s", c.lang, cjkFontFamily)
			}
			if !c.wantEastAsia && eastAsiaInStyles {
				t.Errorf("[%s] styles.xml unexpectedly carries eastAsia hint", c.lang)
			}

			// Run-level rPr blocks in the body must follow the same
			// rule so explicit run overrides do not lose the hint.
			eastAsiaInBody := strings.Contains(body, `w:eastAsia="`+cjkFontFamily+`"`)
			if c.wantEastAsia && !eastAsiaInBody {
				t.Errorf("[%s] document.xml runs missing eastAsia hint", c.lang)
			}
			if !c.wantEastAsia && eastAsiaInBody {
				t.Errorf("[%s] document.xml runs unexpectedly carry eastAsia hint", c.lang)
			}

			// Always-on: Latin family hint must appear in styles for
			// every locale so plain-ASCII glyphs render consistently.
			if !strings.Contains(styles, `w:ascii="`+latinFontFamily+`"`) {
				t.Errorf("[%s] styles.xml missing Latin font family %q", c.lang, latinFontFamily)
			}
		})
	}
}

// eolCellReport builds a minimal report whose single result carries
// the provided EOLStatus, so a test can extract document.xml and
// assert on the rendered EOL cell text.
func eolCellReport(eol *types.EOLStatus) types.ScanReport {
	return types.ScanReport{
		GeneratedAt: time.Date(2026, 5, 25, 0, 0, 0, 0, time.UTC),
		ScanPath:    "/tmp/scan",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemComposer: {
				{
					Package: types.Package{
						Name: "runtime/x", Version: "1.0.0", Ecosystem: types.EcosystemComposer,
						LockFile: "/tmp/scan/composer.lock",
					},
					LatestVersion: "1.0.0",
					MaxSeverity:   types.SeverityUnknown,
					EOL:           eol,
				},
			},
		},
		Summary: types.Summary{BySeverity: map[types.Severity]int{}},
	}
}

// TestDocxRenderEOLCell_AllCases exercises the 4-case EOL cell logic
// added in T007: no data, parseable date, EOL flag, supported.
func TestDocxRenderEOLCell_AllCases(t *testing.T) {
	cases := []struct {
		name string
		eol  *types.EOLStatus
		want string // substring that must appear in document.xml
	}{
		{"no-data-nil", nil, ""},
		{"no-data-empty-product", &types.EOLStatus{}, ""},
		{"parseable-date", &types.EOLStatus{Product: "php", EOLDate: "2026-12-31"}, "2026-12-31"},
		{"unparseable-date-with-eol-flag", &types.EOLStatus{Product: "php", EOLDate: "soon", EOL: true}, "EOL"},
		{"eol-flag-no-date", &types.EOLStatus{Product: "php", EOL: true}, "EOL"},
		{"supported", &types.EOLStatus{Product: "php"}, "supported"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			body := extractDocumentXML(t, renderToBytes(t, eolCellReport(c.eol)))
			if c.want == "" {
				return // just renders fine, nothing specific to assert
			}
			if !strings.Contains(body, c.want) {
				t.Errorf("EOL cell missing %q in document.xml", c.want)
			}
		})
	}
}

// TestDocxSort_ExpiredFirst asserts the runtime sort moves the most
// urgent (UrgencyRank=Expired) result to the top of its section, ahead
// of rows with lower urgency even when they carry higher severity.
func TestDocxSort_ExpiredFirst(t *testing.T) {
	rep := types.ScanReport{
		GeneratedAt: time.Date(2026, 5, 25, 0, 0, 0, 0, time.UTC),
		ScanPath:    "/tmp/scan",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemComposer: {
				{
					Package:     types.Package{Name: "alpha/critical", Version: "1.0.0", Ecosystem: types.EcosystemComposer, LockFile: "/tmp/scan/composer.lock"},
					MaxSeverity: types.SeverityCritical,
					UrgencyRank: int(types.UrgencySupported),
				},
				{
					Package:     types.Package{Name: "zeta/expired", Version: "1.0.0", Ecosystem: types.EcosystemComposer, LockFile: "/tmp/scan/composer.lock"},
					MaxSeverity: types.SeverityLow,
					UrgencyRank: int(types.UrgencyExpired),
				},
			},
		},
		Summary: types.Summary{BySeverity: map[types.Severity]int{}},
	}
	body := extractDocumentXML(t, renderToBytes(t, rep))
	expiredIdx := strings.Index(body, "zeta/expired")
	criticalIdx := strings.Index(body, "alpha/critical")
	if expiredIdx < 0 || criticalIdx < 0 {
		t.Fatalf("rows missing from body (expired=%d critical=%d)", expiredIdx, criticalIdx)
	}
	if expiredIdx > criticalIdx {
		t.Errorf("expired row not sorted first: expired@%d critical@%d", expiredIdx, criticalIdx)
	}
}

// TestDocxSummaryLine_FullTemplate asserts the summary line uses the
// "full" template (with the months figure) when the warn window appears
// to have been active (any Warn/Supported row present).
func TestDocxSummaryLine_FullTemplate(t *testing.T) {
	rep := sampleReport()
	rep.Summary.EOLExpired = 1
	rep.Summary.EOLWarnSoon = 2
	rep.Summary.EOLSupported = 3
	rep.Summary.EOLUnknown = 4
	body := extractDocumentXML(t, renderToBytes(t, rep))
	// total = expired + warn = 3. The literal "<" from the locale string
	// is XML-escaped to "&lt;" when written into the run text node.
	want := "3 EOL runtimes (1 expired, 2 warn in &lt;6mo, 4 unknown)"
	if !strings.Contains(body, want) {
		t.Errorf("document.xml missing full breakdown line %q", want)
	}
}

// TestDocxSummaryLine_NoWarnTemplate asserts the "noWarn" template is
// used when no row hits the Warn or Supported bucket (warnMonths<=0).
func TestDocxSummaryLine_NoWarnTemplate(t *testing.T) {
	rep := sampleReport()
	rep.Summary.EOLExpired = 2
	rep.Summary.EOLWarnSoon = 0
	rep.Summary.EOLSupported = 0
	rep.Summary.EOLUnknown = 5
	body := extractDocumentXML(t, renderToBytes(t, rep))
	want := "2 EOL runtimes (2 expired, 5 unknown)"
	if !strings.Contains(body, want) {
		t.Errorf("document.xml missing noWarn breakdown line %q", want)
	}
	// And it must NOT contain the "warn in <" fragment from the full
	// template — confirms the branch decision worked.
	if strings.Contains(body, "warn in &lt;") {
		t.Error("noWarn report unexpectedly rendered the 'warn in <Xmo' fragment")
	}
}
