package docx

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/types"
)

// sampleReport returns a small but non-trivial ScanReport useful for
// most assertions in this file.
func sampleReport() types.ScanReport {
	return types.ScanReport{
		GeneratedAt: time.Date(2026, 5, 24, 10, 0, 0, 0, time.UTC),
		ScanPath:    "/tmp/scan",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemComposer: {
				{
					Package:          types.Package{Name: "laravel/framework", Version: "11.2.0", Ecosystem: types.EcosystemComposer},
					LatestVersion:    "11.3.0",
					UpgradeAvailable: true,
					Vulnerabilities: []types.Vulnerability{
						{ID: "CVE-2024-1", Severity: types.SeverityCritical, CVSSScore: 9.8},
					},
					MaxSeverity:  types.SeverityCritical,
					SuggestedFix: "11.3.0",
				},
				{
					Package:       types.Package{Name: "weird/<pkg>&\"name'", Version: "1.0.0", Ecosystem: types.EcosystemComposer},
					LatestVersion: "1.0.0",
					MaxSeverity:   types.SeverityUnknown,
				},
			},
			types.EcosystemNPM: {
				{
					Package:       types.Package{Name: "left-pad", Version: "1.3.0", Ecosystem: types.EcosystemNPM},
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

func renderToBytes(t *testing.T, rep types.ScanReport) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := New().Render(&buf, rep); err != nil {
		t.Fatalf("Render: %v", err)
	}
	return buf.Bytes()
}

func TestExt(t *testing.T) {
	if got := New().Ext(); got != "docx" {
		t.Fatalf("Ext = %q, want %q", got, "docx")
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
	zr, err := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	var body string
	for _, f := range zr.File {
		if f.Name != "word/document.xml" {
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
		body = string(b)
	}
	if body == "" {
		t.Fatal("word/document.xml not found in archive")
	}
	mustContain := []string{
		"libscan report",
		"composer",
		"npm",
		"laravel/framework",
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
		"a&b":       "a&amp;b",
		"<>":        "&lt;&gt;",
		`"'`:        "&quot;&apos;",
		"plain":     "plain",
		"\x01bad":   "bad",        // control char stripped
		"keep\tit":  "keep\tit",   // tab preserved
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
