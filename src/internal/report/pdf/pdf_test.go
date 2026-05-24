package pdf

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/types"
)

func sampleReport() types.ScanReport {
	return types.ScanReport{
		GeneratedAt: time.Date(2026, 5, 24, 10, 0, 0, 0, time.UTC),
		ScanPath:    "/tmp/scan",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemComposer: {
				{
					Package:       types.Package{Name: "laravel/framework", Version: "11.2.0", Ecosystem: types.EcosystemComposer},
					LatestVersion: "11.3.0",
					Vulnerabilities: []types.Vulnerability{
						{ID: "CVE-2024-1", Severity: types.SeverityCritical},
					},
					MaxSeverity:  types.SeverityCritical,
					SuggestedFix: "11.3.0",
				},
				{
					Package:       types.Package{Name: "pkg/with(parens)\\back", Version: "1.0.0", Ecosystem: types.EcosystemComposer},
					LatestVersion: "1.0.0",
					MaxSeverity:   types.SeverityUnknown,
				},
			},
		},
		Summary: types.Summary{
			TotalPackages:        2,
			TotalVulnerabilities: 1,
			BySeverity: map[types.Severity]int{
				types.SeverityCritical: 1,
			},
		},
	}
}

func render(t *testing.T, rep types.ScanReport) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := New().Render(&buf, rep); err != nil {
		t.Fatalf("Render: %v", err)
	}
	return buf.Bytes()
}

func TestExt(t *testing.T) {
	if got := New().Ext(); got != "pdf" {
		t.Fatalf("Ext = %q, want %q", got, "pdf")
	}
}

// TestRender_Header asserts the output begins with %PDF-1.4.
func TestRender_Header(t *testing.T) {
	out := render(t, sampleReport())
	if !bytes.HasPrefix(out, []byte("%PDF-1.4")) {
		t.Fatalf("output does not start with %%PDF-1.4; got %q", out[:min(len(out), 16)])
	}
}

// TestRender_HasEOF asserts the trailer ends with %%EOF.
func TestRender_HasEOF(t *testing.T) {
	out := render(t, sampleReport())
	if !bytes.Contains(out, []byte("%%EOF")) {
		t.Fatal("output missing EOF marker")
	}
	// %%EOF should be near the end (PDF spec: within the last 1024
	// bytes). We check it's the last non-whitespace token.
	trimmed := bytes.TrimRight(out, "\n\r ")
	if !bytes.HasSuffix(trimmed, []byte("%%EOF")) {
		t.Fatalf("%%EOF is not the trailing marker; tail = %q",
			trimmed[max(0, len(trimmed)-32):])
	}
}

// TestRender_HasXref asserts the file contains an xref table and a
// startxref pointer.
func TestRender_HasXref(t *testing.T) {
	out := render(t, sampleReport())
	if !bytes.Contains(out, []byte("\nxref\n")) {
		t.Error("output missing xref section")
	}
	if !bytes.Contains(out, []byte("\nstartxref\n")) {
		t.Error("output missing startxref")
	}
	if !bytes.Contains(out, []byte("\ntrailer\n")) {
		t.Error("output missing trailer")
	}
}

// TestRender_XrefOffsetCorrect parses the startxref value and verifies
// it points at a line beginning with "xref".
func TestRender_XrefOffsetCorrect(t *testing.T) {
	out := render(t, sampleReport())
	idx := bytes.Index(out, []byte("startxref\n"))
	if idx < 0 {
		t.Fatal("no startxref")
	}
	rest := out[idx+len("startxref\n"):]
	nl := bytes.IndexByte(rest, '\n')
	if nl < 0 {
		t.Fatal("startxref has no value line")
	}
	var off int
	if _, err := fmt.Sscanf(string(rest[:nl]), "%d", &off); err != nil {
		t.Fatalf("parse startxref: %v", err)
	}
	if off < 0 || off >= len(out) {
		t.Fatalf("startxref offset %d out of range (len=%d)", off, len(out))
	}
	if !bytes.HasPrefix(out[off:], []byte("xref\n")) {
		t.Fatalf("startxref does not point at xref keyword; got %q",
			out[off:min(off+10, len(out))])
	}
}

// TestRender_ContainsContent confirms package names appear in the
// content stream.
func TestRender_ContainsContent(t *testing.T) {
	out := render(t, sampleReport())
	s := string(out)
	for _, want := range []string{
		"libscan report",
		"laravel/framework",
		"composer",
		// Escaped parens and backslash from the special-char package name.
		`pkg/with\(parens\)\\back`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("output missing %q", want)
		}
	}
	// The raw "(" / ")" from the special name must not leak unescaped
	// into the literal — they would unbalance the string.
	if strings.Contains(s, "with(parens)") {
		t.Error("unescaped parens leaked into PDF literal")
	}
}

// TestRender_EmptyReport renders a report with no ecosystems.
func TestRender_EmptyReport(t *testing.T) {
	rep := types.ScanReport{
		GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		ScanPath:    "/empty",
		Ecosystems:  map[types.Ecosystem][]types.EnrichedResult{},
		Summary:     types.Summary{BySeverity: map[types.Severity]int{}},
	}
	out := render(t, rep)
	if !bytes.HasPrefix(out, []byte("%PDF-1.4")) {
		t.Fatal("empty report missing header")
	}
	if !bytes.Contains(out, []byte("%%EOF")) {
		t.Fatal("empty report missing EOF marker")
	}
	// The literal parens are PDF-escaped in the content stream.
	if !bytes.Contains(out, []byte(`\(no packages found\)`)) {
		t.Error("empty report should announce no packages")
	}
}

// TestRender_LargeReport spans multiple pages and verifies the Pages
// object reports the right Count.
func TestRender_LargeReport(t *testing.T) {
	results := make([]types.EnrichedResult, 0, 500)
	for i := 0; i < 500; i++ {
		results = append(results, types.EnrichedResult{
			Package: types.Package{
				Name:      fmt.Sprintf("pkg-%03d", i),
				Version:   "1.0.0",
				Ecosystem: types.EcosystemNPM,
			},
			LatestVersion: "1.0.0",
			MaxSeverity:   types.SeverityUnknown,
		})
	}
	rep := types.ScanReport{
		GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		ScanPath:    "/big",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemNPM: results,
		},
		Summary: types.Summary{
			TotalPackages: 500,
			BySeverity:    map[types.Severity]int{},
		},
	}
	out := render(t, rep)
	if !bytes.HasPrefix(out, []byte("%PDF-1.4")) {
		t.Fatal("large report missing header")
	}
	if !bytes.Contains(out, []byte("%%EOF")) {
		t.Fatal("large report missing EOF marker")
	}
	// 500 rows + header/spacing > linesPerPage ~ 46, so we expect
	// multiple pages.
	if !bytes.Contains(out, []byte("/Count ")) {
		t.Fatal("Pages object missing /Count")
	}
	var count int
	idx := bytes.Index(out, []byte("/Count "))
	if _, err := fmt.Sscanf(string(out[idx+len("/Count "):]), "%d", &count); err != nil {
		t.Fatalf("parse /Count: %v", err)
	}
	if count < 2 {
		t.Errorf("expected >=2 pages for large report, got %d", count)
	}
}

// TestRender_Deterministic asserts repeated renders produce identical
// bytes.
func TestRender_Deterministic(t *testing.T) {
	a := render(t, sampleReport())
	b := render(t, sampleReport())
	if !bytes.Equal(a, b) {
		t.Fatal("pdf output is not deterministic")
	}
}

// TestEscapePDFString exercises the literal-string escaper.
func TestEscapePDFString(t *testing.T) {
	cases := map[string]string{
		`a(b)c`:  `a\(b\)c`,
		`back\\`: `back\\\\`,
		"tab\t":  `tab\t`,
		"nl\n":   `nl\n`,
		"\x01x":  `?x`,
		"plain":  `plain`,
	}
	for in, want := range cases {
		if got := escapePDFString(in); got != want {
			t.Errorf("escapePDFString(%q) = %q, want %q", in, got, want)
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
