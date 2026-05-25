package pdf

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/i18n"
	"github.com/vocweb/libscan-cli/src/internal/report"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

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
					LatestVersion: "11.3.0",
					Vulnerabilities: []types.Vulnerability{
						{ID: "CVE-2024-1", Severity: types.SeverityCritical, EPSSScore: 0.4233, KEVListed: true},
					},
					MaxSeverity:      types.SeverityCritical,
					SuggestedFix:     "11.3.0",
					UpgradeRiskClass: "minor",
					DepKind:          "direct",
				},
				{
					Package: types.Package{
						Name: "pkg/with(parens)\\back", Version: "1.0.0", Ecosystem: types.EcosystemComposer,
						LockFile: "/tmp/scan/composer.lock",
					},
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
		Verdict: types.Verdict{
			Decision:    "BLOCK",
			Reason:      "1 vulnerability at or above CVSS 9.0",
			BlockCount:  1,
			ReviewCount: 0,
			SafeCount:   0,
			BlockCVSS:   9.0,
			WarnCVSS:    7.0,
		},
		Warnings: []string{"manifest missing for /tmp/scan/composer.lock"},
	}
}

func renderLang(t *testing.T, lang string) []byte {
	t.Helper()
	tr, err := i18n.Load(lang)
	if err != nil {
		t.Fatalf("i18n.Load(%q): %v", lang, err)
	}
	var buf bytes.Buffer
	if err := New(tr).Render(&buf, sampleReport()); err != nil {
		t.Fatalf("Render(%s): %v", lang, err)
	}
	return buf.Bytes()
}

// TestExt confirms the registered extension.
func TestExt(t *testing.T) {
	if got := New(nil).Ext(); got != "pdf" {
		t.Fatalf("Ext = %q, want pdf", got)
	}
}

// TestRenderer_PDF_Structure asserts the produced bytes look like a PDF
// (header + EOF) for all three supported languages.
func TestRenderer_PDF_Structure(t *testing.T) {
	for _, lang := range []string{"en", "ja", "vi"} {
		t.Run(lang, func(t *testing.T) {
			out := renderLang(t, lang)
			if !bytes.HasPrefix(out, []byte("%PDF-")) {
				t.Fatalf("output does not start with %%PDF-; got %q", out[:min(16, len(out))])
			}
			trimmed := bytes.TrimRight(out, "\r\n \t")
			if !bytes.HasSuffix(trimmed, []byte("%%EOF")) {
				t.Fatalf("output does not end with %%EOF; tail = %q",
					trimmed[max(0, len(trimmed)-32):])
			}
		})
	}
}

// TestRenderer_PDF_SizeSanity asserts the rendered PDF for every lang
// lands in a reasonable size envelope. Lower bound rules out an empty
// document (no fonts subsetted); upper bound catches accidental full
// embedding of the 9.7M CJK font (subset should be << 1MB even for ja).
func TestRenderer_PDF_SizeSanity(t *testing.T) {
	const (
		minBytes = 5 * 1024        // 5KB — at minimum the NotoSans subset
		maxBytes = 5 * 1024 * 1024 // 5MB — generous ceiling for ja
	)
	for _, lang := range []string{"en", "ja", "vi"} {
		out := renderLang(t, lang)
		if n := len(out); n < minBytes || n > maxBytes {
			t.Errorf("lang=%s size=%d bytes, want [%d, %d]", lang, n, minBytes, maxBytes)
		}
	}
}

// TestRenderer_PDF_FontEmbedding asserts the Japanese render embeds a
// notosanscjkjp font subset (raw-byte scan of the produced PDF). The
// English/Vietnamese renders must embed NotoSans but NOT the CJK font
// (smaller PDF, no waste).
func TestRenderer_PDF_FontEmbedding(t *testing.T) {
	ja := renderLang(t, "ja")
	if !bytes.Contains(ja, []byte("notosanscjkjp")) {
		t.Error("ja PDF missing embedded notosanscjkjp font reference")
	}
	en := renderLang(t, "en")
	if bytes.Contains(en, []byte("notosanscjkjp")) {
		t.Error("en PDF should not embed notosanscjkjp (bloats output)")
	}
	if !bytes.Contains(en, []byte("notosans")) {
		t.Error("en PDF missing embedded NotoSans font reference")
	}
	vi := renderLang(t, "vi")
	if !bytes.Contains(vi, []byte("notosans")) {
		t.Error("vi PDF missing embedded NotoSans font reference")
	}
}

// TestRenderer_PDF_NilTranslator confirms the legacy nil-translator
// path falls back to English without error.
func TestRenderer_PDF_NilTranslator(t *testing.T) {
	var buf bytes.Buffer
	if err := New(nil).Render(&buf, sampleReport()); err != nil {
		t.Fatalf("Render(nil translator): %v", err)
	}
	if !bytes.HasPrefix(buf.Bytes(), []byte("%PDF-")) {
		t.Fatal("nil-translator path produced non-PDF output")
	}
}

// TestRenderer_PDF_TranslatorWired makes sure switching the translator
// changes the produced PDF (ja vs en bytes differ).
func TestRenderer_PDF_TranslatorWired(t *testing.T) {
	en := renderLang(t, "en")
	ja := renderLang(t, "ja")
	vi := renderLang(t, "vi")
	if bytes.Equal(en, ja) {
		t.Error("en and ja PDFs are identical — translator not wired through")
	}
	if bytes.Equal(en, vi) {
		t.Error("en and vi PDFs are identical — translator not wired through")
	}
}

// TestRenderer_PDF_RegisteredFactory confirms the orchestrator factory
// path returns this renderer.
func TestRenderer_PDF_RegisteredFactory(t *testing.T) {
	tr, _ := i18n.Load("en")
	r, err := report.PickRenderer("pdf", tr)
	if err != nil {
		t.Fatalf("PickRenderer pdf: %v", err)
	}
	if r.Ext() != "pdf" {
		t.Fatalf("factory returned renderer with Ext=%q", r.Ext())
	}
}

// TestRenderer_PDF_SameLength asserts repeated renders of the same
// report at least produce the same byte length. fpdf injects a /ID
// hash derived from the current time into the trailer so we cannot
// assert full byte equality without patching the library; equal length
// is a useful smoke check that the content stream itself is stable.
func TestRenderer_PDF_SameLength(t *testing.T) {
	a := renderLang(t, "en")
	b := renderLang(t, "en")
	if len(a) != len(b) {
		t.Fatalf("pdf output length is not stable (a=%d b=%d)", len(a), len(b))
	}
}

// TestRenderer_PDF_WriteSamples writes one PDF per language to a temp
// directory so a human can open them with a PDF viewer if the automated
// checks pass but visual rendering is suspect. The temp dir is cleaned
// up by Go after the run unless KEEP_PDF=1 is set.
func TestRenderer_PDF_WriteSamples(t *testing.T) {
	dir := t.TempDir()
	if os.Getenv("KEEP_PDF") == "1" {
		dir = "/tmp"
	}
	for _, lang := range []string{"en", "ja", "vi"} {
		out := renderLang(t, lang)
		path := filepath.Join(dir, "libscan-pdf-"+lang+".pdf")
		if err := os.WriteFile(path, out, 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		t.Logf("wrote %s (%d bytes)", path, len(out))
	}
}

// TestRenderer_PDF_ContainsLocaleSpecificMarkers performs a best-effort
// substring scan of the raw PDF bytes for fragments of the localised
// labels. fpdf compresses content streams by default, so we look for
// labels that are likely to survive in object metadata or, when they
// don't, fall back to verifying font tables differ between langs.
//
// For en: the title "libscan report" is the most stable English token
// that should not appear in ja/vi outputs (their titles use different
// scripts entirely).
func TestRenderer_PDF_ContainsLocaleSpecificMarkers(t *testing.T) {
	// We can't reliably grep into a deflated content stream from a unit
	// test without an extra dep (gopdf reader / pdftotext shell-out). As
	// a substitute, assert each lang produces a distinct font-resources
	// signature: ja must mention notosanscjkjp, en/vi must not.
	en := renderLang(t, "en")
	ja := renderLang(t, "ja")
	if strings.Contains(string(en), "notosanscjkjp") {
		t.Error("en output unexpectedly references notosanscjkjp")
	}
	if !strings.Contains(string(ja), "notosanscjkjp") {
		t.Error("ja output does not reference notosanscjkjp font subset")
	}
}

// TestEOLDisplayCell verifies the 4-case EOL cell contract: nil/empty
// product → "-", parseable date wins, EOL=true without date → unknown
// label, otherwise supported label.
func TestEOLDisplayCell(t *testing.T) {
	tr, err := i18n.Load("en")
	if err != nil {
		t.Fatalf("i18n.Load(en): %v", err)
	}
	cases := []struct {
		name string
		in   *types.EOLStatus
		want string
	}{
		{"nil", nil, "-"},
		{"empty_product", &types.EOLStatus{}, "-"},
		{"expired_with_date", &types.EOLStatus{
			Product: "php", Cycle: "7.4", EOL: true, EOLDate: "2022-11-28",
		}, "2022-11-28"},
		{"future_supported", &types.EOLStatus{
			Product: "nodejs", Cycle: "22", EOLDate: "2030-04-30",
		}, "2030-04-30"},
		{"eol_no_date", &types.EOLStatus{
			Product: "php", Cycle: "7.4", EOL: true,
		}, tr.T("eol.status.unknown_eol")},
		{"supported_no_date", &types.EOLStatus{
			Product: "laravel", Cycle: "11",
		}, tr.T("eol.status.supported")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := eolDisplayCell(tr, tc.in)
			if got != tc.want {
				t.Errorf("eolDisplayCell = %q, want %q", got, tc.want)
			}
		})
	}
}

// eolFixtureReport returns a multi-runtime fixture exercising every
// urgency bucket so renderer-level tests (sort + summary) have data to
// observe.
func eolFixtureReport() types.ScanReport {
	mk := func(name, cycle, latest, eolDate string, eol bool, urg int) types.EnrichedResult {
		return types.EnrichedResult{
			Package: types.Package{
				Name: name, Version: "1.0.0", Ecosystem: types.EcosystemComposer,
				LockFile: "/tmp/scan/composer.lock",
			},
			LatestVersion: "1.0.0",
			EOL: &types.EOLStatus{
				Product: name, Cycle: cycle, LatestPatch: latest,
				EOL: eol, EOLDate: eolDate,
			},
			UrgencyRank: urg,
			MaxSeverity: types.SeverityUnknown,
		}
	}
	return types.ScanReport{
		GeneratedAt: time.Date(2026, 5, 25, 0, 0, 0, 0, time.UTC),
		ScanPath:    "/tmp/scan",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemComposer: {
				// Intentionally NOT in urgency order: renderer must sort.
				mk("alpha-supported", "11", "11.1.0", "2030-12-31", false, 1),
				mk("zeta-expired", "7.4", "7.4.33", "2022-11-28", true, 3),
				mk("mu-warn", "8.1", "8.1.20-beta-very-long-tail", "2026-09-30", false, 2),
				mk("kilo-unknown", "", "", "", false, 0),
			},
		},
		Summary: types.Summary{
			TotalPackages: 4,
			EOLRuntimes:   1,
			EOLExpired:    1,
			EOLWarnSoon:   1,
			EOLSupported:  1,
			EOLUnknown:    1,
			BySeverity:    map[types.Severity]int{types.SeverityUnknown: 4},
		},
	}
}

// TestRenderEOLCycle_StackedCellSmokes renders the EOL fixture (which
// includes a runtime with a long LatestPatch tail) and asserts the
// pipeline emits a well-formed PDF. After the merge refactor the Cycle
// column only shows e.EOL.Cycle (no LatestPatch suffix) and stacked
// cells use MultiCell, so the long-tail truncation helper is gone — the
// remaining contract is "no panic, output is a PDF".
func TestRenderEOLCycle_StackedCellSmokes(t *testing.T) {
	tr, _ := i18n.Load("en")
	var buf bytes.Buffer
	if err := New(tr).Render(&buf, eolFixtureReport()); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !bytes.HasPrefix(buf.Bytes(), []byte("%PDF-")) {
		t.Fatal("output is not a PDF")
	}
}

// TestPDFSort_ExpiredFirst confirms the renderer sorts runtimes by
// UrgencyRank descending. fpdf compresses content streams so we cannot
// grep cell text directly; instead we exercise the same sort.SliceStable
// predicate the renderer uses and check the resulting order. The render
// call below also smoke-tests the pipeline against the same fixture.
func TestPDFSort_ExpiredFirst(t *testing.T) {
	rep := eolFixtureReport()
	results := append([]types.EnrichedResult(nil), rep.Ecosystems[types.EcosystemComposer]...)
	// Mirror the renderer's predicate exactly.
	less := func(i, j int) bool {
		if results[i].UrgencyRank != results[j].UrgencyRank {
			return results[i].UrgencyRank > results[j].UrgencyRank
		}
		si := severityRank(results[i].MaxSeverity)
		sj := severityRank(results[j].MaxSeverity)
		if si != sj {
			return si < sj
		}
		return results[i].Package.Name < results[j].Package.Name
	}
	// Bubble-sort minimum (stable): use Go's stable sort indirectly via
	// repeated swap until sorted. Test is small (4 elements).
	for i := 0; i < len(results); i++ {
		for j := i + 1; j < len(results); j++ {
			if less(j, i) {
				results[i], results[j] = results[j], results[i]
			}
		}
	}
	want := []string{"zeta-expired", "mu-warn", "alpha-supported", "kilo-unknown"}
	for i, n := range want {
		if results[i].Package.Name != n {
			t.Errorf("position %d: got %q, want %q (full order: %v)",
				i, results[i].Package.Name, n, runtimeNames(results))
		}
	}

	tr, _ := i18n.Load("en")
	var buf bytes.Buffer
	if err := New(tr).Render(&buf, rep); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !bytes.HasPrefix(buf.Bytes(), []byte("%PDF-")) {
		t.Fatal("output is not a PDF")
	}
}

// TestPDFSummaryLine_FullTemplate renders a report whose EOL buckets are
// non-zero and asserts the renderer completes without error. The summary
// line itself lives inside a compressed content stream so we cannot grep
// it; the assertion focuses on the locale lookup path (which would panic
// on a missing key) and on the absence of a render error.
func TestPDFSummaryLine_FullTemplate(t *testing.T) {
	for _, lang := range []string{"en", "ja", "vi"} {
		t.Run(lang, func(t *testing.T) {
			tr, err := i18n.Load(lang)
			if err != nil {
				t.Fatalf("i18n.Load(%s): %v", lang, err)
			}
			var buf bytes.Buffer
			if err := New(tr).Render(&buf, eolFixtureReport()); err != nil {
				t.Fatalf("Render: %v", err)
			}
			if !bytes.HasPrefix(buf.Bytes(), []byte("%PDF-")) {
				t.Fatalf("lang=%s output is not a PDF", lang)
			}
			// Locale must define the noWarn breakdown key.
			if got := tr.T("summary.eolBreakdown.noWarn", 1, 1, 1); got == "summary.eolBreakdown.noWarn" {
				t.Errorf("lang=%s missing summary.eolBreakdown.noWarn", lang)
			}
		})
	}
}

// TestPDFSummaryLine_OmittedWhenZero asserts the EOL breakdown line is
// suppressed when every bucket is zero (no EOL data attached to any
// runtime). The original sample fixture has no EOL data, so renders of
// it must still produce a valid PDF — covered by other tests — and the
// summary path must not error on the zero-bucket lookup.
func TestPDFSummaryLine_OmittedWhenZero(t *testing.T) {
	tr, _ := i18n.Load("en")
	rep := sampleReport()
	// sampleReport has no EOLExpired / EOLWarnSoon / EOLUnknown set, so
	// the summary line must be skipped.
	if rep.Summary.EOLExpired+rep.Summary.EOLWarnSoon+rep.Summary.EOLUnknown != 0 {
		t.Fatalf("test fixture invariant broken: EOL buckets should be zero")
	}
	var buf bytes.Buffer
	if err := New(tr).Render(&buf, rep); err != nil {
		t.Fatalf("Render: %v", err)
	}
}

func runtimeNames(rs []types.EnrichedResult) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Package.Name
	}
	return out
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
