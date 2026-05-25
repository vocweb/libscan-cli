package text

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/i18n"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// updateGolden, when set via `go test -update`, rewrites the testdata
// golden files instead of comparing. Use after intentional rendering
// changes; commit the regenerated files together with the code change.
var updateGolden = flag.Bool("update", false, "regenerate testdata/golden/* files")

func sampleReport() types.ScanReport {
	return types.ScanReport{
		GeneratedAt: time.Date(2026, 5, 24, 10, 0, 0, 0, time.UTC),
		ScanPath:    "/tmp/repo",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemNPM: {{
				Package: types.Package{
					Name: "next", Version: "14.0.0", Ecosystem: types.EcosystemNPM,
					LockFile: "/tmp/repo/package-lock.json",
				},
				LatestVersion:    "14.2.0",
				UpgradeAvailable: true,
				Vulnerabilities: []types.Vulnerability{{
					ID: "GHSA-aaaa", Severity: types.SeverityHigh, CVSSScore: 8.1,
				}},
				MaxSeverity:  types.SeverityHigh,
				SuggestedFix: "14.1.0",
			}},
			types.EcosystemComposer: {{
				Package: types.Package{
					Name: "laravel/framework", Version: "11.2.0", Ecosystem: types.EcosystemComposer,
					LockFile: "/tmp/repo/composer.lock",
				},
				LatestVersion:    "11.3.0",
				UpgradeAvailable: true,
				Vulnerabilities: []types.Vulnerability{{
					ID: "CVE-2024-1", Severity: types.SeverityCritical, CVSSScore: 9.8,
				}},
				MaxSeverity:  types.SeverityCritical,
				SuggestedFix: "11.3.0",
			}},
		},
		Summary: types.Summary{
			TotalPackages:        2,
			TotalVulnerabilities: 2,
			BySeverity: map[types.Severity]int{
				types.SeverityCritical: 1,
				types.SeverityHigh:     1,
			},
			UpgradesAvailable: 2,
		},
	}
}

// TestExt verifies the file-extension contract.
func TestExt(t *testing.T) {
	if got := New("never").Ext(); got != "txt" {
		t.Fatalf("Ext() = %q, want %q", got, "txt")
	}
}

// TestRender_NeverNoANSI ensures color=never produces output free of
// ANSI escape sequences (AC: color disabled when colorMode=never).
func TestRender_NeverNoANSI(t *testing.T) {
	var buf bytes.Buffer
	if err := New("never").Render(&buf, sampleReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	if strings.Contains(buf.String(), "\x1b[") {
		t.Fatalf("expected no ANSI escapes when color=never:\n%s", buf.String())
	}
}

// TestRender_AlwaysHasANSI ensures color=always emits at least one
// ANSI sequence (the CRITICAL row should be red-coded).
func TestRender_AlwaysHasANSI(t *testing.T) {
	var buf bytes.Buffer
	if err := New("always").Render(&buf, sampleReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	if !strings.Contains(buf.String(), "\x1b[31m") {
		t.Fatalf("expected red ANSI for CRITICAL when color=always:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "\x1b[0m") {
		t.Fatalf("expected ANSI reset when color=always")
	}
}

// TestRender_AutoBufferNoColor: rendering to a bytes.Buffer (not a
// TTY) with mode=auto must NOT emit color.
func TestRender_AutoBufferNoColor(t *testing.T) {
	var buf bytes.Buffer
	if err := New("auto").Render(&buf, sampleReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	if strings.Contains(buf.String(), "\x1b[") {
		t.Fatalf("auto-mode should not color non-TTY writers:\n%s", buf.String())
	}
}

// TestRender_Deterministic re-runs the render and compares output.
func TestRender_Deterministic(t *testing.T) {
	r := New("never")
	rep := sampleReport()
	var a, b bytes.Buffer
	if err := r.Render(&a, rep); err != nil {
		t.Fatal(err)
	}
	if err := r.Render(&b, rep); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() {
		t.Fatalf("non-deterministic:\n--a--\n%s\n--b--\n%s", a.String(), b.String())
	}
}

// TestRender_Layout verifies the salient body elements:
// header line, totals counts, both ecosystem sections, and
// composer (CRITICAL) appearing before npm (HIGH) only within their
// own sections — but ecosystem sections themselves are sorted by name.
func TestRender_Layout(t *testing.T) {
	var buf bytes.Buffer
	if err := New("never").Render(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()

	for _, want := range []string{
		"libscan report",
		"scan path: /tmp/repo",
		"generated: 2026-05-24T10:00:00Z",
		"CRITICAL=1",
		"HIGH=1",
		"== composer.lock ==",
		"== package-lock.json ==",
		"laravel/framework",
		"next",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	// Lock-file sections sorted alphabetically: composer.lock before package-lock.json.
	if strings.Index(out, "== composer.lock ==") > strings.Index(out, "== package-lock.json ==") {
		t.Errorf("lock-file ordering wrong")
	}
}

// TestRender_NoTimestampInBody guards AC: body must not leak
// timestamps. We check by verifying the generated timestamp appears
// only once (in the header).
func TestRender_NoTimestampInBody(t *testing.T) {
	var buf bytes.Buffer
	if err := New("never").Render(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	n := strings.Count(buf.String(), "2026-05-24T10:00:00Z")
	if n != 1 {
		t.Fatalf("timestamp should appear exactly once (header); got %d:\n%s", n, buf.String())
	}
}

// TestRender_BoxDrawingAndLegend asserts the visual polish elements
// (box-drawing table borders, severity legend, end-of-report footer)
// are emitted. Plain-text rendering quality is part of the user-visible
// contract; regressing any of these would silently uglify output.
func TestRender_BoxDrawingAndLegend(t *testing.T) {
	var buf bytes.Buffer
	if err := New("never").Render(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"┌", "┐", "└", "┘", "├", "┤", "│",
		"legend:",
		"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN",
		"─── end of report ───",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// TestRender_EmptyEcosystems renders an empty report cleanly.
func TestRender_EmptyEcosystems(t *testing.T) {
	rep := types.ScanReport{
		GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		ScanPath:    "/empty",
		Ecosystems:  map[types.Ecosystem][]types.EnrichedResult{},
		Summary:     types.Summary{BySeverity: map[types.Severity]int{}},
	}
	var buf bytes.Buffer
	if err := New("never").Render(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "(no packages found)") {
		t.Fatalf("expected empty marker:\n%s", buf.String())
	}
}

// TestNew_UnknownModeFallsBackToAuto: passing a bogus mode should not
// produce color when writer is a buffer (auto behavior).
func TestNew_UnknownModeFallsBackToAuto(t *testing.T) {
	var buf bytes.Buffer
	if err := New("bogus").Render(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "\x1b[") {
		t.Fatalf("unknown mode should behave like auto (no color to buffer)")
	}
}

// actionabilityReport builds a fixture exercising the v0.2 actionability
// surface: verdict banner, KPI strip, warnings block, and the four new
// table columns (Risk / EPSS / KEV / Dep). One row per signal so each
// assertion targets a single cell value.
func actionabilityReport() types.ScanReport {
	return types.ScanReport{
		GeneratedAt: time.Date(2026, 5, 24, 10, 0, 0, 0, time.UTC),
		ScanPath:    "/tmp/repo",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemNPM: {
				{
					Package: types.Package{
						Name: "block-pkg", Version: "1.0.0", Ecosystem: types.EcosystemNPM,
						LockFile: "/tmp/repo/package-lock.json",
					},
					LatestVersion: "2.0.0",
					Vulnerabilities: []types.Vulnerability{{
						ID: "CVE-2025-1", Severity: types.SeverityCritical,
						CVSSScore: 9.8, EPSSScore: 0.4233, KEVListed: true,
					}},
					MaxSeverity:      types.SeverityCritical,
					SuggestedFix:     "2.0.0",
					UpgradeRiskClass: "major",
					DepKind:          "direct",
				},
				{
					Package: types.Package{
						Name: "review-a", Version: "1.0.0", Ecosystem: types.EcosystemNPM,
						LockFile: "/tmp/repo/package-lock.json",
					},
					LatestVersion: "1.1.0",
					Vulnerabilities: []types.Vulnerability{{
						ID: "CVE-2025-2", Severity: types.SeverityHigh, CVSSScore: 7.5,
					}},
					MaxSeverity:      types.SeverityHigh,
					SuggestedFix:     "1.1.0",
					UpgradeRiskClass: "minor",
					DepKind:          "transitive",
				},
				{
					Package: types.Package{
						Name: "review-b", Version: "1.0.0", Ecosystem: types.EcosystemNPM,
						LockFile: "/tmp/repo/package-lock.json",
					},
					LatestVersion:    "1.0.1",
					Vulnerabilities:  []types.Vulnerability{},
					MaxSeverity:      types.SeverityUnknown,
					SuggestedFix:     "",
					UpgradeRiskClass: "",
					DepKind:          "",
				},
			},
		},
		Summary: types.Summary{
			TotalPackages: 3, TotalVulnerabilities: 2,
			BySeverity: map[types.Severity]int{
				types.SeverityCritical: 1, types.SeverityHigh: 1,
			},
		},
		Verdict: types.Verdict{
			Decision:    "BLOCK",
			Reason:      "1 vulnerability at or above CVSS 9.0",
			BlockCount:  1,
			ReviewCount: 2,
			SafeCount:   3,
			BlockCVSS:   9.0,
			WarnCVSS:    7.0,
		},
		Warnings: []string{"manifest not found for /tmp/a"},
	}
}

// TestRender_VerdictBanner_Block asserts the verdict line surfaces the
// decision label (in [BLOCK] bracket form so it remains legible after
// color stripping) and the reason line follows.
func TestRender_VerdictBanner_Block(t *testing.T) {
	var buf bytes.Buffer
	if err := New("never").Render(&buf, actionabilityReport()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "VERDICT: [BLOCK]") {
		t.Errorf("missing verdict banner in:\n%s", out)
	}
	if !strings.Contains(out, "Reason: 1 vulnerability at or above CVSS 9.0") {
		t.Errorf("missing verdict reason line in:\n%s", out)
	}
}

// TestRender_VerdictBanner_ColorRed verifies BLOCK gets red ANSI when
// color is forced on (the visible "BLOCK" text remains in either mode).
func TestRender_VerdictBanner_ColorRed(t *testing.T) {
	var buf bytes.Buffer
	if err := New("always").Render(&buf, actionabilityReport()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	// Red + bold prefix on the verdict label.
	if !strings.Contains(out, "\x1b[31m\x1b[1m[BLOCK]") {
		t.Errorf("expected red+bold ANSI on BLOCK verdict; got:\n%s", out)
	}
}

// TestRender_KPIStrip asserts the verdict KPI counts render verbatim.
func TestRender_KPIStrip(t *testing.T) {
	var buf bytes.Buffer
	if err := New("never").Render(&buf, actionabilityReport()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "BLOCK: 1 | REVIEW: 2 | SAFE: 3") {
		t.Errorf("missing KPI strip in:\n%s", buf.String())
	}
}

// TestRender_WarningsBlock asserts each warning becomes its own line
// with the warning glyph prefix.
func TestRender_WarningsBlock(t *testing.T) {
	var buf bytes.Buffer
	if err := New("never").Render(&buf, actionabilityReport()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "⚠ manifest not found for /tmp/a") {
		t.Errorf("missing warning line in:\n%s", buf.String())
	}
}

// TestRender_NewColumns asserts the four actionability columns appear
// in the header row.
func TestRender_NewColumns(t *testing.T) {
	var buf bytes.Buffer
	if err := New("never").Render(&buf, actionabilityReport()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"RISK", "EPSS", "KEV", "DEP"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing column header %q in:\n%s", want, out)
		}
	}
}

// TestRender_CellValues exercises the per-row formatting rules: EPSS
// formats to two decimals, missing EPSS becomes n/a, KEV listing emits
// the warning glyph, and an empty DepKind renders as em-dash.
func TestRender_CellValues(t *testing.T) {
	var buf bytes.Buffer
	if err := New("never").Render(&buf, actionabilityReport()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "0.42") {
		t.Errorf("EPSS 0.4233 should format to 0.42 in:\n%s", out)
	}
	if !strings.Contains(out, "n/a") {
		t.Errorf("missing EPSS n/a fallback in:\n%s", out)
	}
	if !strings.Contains(out, "⚠") {
		t.Errorf("missing KEV glyph in:\n%s", out)
	}
	if !strings.Contains(out, "—") {
		t.Errorf("missing em-dash for empty DepKind in:\n%s", out)
	}
	if !strings.Contains(out, "direct") {
		t.Errorf("missing direct DepKind cell in:\n%s", out)
	}
	if !strings.Contains(out, "major") {
		t.Errorf("missing major UpgradeRiskClass cell in:\n%s", out)
	}
}

// TestRender_VerdictMissing handles a zero-value Verdict: the banner
// must still render with an UNKNOWN label and a placeholder reason
// rather than emitting an empty/broken header.
func TestRender_VerdictMissing(t *testing.T) {
	rep := actionabilityReport()
	rep.Verdict = types.Verdict{}
	var buf bytes.Buffer
	if err := New("never").Render(&buf, rep); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "VERDICT: [UNKNOWN]") {
		t.Errorf("missing UNKNOWN verdict fallback in:\n%s", out)
	}
	if !strings.Contains(out, "(no reason recorded)") {
		t.Errorf("missing reason fallback in:\n%s", out)
	}
}

// --- T005: EOL enrichment tests -----------------------------------------

// TestRenderEOLCell_AllCases drives the 4-case (+ nil) EOL cell logic.
// Each case maps an EOLStatus to the expected cell text given the
// English translator. Cycle (runtime cycle only, no LatestPatch) is
// asserted alongside to lock in the helper contract.
func TestRenderEOLCell_AllCases(t *testing.T) {
	tr, err := i18n.Load("en")
	if err != nil {
		t.Fatalf("i18n.Load: %v", err)
	}
	cases := []struct {
		name      string
		eol       *types.EOLStatus
		wantEOL   string
		wantCycle string
	}{
		{
			name:      "nil",
			eol:       nil,
			wantEOL:   "-",
			wantCycle: "-",
		},
		{
			name:      "empty product",
			eol:       &types.EOLStatus{},
			wantEOL:   "-",
			wantCycle: "-",
		},
		{
			name: "parseable date",
			eol: &types.EOLStatus{
				Product: "php", EOLDate: "2026-12-31",
				Cycle: "8.2", LatestPatch: "8.2.15",
			},
			wantEOL:   "2026-12-31",
			wantCycle: "8.2",
		},
		{
			name: "unparseable date present",
			eol: &types.EOLStatus{
				Product: "node", EOLDate: "soon", Cycle: "20",
			},
			wantEOL:   "EOL",
			wantCycle: "20",
		},
		{
			name: "EOL flag, no date",
			eol: &types.EOLStatus{
				Product: "node", EOL: true, Cycle: "18",
				LatestPatch: "18.20.0",
			},
			wantEOL:   "EOL",
			wantCycle: "18",
		},
		{
			name: "supported",
			eol: &types.EOLStatus{
				Product: "go", Cycle: "1.22",
			},
			wantEOL:   "supported",
			wantCycle: "1.22",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			gotEOL, gotCycle := eolCells(tr, tc.eol)
			if gotEOL != tc.wantEOL {
				t.Errorf("eol cell = %q, want %q", gotEOL, tc.wantEOL)
			}
			if gotCycle != tc.wantCycle {
				t.Errorf("cycle/latest cell = %q, want %q", gotCycle, tc.wantCycle)
			}
		})
	}
}

// eolFixtureReport builds a report with 4 runtime rows — one per
// urgency bucket — to exercise sort order and column rendering.
func eolFixtureReport() types.ScanReport {
	return types.ScanReport{
		GeneratedAt: time.Date(2026, 5, 24, 10, 0, 0, 0, time.UTC),
		ScanPath:    "/tmp/repo",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemComposer: {
				{
					Package: types.Package{
						Name: "runtime-supported", Version: "1.0.0",
						Ecosystem: types.EcosystemComposer,
						LockFile:  "/tmp/repo/composer.lock",
					},
					EOL: &types.EOLStatus{
						Product: "php", EOLDate: "2030-01-01",
						Cycle: "8.3", LatestPatch: "8.3.4",
					},
					UrgencyRank: int(types.UrgencySupported),
				},
				{
					Package: types.Package{
						Name: "runtime-expired", Version: "1.0.0",
						Ecosystem: types.EcosystemComposer,
						LockFile:  "/tmp/repo/composer.lock",
					},
					EOL: &types.EOLStatus{
						Product: "php", EOLDate: "2020-01-01",
						Cycle: "7.4", LatestPatch: "7.4.33",
					},
					UrgencyRank: int(types.UrgencyExpired),
				},
				{
					Package: types.Package{
						Name: "runtime-unknown", Version: "1.0.0",
						Ecosystem: types.EcosystemComposer,
						LockFile:  "/tmp/repo/composer.lock",
					},
					EOL:         nil,
					UrgencyRank: int(types.UrgencyUnknown),
				},
				{
					Package: types.Package{
						Name: "runtime-warn", Version: "1.0.0",
						Ecosystem: types.EcosystemComposer,
						LockFile:  "/tmp/repo/composer.lock",
					},
					EOL: &types.EOLStatus{
						Product: "php", EOLDate: "2026-09-01",
						Cycle: "8.1", LatestPatch: "8.1.27",
					},
					UrgencyRank: int(types.UrgencyWarn),
				},
			},
		},
		Summary: types.Summary{
			TotalPackages: 4,
			BySeverity:    map[types.Severity]int{},
			EOLRuntimes:   2,
			EOLExpired:    1,
			EOLWarnSoon:   1,
			EOLSupported:  1,
			EOLUnknown:    1,
		},
	}
}

// TestRenderEOLCycleColumn verifies the merged EOL / Cycle column
// surfaces both the header label and a Cycle body value (no LatestPatch
// suffix — the LATEST column carries the package's own latest version).
func TestRenderEOLCycleColumn(t *testing.T) {
	var buf bytes.Buffer
	if err := New("never").Render(&buf, eolFixtureReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "EOL / Cycle") {
		t.Errorf("missing EOL / Cycle header in:\n%s", out)
	}
	if !strings.Contains(out, "8.3") {
		t.Errorf("missing cycle body cell 8.3 in:\n%s", out)
	}
	if !strings.Contains(out, "7.4") {
		t.Errorf("missing cycle body cell 7.4 in:\n%s", out)
	}
}

// TestTextSort_ExpiredFirst asserts that within a lock-file section the
// rows are ordered by descending UrgencyRank: expired → warn →
// supported → unknown. Alphabetical order is the tiebreaker but each
// urgency value here is unique so we just check the four-name order.
func TestTextSort_ExpiredFirst(t *testing.T) {
	var buf bytes.Buffer
	if err := New("never").Render(&buf, eolFixtureReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	want := []string{
		"runtime-expired",
		"runtime-warn",
		"runtime-supported",
		"runtime-unknown",
	}
	last := -1
	for _, name := range want {
		idx := strings.Index(out, name)
		if idx < 0 {
			t.Fatalf("missing %q in output:\n%s", name, out)
		}
		if idx <= last {
			t.Fatalf("row %q appeared out of order (idx=%d, prev=%d):\n%s",
				name, idx, last, out)
		}
		last = idx
	}
}

// TestTextSummaryLine_FullTemplate exercises the full breakdown
// template when warnMonths > 0. The renderer must surface the warn
// window in the line (e.g. "<6mo").
func TestTextSummaryLine_FullTemplate(t *testing.T) {
	tr, err := i18n.Load("en")
	if err != nil {
		t.Fatalf("i18n.Load: %v", err)
	}
	r := NewWithWarnMonths(tr, "never", 6)
	var buf bytes.Buffer
	if err := r.Render(&buf, eolFixtureReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	want := "2 EOL runtimes (1 expired, 1 warn in <6mo, 1 unknown)"
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("missing full breakdown line %q in:\n%s", want, buf.String())
	}
}

// TestTextSummaryLine_NoWarnTemplate exercises the 3-arg template
// used when the warn window is disabled (warnMonths == 0).
func TestTextSummaryLine_NoWarnTemplate(t *testing.T) {
	tr, err := i18n.Load("en")
	if err != nil {
		t.Fatalf("i18n.Load: %v", err)
	}
	rep := eolFixtureReport()
	// Simulate warn disabled: no runtime in warn bucket.
	rep.Summary.EOLWarnSoon = 0
	r := NewWithWarnMonths(tr, "never", 0)
	var buf bytes.Buffer
	if err := r.Render(&buf, rep); err != nil {
		t.Fatalf("render: %v", err)
	}
	want := "1 EOL runtimes (1 expired, 1 unknown)"
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("missing no-warn breakdown line %q in:\n%s", want, buf.String())
	}
	// And the full template must NOT appear.
	if strings.Contains(buf.String(), "warn in <") {
		t.Fatalf("full template leaked when warnMonths=0:\n%s", buf.String())
	}
}

// TestRenderer_TextLang renders the actionability fixture in each
// supported locale and diffs the bytes against a checked-in golden
// file. Run with `-update` to regenerate after intentional layout or
// translation changes.
//
// Golden files live under the package's own testdata/ directory per Go
// convention (testdata is ignored by `go build` and shipped with the
// package). The fixture uses color=never so ANSI escapes never leak
// into the snapshot and the file stays diff-friendly.
func TestRenderer_TextLang(t *testing.T) {
	langs := []string{"en", "ja", "vi"}
	for _, lang := range langs {
		lang := lang
		t.Run(lang, func(t *testing.T) {
			tr, err := i18n.Load(lang)
			if err != nil {
				t.Fatalf("i18n.Load(%q): %v", lang, err)
			}
			r := NewWithTranslator(tr, "never")
			var buf bytes.Buffer
			if err := r.Render(&buf, actionabilityReport()); err != nil {
				t.Fatalf("render: %v", err)
			}
			goldenPath := filepath.Join("testdata", "golden", "text-"+lang+".txt")
			if *updateGolden {
				if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
					t.Fatalf("mkdir golden: %v", err)
				}
				if err := os.WriteFile(goldenPath, buf.Bytes(), 0o644); err != nil {
					t.Fatalf("write golden: %v", err)
				}
				return
			}
			want, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatalf("read golden %s: %v (run `go test -update` to regenerate)", goldenPath, err)
			}
			if !bytes.Equal(buf.Bytes(), want) {
				t.Fatalf("golden mismatch for %s:\n--- want ---\n%s\n--- got ---\n%s",
					goldenPath, string(want), buf.String())
			}
		})
	}
}
