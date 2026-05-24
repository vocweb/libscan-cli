package text

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/types"
)

func sampleReport() types.ScanReport {
	return types.ScanReport{
		GeneratedAt: time.Date(2026, 5, 24, 10, 0, 0, 0, time.UTC),
		ScanPath:    "/tmp/repo",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemNPM: {{
				Package:          types.Package{Name: "next", Version: "14.0.0", Ecosystem: types.EcosystemNPM},
				LatestVersion:    "14.2.0",
				UpgradeAvailable: true,
				Vulnerabilities: []types.Vulnerability{{
					ID: "GHSA-aaaa", Severity: types.SeverityHigh, CVSSScore: 8.1,
				}},
				MaxSeverity:  types.SeverityHigh,
				SuggestedFix: "14.1.0",
			}},
			types.EcosystemComposer: {{
				Package:          types.Package{Name: "laravel/framework", Version: "11.2.0", Ecosystem: types.EcosystemComposer},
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
		"== composer ==",
		"== npm ==",
		"laravel/framework",
		"next",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	// Ecosystem sections sorted: composer before npm.
	if strings.Index(out, "== composer ==") > strings.Index(out, "== npm ==") {
		t.Errorf("ecosystem ordering wrong")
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
