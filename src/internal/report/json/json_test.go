package json

import (
	"bytes"
	encjson "encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/types"
)

// sampleReport builds a deterministic report used by every test case.
func sampleReport() types.ScanReport {
	return types.ScanReport{
		GeneratedAt: time.Date(2026, 5, 24, 10, 0, 0, 0, time.UTC),
		ScanPath:    "/tmp/repo",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemNPM: {{
				Package:          types.Package{Name: "next", Version: "14.0.0", Ecosystem: types.EcosystemNPM, LockFile: "/tmp/repo/package-lock.json"},
				LatestVersion:    "14.2.0",
				UpgradeAvailable: true,
				Vulnerabilities: []types.Vulnerability{{
					ID: "GHSA-aaaa", Summary: "RCE", Severity: types.SeverityHigh, CVSSScore: 8.1, FixedIn: "14.1.0", Reference: "https://example.test/a",
				}},
				MaxSeverity:  types.SeverityHigh,
				SuggestedFix: "14.1.0",
			}},
			types.EcosystemComposer: {{
				Package:          types.Package{Name: "laravel/framework", Version: "11.2.0", Ecosystem: types.EcosystemComposer, LockFile: "/tmp/repo/composer.lock"},
				LatestVersion:    "11.3.0",
				UpgradeAvailable: true,
				Vulnerabilities: []types.Vulnerability{{
					ID: "CVE-2024-1", Summary: "SQLi", Severity: types.SeverityCritical, CVSSScore: 9.8, FixedIn: "11.3.0", Reference: "https://example.test/c",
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
			EOLRuntimes:       0,
		},
	}
}

// TestRender_Deterministic verifies that two consecutive renders of
// the same report produce byte-identical output despite map randomization.
func TestRender_Deterministic(t *testing.T) {
	r := New()
	rep := sampleReport()

	var a, b bytes.Buffer
	if err := r.Render(&a, rep); err != nil {
		t.Fatalf("first render: %v", err)
	}
	if err := r.Render(&b, rep); err != nil {
		t.Fatalf("second render: %v", err)
	}
	if a.String() != b.String() {
		t.Fatalf("non-deterministic output:\n--a--\n%s\n--b--\n%s", a.String(), b.String())
	}
}

// TestRender_Golden checks a stable substring ordering: composer
// ecosystem sorts before npm alphabetically.
func TestRender_Golden(t *testing.T) {
	var buf bytes.Buffer
	if err := New().Render(&buf, sampleReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	cIdx := strings.Index(out, `"ecosystem": "composer"`)
	nIdx := strings.Index(out, `"ecosystem": "npm"`)
	if cIdx < 0 || nIdx < 0 {
		t.Fatalf("ecosystem keys missing in output:\n%s", out)
	}
	if cIdx > nIdx {
		t.Fatalf("composer should appear before npm; got composer@%d npm@%d", cIdx, nIdx)
	}
	if !strings.Contains(out, `"generatedAt": "2026-05-24T10:00:00Z"`) {
		t.Fatalf("generatedAt missing or wrong format: %s", out)
	}
	// BySeverity emits CRITICAL first.
	if !strings.Contains(out, `"severity": "CRITICAL"`) {
		t.Fatalf("expected CRITICAL severity entry in summary")
	}
	critIdx := strings.Index(out, `"severity": "CRITICAL"`)
	highIdx := strings.Index(out, `"severity": "HIGH"`)
	if critIdx < 0 || highIdx < 0 || critIdx > highIdx {
		t.Fatalf("severity ordering wrong: crit=%d high=%d", critIdx, highIdx)
	}
}

// TestRender_RoundTrip ensures the emitted JSON is well-formed and
// parses back into a generic map without error.
func TestRender_RoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := New().Render(&buf, sampleReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	var v map[string]any
	if err := encjson.Unmarshal(buf.Bytes(), &v); err != nil {
		t.Fatalf("round-trip unmarshal: %v\nbytes:\n%s", err, buf.String())
	}
	if v["scanPath"] != "/tmp/repo" {
		t.Fatalf("scanPath mismatch: %v", v["scanPath"])
	}
}

// TestExt verifies the file-extension contract.
func TestExt(t *testing.T) {
	if got := New().Ext(); got != "json" {
		t.Fatalf("Ext() = %q, want %q", got, "json")
	}
}

// TestEmptyReport renders a zero-value-ish report without panicking
// and still emits valid JSON.
func TestEmptyReport(t *testing.T) {
	rep := types.ScanReport{
		GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		ScanPath:    "/empty",
		Ecosystems:  map[types.Ecosystem][]types.EnrichedResult{},
		Summary:     types.Summary{BySeverity: map[types.Severity]int{}},
	}
	var buf bytes.Buffer
	if err := New().Render(&buf, rep); err != nil {
		t.Fatalf("render empty: %v", err)
	}
	var v map[string]any
	if err := encjson.Unmarshal(buf.Bytes(), &v); err != nil {
		t.Fatalf("empty round-trip: %v", err)
	}
}
