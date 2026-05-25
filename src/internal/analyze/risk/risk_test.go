package risk_test

import (
	"math"
	"testing"

	"github.com/vocweb/libscan-cli/src/internal/analyze/risk"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

const eps = 1e-9

func approxEqual(a, b float64) bool {
	return math.Abs(a-b) < eps
}

func TestScore_HappyPath(t *testing.T) {
	t.Parallel()
	// CVSS=9.8, EPSS=0.4, KEV=false, direct → 9.8 * 0.4 * 1 * 1 = 3.92.
	v := types.Vulnerability{CVSSScore: 9.8, EPSSScore: 0.4}
	got := risk.Score(v, false, risk.DepKindDirect)
	if !approxEqual(got, 3.92) {
		t.Fatalf("Score = %v, want 3.92", got)
	}
}

func TestScore_DefaultsAndMultipliers(t *testing.T) {
	t.Parallel()
	// CVSS=0 (default 5.0), EPSS=0 (floor 0.01), KEV=true, transitive
	// → 5.0 * 0.01 * 2 * 0.5 = 0.05.
	v := types.Vulnerability{CVSSScore: 0, EPSSScore: 0}
	got := risk.Score(v, true, risk.DepKindTransitive)
	if !approxEqual(got, 0.05) {
		t.Fatalf("Score = %v, want 0.05", got)
	}
}

func TestScore_KEVDoublesDirect(t *testing.T) {
	t.Parallel()
	// CVSS=5.0, EPSS=0.01 (floor), KEV=true, unknown dep → 5*0.01*2*1 = 0.1.
	v := types.Vulnerability{CVSSScore: 5.0}
	got := risk.Score(v, true, "")
	if !approxEqual(got, 0.1) {
		t.Fatalf("Score = %v, want 0.1", got)
	}
}

func TestScore_UnknownDepKindIsFullWeight(t *testing.T) {
	t.Parallel()
	// Empty depKind (no manifest reader wired) must NOT discount.
	v := types.Vulnerability{CVSSScore: 8.0, EPSSScore: 0.5}
	got := risk.Score(v, false, "")
	want := 8.0 * 0.5 * 1 * 1
	if !approxEqual(got, want) {
		t.Fatalf("Score = %v, want %v", got, want)
	}
}

func TestScore_NegativeAndNaNSanitized(t *testing.T) {
	t.Parallel()
	// Defensive: malformed upstream data must not produce NaN / negative.
	v := types.Vulnerability{CVSSScore: math.NaN(), EPSSScore: math.NaN()}
	got := risk.Score(v, false, risk.DepKindDirect)
	// CVSS NaN → 5.0; EPSS NaN → 0.01; product 0.05.
	if !approxEqual(got, 0.05) {
		t.Fatalf("Score(NaN,NaN) = %v, want 0.05", got)
	}
	v2 := types.Vulnerability{CVSSScore: -3, EPSSScore: -1}
	got2 := risk.Score(v2, false, risk.DepKindDirect)
	if !approxEqual(got2, 0.05) {
		t.Fatalf("Score(neg,neg) = %v, want 0.05", got2)
	}
}

func mkRes(name string, sev types.Severity, score float64) types.EnrichedResult {
	return types.EnrichedResult{
		Package:     types.Package{Name: name},
		MaxSeverity: sev,
		RiskScore:   score,
	}
}

func TestSort_ByScoreDesc(t *testing.T) {
	t.Parallel()
	// AC-008 — 5 mixed scores; expect strict DESC by RiskScore.
	res := []types.EnrichedResult{
		mkRes("low", types.SeverityLow, 0.1),
		mkRes("crit", types.SeverityCritical, 9.0),
		mkRes("med", types.SeverityMedium, 1.5),
		mkRes("high", types.SeverityHigh, 4.0),
		mkRes("safe", types.SeverityUnknown, 0.05),
	}
	risk.Sort(res)
	wantOrder := []string{"crit", "high", "med", "low", "safe"}
	for i, w := range wantOrder {
		if res[i].Package.Name != w {
			t.Fatalf("position %d = %q, want %q (order=%v)",
				i, res[i].Package.Name, w, names(res))
		}
	}
}

func TestSort_TieBreak_SeverityThenName(t *testing.T) {
	t.Parallel()
	// Equal score → higher severity wins; equal severity → name asc.
	res := []types.EnrichedResult{
		mkRes("zeta", types.SeverityHigh, 2.0),
		mkRes("alpha", types.SeverityHigh, 2.0),     // ties with zeta on score+sev → alpha first by name
		mkRes("beta", types.SeverityCritical, 2.0),  // same score, higher sev → wins overall
		mkRes("gamma", types.SeverityMedium, 2.0),   // same score, lower sev → last
	}
	risk.Sort(res)
	wantOrder := []string{"beta", "alpha", "zeta", "gamma"}
	for i, w := range wantOrder {
		if res[i].Package.Name != w {
			t.Fatalf("position %d = %q, want %q (order=%v)",
				i, res[i].Package.Name, w, names(res))
		}
	}
}

func TestSort_EmptyAndSingle(t *testing.T) {
	t.Parallel()
	// Defensive: empty and 1-element slices must not panic.
	risk.Sort(nil)
	one := []types.EnrichedResult{mkRes("only", types.SeverityLow, 1.0)}
	risk.Sort(one)
	if len(one) != 1 || one[0].Package.Name != "only" {
		t.Fatalf("single-element Sort corrupted slice: %v", names(one))
	}
}

func TestSort_StableAcrossFullTie(t *testing.T) {
	t.Parallel()
	// When all keys tie, sort.SliceStable must preserve input order.
	res := []types.EnrichedResult{
		mkRes("a", types.SeverityHigh, 1.0),
		mkRes("a", types.SeverityHigh, 1.0),
		mkRes("a", types.SeverityHigh, 1.0),
	}
	// Tag via LockFile so we can tell them apart after sort.
	for i := range res {
		res[i].Package.LockFile = string(rune('x' + i))
	}
	risk.Sort(res)
	for i, want := range []string{"x", "y", "z"} {
		if res[i].Package.LockFile != want {
			t.Fatalf("stable sort broken at %d: got %q want %q",
				i, res[i].Package.LockFile, want)
		}
	}
}

func names(res []types.EnrichedResult) []string {
	out := make([]string, len(res))
	for i, r := range res {
		out[i] = r.Package.Name
	}
	return out
}
