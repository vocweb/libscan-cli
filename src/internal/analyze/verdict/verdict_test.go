package verdict_test

import (
	"strings"
	"testing"

	"github.com/vocweb/libscan-cli/src/internal/analyze/verdict"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// defaultThresholds mirrors PRD §7 defaults so cases that don't override
// the cut-offs stay readable.
func defaultThresholds() verdict.Thresholds {
	return verdict.Thresholds{BlockCVSS: 9.0, WarnCVSS: 7.0}
}

func mkResult(pkg string, scores ...float64) types.EnrichedResult {
	vs := make([]types.Vulnerability, 0, len(scores))
	for i, s := range scores {
		vs = append(vs, types.Vulnerability{
			ID:        cveID(pkg, i),
			CVSSScore: s,
		})
	}
	return types.EnrichedResult{
		Package:         types.Package{Name: pkg},
		Vulnerabilities: vs,
	}
}

func cveID(pkg string, i int) string {
	return "CVE-TEST-" + pkg + "-" + itoa(i)
}

// itoa avoids importing strconv just for tiny indices.
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	const digits = "0123456789"
	var buf [4]byte
	n := 0
	for i > 0 {
		buf[n] = digits[i%10]
		i /= 10
		n++
	}
	// reverse
	out := make([]byte, n)
	for k := 0; k < n; k++ {
		out[k] = buf[n-1-k]
	}
	return string(out)
}

func TestCompute_BlockOnCritical(t *testing.T) {
	t.Parallel()
	// AC-001: a single CVSS 9.8 vuln must produce BLOCK with blockCount=1.
	res := []types.EnrichedResult{mkResult("laravel/framework", 9.8)}
	got := verdict.Compute(res, defaultThresholds(), false)
	if got.Decision != verdict.DecisionBlock {
		t.Fatalf("Decision = %q, want BLOCK", got.Decision)
	}
	if got.BlockCount != 1 || got.ReviewCount != 0 || got.SafeCount != 0 {
		t.Fatalf("counts = (B=%d R=%d S=%d), want (1,0,0)",
			got.BlockCount, got.ReviewCount, got.SafeCount)
	}
	if !strings.Contains(got.Reason, "laravel/framework") || !strings.Contains(got.Reason, "9.8") {
		t.Fatalf("Reason = %q; want pkg + score", got.Reason)
	}
}

func TestCompute_ReviewOnHigh(t *testing.T) {
	t.Parallel()
	// AC-002: CVSS 7.5 → REVIEW (>= warn 7.0, < block 9.0).
	res := []types.EnrichedResult{mkResult("next", 7.5)}
	got := verdict.Compute(res, defaultThresholds(), false)
	if got.Decision != verdict.DecisionReview {
		t.Fatalf("Decision = %q, want REVIEW", got.Decision)
	}
	if got.BlockCount != 0 || got.ReviewCount != 1 || got.SafeCount != 0 {
		t.Fatalf("counts = (B=%d R=%d S=%d), want (0,1,0)",
			got.BlockCount, got.ReviewCount, got.SafeCount)
	}
}

func TestCompute_SafeBelowWarn(t *testing.T) {
	t.Parallel()
	// AC-003: all scores below warn → SAFE.
	res := []types.EnrichedResult{mkResult("psr/log", 6.9, 4.0, 0.0)}
	got := verdict.Compute(res, defaultThresholds(), false)
	if got.Decision != verdict.DecisionSafe {
		t.Fatalf("Decision = %q, want SAFE", got.Decision)
	}
	if got.SafeCount != 3 {
		t.Fatalf("SafeCount = %d, want 3", got.SafeCount)
	}
	if !strings.Contains(got.Reason, "no vulns") {
		t.Fatalf("Reason = %q; want SAFE phrasing", got.Reason)
	}
}

func TestCompute_EmptyInput(t *testing.T) {
	t.Parallel()
	got := verdict.Compute(nil, defaultThresholds(), false)
	if got.Decision != verdict.DecisionSafe {
		t.Fatalf("Decision = %q, want SAFE", got.Decision)
	}
	if got.BlockCount+got.ReviewCount+got.SafeCount != 0 {
		t.Fatalf("nonzero counts on empty input: %+v", got)
	}
}

func TestCompute_EmptyVulns(t *testing.T) {
	t.Parallel()
	res := []types.EnrichedResult{{Package: types.Package{Name: "clean"}}}
	got := verdict.Compute(res, defaultThresholds(), false)
	if got.Decision != verdict.DecisionSafe {
		t.Fatalf("Decision = %q, want SAFE", got.Decision)
	}
}

func TestCompute_CustomThreshold_US006(t *testing.T) {
	t.Parallel()
	// US-006: --block-cvss=7.0 promotes a 7.5 vuln to BLOCK.
	res := []types.EnrichedResult{mkResult("guzzlehttp/guzzle", 7.5)}
	t7 := verdict.Thresholds{BlockCVSS: 7.0, WarnCVSS: 4.0}
	got := verdict.Compute(res, t7, false)
	if got.Decision != verdict.DecisionBlock {
		t.Fatalf("Decision = %q, want BLOCK at custom threshold", got.Decision)
	}
	if got.BlockCount != 1 {
		t.Fatalf("BlockCount = %d, want 1", got.BlockCount)
	}
}

func TestCompute_BoundaryInclusive(t *testing.T) {
	t.Parallel()
	// Exactly at threshold must count as the higher bucket (inclusive).
	res := []types.EnrichedResult{mkResult("boundary", 9.0, 7.0, 6.99)}
	got := verdict.Compute(res, defaultThresholds(), false)
	if got.BlockCount != 1 {
		t.Fatalf("BlockCount = %d, want 1 (exactly 9.0 is BLOCK)", got.BlockCount)
	}
	if got.ReviewCount != 1 {
		t.Fatalf("ReviewCount = %d, want 1 (exactly 7.0 is REVIEW)", got.ReviewCount)
	}
	if got.SafeCount != 1 {
		t.Fatalf("SafeCount = %d, want 1 (6.99 is SAFE)", got.SafeCount)
	}
}

func TestCompute_MixedPicksWorstReason(t *testing.T) {
	t.Parallel()
	// Decision BLOCK should cite the highest-CVSS vuln, not the first.
	res := []types.EnrichedResult{
		mkResult("a-pkg", 7.5),
		mkResult("z-worst", 9.9, 4.0),
		mkResult("m-pkg", 9.1),
	}
	got := verdict.Compute(res, defaultThresholds(), false)
	if got.Decision != verdict.DecisionBlock {
		t.Fatalf("Decision = %q, want BLOCK", got.Decision)
	}
	if !strings.Contains(got.Reason, "z-worst") {
		t.Fatalf("Reason = %q; want worst pkg cited", got.Reason)
	}
	if got.BlockCount != 2 || got.ReviewCount != 1 || got.SafeCount != 1 {
		t.Fatalf("counts = (B=%d R=%d S=%d), want (2,1,1)",
			got.BlockCount, got.ReviewCount, got.SafeCount)
	}
}

func TestCompute_EnrichSkippedPropagates(t *testing.T) {
	t.Parallel()
	got := verdict.Compute(nil, defaultThresholds(), true)
	if !got.EnrichSkipped {
		t.Fatalf("EnrichSkipped = false, want true (propagated)")
	}
}

func TestExitCode_Matrix(t *testing.T) {
	t.Parallel()
	// PRD §7 — 9 cells (3 decisions × 3 failOn modes).
	cases := []struct {
		decision string
		failOn   string
		want     int
	}{
		{verdict.DecisionSafe, verdict.FailOnNone, 0},
		{verdict.DecisionReview, verdict.FailOnNone, 0},
		{verdict.DecisionBlock, verdict.FailOnNone, 0},

		{verdict.DecisionSafe, verdict.FailOnReview, 0},
		{verdict.DecisionReview, verdict.FailOnReview, 1},
		{verdict.DecisionBlock, verdict.FailOnReview, 2},

		{verdict.DecisionSafe, verdict.FailOnBlock, 0},
		{verdict.DecisionReview, verdict.FailOnBlock, 0},
		{verdict.DecisionBlock, verdict.FailOnBlock, 2},
	}
	for _, tc := range cases {
		got := verdict.ExitCode(tc.decision, tc.failOn)
		if got != tc.want {
			t.Errorf("ExitCode(%q, %q) = %d, want %d",
				tc.decision, tc.failOn, got, tc.want)
		}
	}
}

func TestExitCode_UnknownInputsSafe(t *testing.T) {
	t.Parallel()
	// Defensive: malformed strings must not panic and must return 0.
	if got := verdict.ExitCode("BOGUS", "BOGUS"); got != 0 {
		t.Fatalf("ExitCode(bogus,bogus) = %d, want 0", got)
	}
	if got := verdict.ExitCode("", ""); got != 0 {
		t.Fatalf("ExitCode(empty,empty) = %d, want 0", got)
	}
}
