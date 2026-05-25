package severity_test

import (
	"math"
	"testing"

	"github.com/vocweb/libscan-cli/src/internal/severity"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

func TestBucket(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		score float64
		want  types.Severity
	}{
		// Boundary: exactly 0 means "no score".
		{"zero score is unknown", 0.0, types.SeverityUnknown},
		// Just above zero is LOW (the > 0 boundary in the PRD).
		{"epsilon above zero is low", 0.1, types.SeverityLow},
		// LOW upper boundary.
		{"just below 4.0 is low", 3.9, types.SeverityLow},
		// MEDIUM lower boundary (inclusive).
		{"exactly 4.0 is medium", 4.0, types.SeverityMedium},
		{"middle of medium is medium", 5.5, types.SeverityMedium},
		{"just below 7.0 is medium", 6.9, types.SeverityMedium},
		// HIGH lower boundary (inclusive).
		{"exactly 7.0 is high", 7.0, types.SeverityHigh},
		{"middle of high is high", 8.0, types.SeverityHigh},
		{"just below 9.0 is high", 8.9, types.SeverityHigh},
		// CRITICAL lower boundary (inclusive).
		{"exactly 9.0 is critical", 9.0, types.SeverityCritical},
		{"perfect ten is critical", 10.0, types.SeverityCritical},
		// Out-of-range / malformed inputs.
		{"above ten clamps to critical", 11.5, types.SeverityCritical},
		{"negative score is unknown", -1.0, types.SeverityUnknown},
		{"NaN is unknown", math.NaN(), types.SeverityUnknown},
		{"+Inf is unknown", math.Inf(1), types.SeverityUnknown},
		{"-Inf is unknown", math.Inf(-1), types.SeverityUnknown},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := severity.Bucket(tc.score)
			if got != tc.want {
				t.Fatalf("Bucket(%v) = %q, want %q", tc.score, got, tc.want)
			}
		})
	}
}

func TestRank(t *testing.T) {
	t.Parallel()

	// Each bucket must rank strictly above the next-lower one so that
	// Max() can rely on the ordering.
	order := []types.Severity{
		types.SeverityUnknown,
		types.SeverityLow,
		types.SeverityMedium,
		types.SeverityHigh,
		types.SeverityCritical,
	}
	for i := 1; i < len(order); i++ {
		lo, hi := order[i-1], order[i]
		if severity.Rank(hi) <= severity.Rank(lo) {
			t.Fatalf("Rank(%q)=%d should exceed Rank(%q)=%d",
				hi, severity.Rank(hi), lo, severity.Rank(lo))
		}
	}

	// Unrecognised severity values fall back to the UNKNOWN rank so
	// upstream typos do not poison comparisons.
	if got := severity.Rank(types.Severity("BOGUS")); got != severity.Rank(types.SeverityUnknown) {
		t.Fatalf("Rank(BOGUS) = %d, want %d", got, severity.Rank(types.SeverityUnknown))
	}
}

func TestMax(t *testing.T) {
	t.Parallel()

	cases := []struct {
		a, b, want types.Severity
	}{
		{types.SeverityLow, types.SeverityHigh, types.SeverityHigh},
		{types.SeverityCritical, types.SeverityHigh, types.SeverityCritical},
		{types.SeverityUnknown, types.SeverityLow, types.SeverityLow},
		{types.SeverityMedium, types.SeverityMedium, types.SeverityMedium},
		{types.SeverityUnknown, types.SeverityUnknown, types.SeverityUnknown},
	}
	for _, tc := range cases {
		got := severity.Max(tc.a, tc.b)
		if got != tc.want {
			t.Fatalf("Max(%q,%q) = %q, want %q", tc.a, tc.b, got, tc.want)
		}
	}
}
