// Package risk computes the composite ranking signal that drives row
// order in every renderer.
//
// Score collapses (CVSS, EPSS, KEV-listed, dep-kind) into a single
// float so PMs see the most actionable row first. Sort applies that
// ranking in-place across a slice of EnrichedResult.
//
// Both helpers are pure — no I/O, no globals, no input mutation beyond
// the explicit in-place sort.
package risk

import (
	"sort"

	"github.com/vocweb/libscan-cli/src/internal/severity"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// Defaults applied when an input field is missing, per PRD §7 and
// blueprint §11. Exposed as constants so tests and the aggregator can
// reference the same numbers.
const (
	// DefaultCVSS replaces a zero CVSSScore so an unscored advisory
	// still gets a meaningful ranking (~mid-MEDIUM).
	DefaultCVSS = 5.0
	// MinEPSS floors the EPSS factor so a missing / zero EPSS score
	// does not zero out the entire product.
	MinEPSS = 0.01
	// KEVMultiplier doubles the score of KEV-listed vulns to push
	// real-world-exploited issues to the top.
	KEVMultiplier = 2.0
	// TransitiveMultiplier halves the score of transitive deps because
	// fixing them requires coordinating with an upstream maintainer
	// (lower immediate actionability than a direct dep).
	TransitiveMultiplier = 0.5
)

// DepKind values understood by Score. "direct" and any unknown value
// (including empty string) map to multiplier 1.0; only the literal
// "transitive" reduces the score.
const (
	DepKindDirect     = "direct"
	DepKindTransitive = "transitive"
)

// Score computes the per-vulnerability composite risk:
//
//	score = cvss * max(epss, 0.01) * kevMult * depMult
//
// where missing CVSS defaults to 5.0, missing EPSS is floored at 0.01,
// kevMult is 2.0 when kevListed, and depMult is 0.5 only for an
// explicit "transitive" depKind. The function is total — every input
// combination yields a finite, non-negative float64.
func Score(v types.Vulnerability, kevListed bool, depKind string) float64 {
	cvss := v.CVSSScore
	// Treat non-positive or NaN scores as "unscored" and substitute
	// the PRD-defined default. (CVSS is defined on [0,10]; anything
	// outside or NaN is upstream malformed data.)
	if !(cvss > 0) { // false for NaN, 0, and negatives
		cvss = DefaultCVSS
	}

	epss := v.EPSSScore
	if !(epss >= MinEPSS) { // false for NaN and anything < 0.01
		epss = MinEPSS
	}

	kevMult := 1.0
	if kevListed {
		kevMult = KEVMultiplier
	}

	depMult := 1.0
	if depKind == DepKindTransitive {
		depMult = TransitiveMultiplier
	}

	return cvss * epss * kevMult * depMult
}

// Sort orders results in-place by the precomputed RiskScore field per
// PRD §7 / AC-008:
//
//  1. RiskScore DESC (highest first)
//  2. severity DESC (CRITICAL before HIGH, etc.) on tie
//  3. Package.Name ASC (alphabetical) on tie
//
// sort.SliceStable is used so the runtime keeps any caller-imposed
// secondary order whenever all three keys match (e.g. lock-file path).
//
// Sort does not recompute RiskScore — the aggregator is responsible for
// populating EnrichedResult.RiskScore via Score before calling Sort.
// This keeps Sort cheap and decouples the two concerns.
func Sort(results []types.EnrichedResult) {
	sort.SliceStable(results, func(i, j int) bool {
		a, b := &results[i], &results[j]
		if a.RiskScore != b.RiskScore {
			return a.RiskScore > b.RiskScore
		}
		ra, rb := severity.Rank(a.MaxSeverity), severity.Rank(b.MaxSeverity)
		if ra != rb {
			return ra > rb
		}
		return a.Package.Name < b.Package.Name
	})
}
