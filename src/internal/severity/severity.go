// Package severity maps CVSS v3 base scores to the coarse severity
// buckets defined in internal/types. The mapping follows PRD §6 AC-005:
//
//	score >= 9.0           -> CRITICAL
//	7.0 <= score < 9.0     -> HIGH
//	4.0 <= score < 7.0     -> MEDIUM
//	0.0 <  score < 4.0     -> LOW
//	score == 0 (or < 0/NaN) -> UNKNOWN
//
// The function is deliberately tolerant of malformed upstream data:
// negative scores, NaN, and scores above 10.0 are clamped to the
// nearest defined bucket so callers do not have to pre-validate input.
package severity

import (
	"math"

	"github.com/vocweb/libscan-cli/src/internal/types"
)

// Bucket converts a CVSS v3 base score to a types.Severity bucket.
//
// A score of exactly 0 (or any non-finite / negative value) is treated
// as "no score available" and returns SeverityUnknown. Scores above 10
// are treated as CRITICAL — upstream advisories occasionally publish
// inflated values and we prefer to surface them rather than silently
// drop the row.
func Bucket(score float64) types.Severity {
	switch {
	case math.IsNaN(score), math.IsInf(score, 0), score < 0:
		return types.SeverityUnknown
	case score == 0:
		return types.SeverityUnknown
	case score >= 9.0:
		return types.SeverityCritical
	case score >= 7.0:
		return types.SeverityHigh
	case score >= 4.0:
		return types.SeverityMedium
	default:
		// 0 < score < 4.0
		return types.SeverityLow
	}
}

// Rank returns a numeric weight for a severity bucket so callers can
// compare two severities without depending on string ordering. Higher
// rank means higher severity. UNKNOWN ranks lowest so that any known
// severity wins when computing MaxSeverity.
func Rank(s types.Severity) int {
	switch s {
	case types.SeverityCritical:
		return 4
	case types.SeverityHigh:
		return 3
	case types.SeverityMedium:
		return 2
	case types.SeverityLow:
		return 1
	default:
		return 0
	}
}

// Max returns the higher-severity bucket of a and b. When both are
// equal the value of a is returned.
func Max(a, b types.Severity) types.Severity {
	if Rank(b) > Rank(a) {
		return b
	}
	return a
}
