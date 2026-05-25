// Package verdict computes a single PASS / REVIEW / BLOCK decision for a
// scan run from the per-package EnrichedResult slice.
//
// Verdict is a pure function of (results, thresholds, enrichSkipped) — it
// does no I/O and never mutates its inputs. Callers (aggregator) feed the
// result into types.ScanReport.Verdict and pass Decision + FailOn to
// ExitCode for the CLI exit-status mapping (PRD §7).
package verdict

import (
	"fmt"

	"github.com/vocweb/libscan-cli/src/internal/types"
)

// Decision constants surfaced in Result.Decision and consumed by ExitCode
// and renderers. Strings are stable — they appear verbatim in JSON output
// and verdict banners.
const (
	DecisionSafe   = "SAFE"
	DecisionReview = "REVIEW"
	DecisionBlock  = "BLOCK"
)

// FailOn constants accepted by ExitCode. Empty string ("not set") means
// the CLI never elevates the exit code above 0 regardless of decision.
const (
	FailOnNone   = ""
	FailOnReview = "REVIEW"
	FailOnBlock  = "BLOCK"
)

// Thresholds holds the CVSS cut-offs and the --fail-on selection. Both
// thresholds are inclusive lower bounds (score >= threshold triggers).
type Thresholds struct {
	// BlockCVSS is the inclusive lower bound that promotes a vuln into
	// the BLOCK bucket (PRD default 9.0).
	BlockCVSS float64
	// WarnCVSS is the inclusive lower bound for the REVIEW bucket (PRD
	// default 7.0). Must be <= BlockCVSS; the caller is responsible for
	// validating that in config — Compute tolerates inversion by simply
	// treating the higher of the two as BLOCK.
	WarnCVSS float64
	// FailOn is the CLI --fail-on selector: "", "REVIEW", or "BLOCK".
	// Compute does not read this field; it is plumbed through Result so
	// the caller has a single struct to pass to ExitCode.
	FailOn string
}

// Result is the output of Compute: the decision plus the bucket counts
// and an EnrichSkipped flag so renderers can warn that the verdict is a
// CVSS-only baseline when EPSS/KEV enrichment failed.
type Result struct {
	// Decision is one of DecisionSafe / DecisionReview / DecisionBlock.
	Decision string
	// Reason is a one-line human summary suitable for the verdict
	// banner (e.g. "1 vuln ≥9.0 in laravel/framework (CVE-2024-1, CVSS 9.8)").
	Reason string
	// BlockCount counts vulnerabilities with CVSS >= BlockCVSS.
	BlockCount int
	// ReviewCount counts vulnerabilities with WarnCVSS <= CVSS < BlockCVSS.
	ReviewCount int
	// SafeCount counts vulnerabilities with CVSS < WarnCVSS (including
	// vulns with no score; CVSS 0 falls below any positive WarnCVSS).
	SafeCount int
	// EnrichSkipped propagates the caller's flag verbatim so renderers
	// can display the "CVSS-only verdict" warning.
	EnrichSkipped bool
}

// Compute classifies every vulnerability across every result against the
// thresholds and returns a Result. It is pure: results is read-only and
// is never sorted or mutated.
//
// Bucket rules (PRD §7, blueprint §11):
//
//	cvss >= block          -> BLOCK bucket
//	warn <= cvss < block   -> REVIEW bucket
//	cvss < warn            -> SAFE bucket
//
// The overall Decision is BLOCK if any vuln fell in the BLOCK bucket,
// else REVIEW if any landed in the REVIEW bucket, else SAFE. Reason is
// derived from the single highest-CVSS vuln across the run when the
// decision is REVIEW or BLOCK; for SAFE the reason is a fixed string.
//
// Empty input (no results, or results with no vulns) -> SAFE.
func Compute(results []types.EnrichedResult, t Thresholds, enrichSkipped bool) Result {
	out := Result{
		Decision:      DecisionSafe,
		EnrichSkipped: enrichSkipped,
	}

	// Track the worst (highest-CVSS) vuln across the run so we can
	// build a meaningful Reason for REVIEW/BLOCK without re-scanning.
	var worstScore float64 = -1 // -1 so any real score (incl. 0) wins
	var worstVulnID string
	var worstPkg string

	for i := range results {
		r := &results[i]
		for j := range r.Vulnerabilities {
			v := r.Vulnerabilities[j]
			switch {
			case v.CVSSScore >= t.BlockCVSS:
				out.BlockCount++
				out.Decision = DecisionBlock
			case v.CVSSScore >= t.WarnCVSS:
				out.ReviewCount++
				if out.Decision != DecisionBlock {
					out.Decision = DecisionReview
				}
			default:
				out.SafeCount++
			}

			if v.CVSSScore > worstScore {
				worstScore = v.CVSSScore
				worstVulnID = v.ID
				worstPkg = r.Package.Name
			}
		}
	}

	out.Reason = buildReason(out.Decision, worstScore, worstVulnID, worstPkg, t)
	return out
}

// buildReason crafts the one-line summary attached to a Result.
//
// For SAFE: a fixed, threshold-aware string ("no vulns ≥ 7.0 CVSS"). For
// REVIEW/BLOCK: cite the worst vuln's package, CVE, and score so the PM
// can act without scanning the table.
func buildReason(decision string, worstScore float64, worstVulnID, worstPkg string, t Thresholds) string {
	if decision == DecisionSafe {
		// Use WarnCVSS so the threshold appearing in the message
		// matches the bucket that the run actually checked against.
		return fmt.Sprintf("no vulns ≥ %.1f CVSS", t.WarnCVSS)
	}
	// Guard against the (impossible-in-normal-flow) case where the
	// decision is set but no vuln was tracked — keep the renderer
	// honest with a fallback rather than printing "in  (, CVSS 0.0)".
	if worstVulnID == "" || worstPkg == "" {
		return fmt.Sprintf("verdict %s (worst vuln unavailable)", decision)
	}
	threshold := t.WarnCVSS
	label := "vuln"
	if decision == DecisionBlock {
		threshold = t.BlockCVSS
		// "1 CRITICAL ≥9.0 in laravel/framework (CVE-2024-1, CVSS 9.8)"
		// — match PRD §AC-001 phrasing as closely as a pure function can.
		label = "vuln"
	}
	return fmt.Sprintf("1 %s ≥%.1f in %s (%s, CVSS %.1f)",
		label, threshold, worstPkg, worstVulnID, worstScore)
}

// ExitCode maps a (decision, failOn) pair to the process exit code per
// the PRD §7 matrix:
//
//	                SAFE  REVIEW  BLOCK
//	FailOn=""       0     0       0
//	FailOn=REVIEW   0     1       2
//	FailOn=BLOCK    0     0       2
//
// Unknown decision or unknown failOn fall through to 0 — the CLI's job
// is to validate inputs; ExitCode never panics on malformed strings so
// it stays safe to call from defer paths.
func ExitCode(decision, failOn string) int {
	switch failOn {
	case FailOnBlock:
		if decision == DecisionBlock {
			return 2
		}
		return 0
	case FailOnReview:
		switch decision {
		case DecisionBlock:
			return 2
		case DecisionReview:
			return 1
		default:
			return 0
		}
	default:
		return 0
	}
}
