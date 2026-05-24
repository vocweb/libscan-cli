// Package remediation derives an upgrade target that simultaneously
// satisfies every "fixedIn" version published across a set of
// vulnerabilities affecting one package (PRD AC-009 / blueprint §
// remediation).
//
// The function is intentionally pure: it does not perform network IO,
// it does not consult the registry, and it does not know about the
// ecosystem-specific version policy. It operates purely on semver
// strings supplied by the aggregator.
package remediation

import (
	"sort"

	"github.com/Masterminds/semver/v3"

	"github.com/vocweb/libscan-cli/src/internal/types"
)

// SuggestFix picks the smallest semver version V such that:
//
//   - V >= current (the user is never asked to downgrade), and
//   - V >= every non-empty FixedIn across vulns (so the user lands on
//     a release that fixes every known advisory at once).
//
// It returns "" when:
//
//   - vulns is empty (nothing to fix), or
//   - none of the vulns published a FixedIn version (no actionable
//     remediation), or
//   - current is already >= the maximum FixedIn (the user is already
//     safe — caller should drop the suggestion to avoid noise).
//
// Invalid semver inputs are skipped rather than failing the whole
// computation; the aggregator already logs malformed upstream data.
func SuggestFix(current string, vulns []types.Vulnerability) string {
	if len(vulns) == 0 {
		return ""
	}

	fixes := make([]*semver.Version, 0, len(vulns))
	for _, v := range vulns {
		if v.FixedIn == "" {
			continue
		}
		ver, err := semver.NewVersion(v.FixedIn)
		if err != nil {
			continue
		}
		fixes = append(fixes, ver)
	}
	if len(fixes) == 0 {
		return ""
	}

	// The smallest version that is >= every FixedIn is simply the
	// maximum of the FixedIn set (each FixedIn is a lower bound on the
	// answer; the tightest lower bound is the max).
	sort.Slice(fixes, func(i, j int) bool { return fixes[i].LessThan(fixes[j]) })
	target := fixes[len(fixes)-1]

	// If current is parseable and already >= target, no upgrade needed.
	if current != "" {
		if cur, err := semver.NewVersion(current); err == nil {
			if !cur.LessThan(target) {
				return ""
			}
		}
	}

	return target.Original()
}
