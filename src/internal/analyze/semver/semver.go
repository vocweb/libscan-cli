// Package semver provides a lightweight upgrade-impact classifier used by the
// report-actionability pipeline. It is intentionally narrow in scope: given a
// currently-installed version string and a proposed fix version string, it
// returns a Class describing how risky the upgrade is from a breaking-change
// standpoint.
//
// The classifier is pure-CPU (no I/O), allocation-free in the hot path, and
// uses only the Go standard library. It is multi-ecosystem (npm, composer,
// pypi, go, etc.) because it operates strictly on the textual SemVer-ish
// shape "MAJOR.MINOR.PATCH[-pre][+build]" after stripping common prefixes
// such as "v" or "=" and surrounding whitespace.
package semver

import (
	"regexp"
	"strconv"
	"strings"
)

// Class enumerates upgrade-impact buckets. See blueprint §10.
type Class string

const (
	// ClassEmpty means current == fix (no upgrade needed / already there).
	ClassEmpty Class = "empty"
	// ClassPatch is a safe patch-level bump.
	ClassPatch Class = "patch"
	// ClassMinor is a backwards-compatible feature bump per SemVer.
	ClassMinor Class = "minor"
	// ClassMajor is an explicit breaking change per SemVer.
	ClassMajor Class = "major"
	// ClassPre1Breaking marks 0.x → 0.(x+n) bumps which by SemVer §4 may
	// contain breaking changes despite the major staying at 0.
	ClassPre1Breaking Class = "pre1-breaking"
	// ClassUnknown is returned when either input cannot be parsed.
	ClassUnknown Class = "unknown"
)

// semverRE matches MAJOR.MINOR.PATCH with an optional pre-release / build
// suffix. Pre-release / build metadata is captured but ignored for class
// determination — two versions differing only in pre-release tag are treated
// as patch-equivalent for upgrade-impact purposes.
var semverRE = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$`)

// parsed holds the numeric triple extracted from a version string.
type parsed struct {
	major, minor, patch int
	// suffix preserves the pre-release / build metadata (everything after the
	// numeric triple, including the leading "-" or "+"). It is NOT used for
	// class ordering, but it IS used to distinguish "same triple, different
	// pre-release" (which is a real, if tiny, version change → ClassPatch)
	// from a true no-op upgrade (ClassEmpty).
	suffix string
	ok     bool
}

// parse strips common prefixes/whitespace and extracts MAJOR.MINOR.PATCH.
// On any failure (empty, malformed, overflow) it returns ok=false rather
// than panicking — Classify maps that to ClassUnknown.
func parse(v string) parsed {
	v = strings.TrimSpace(v)
	// Strip range / equality prefixes commonly seen in lock files.
	v = strings.TrimLeft(v, "=v ")
	v = strings.TrimSpace(v)
	if v == "" {
		return parsed{}
	}
	m := semverRE.FindStringSubmatch(v)
	if m == nil {
		return parsed{}
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return parsed{}
	}
	// Recover the suffix (pre-release/build) by slicing after the numeric
	// triple length. m[0] is the full match including suffix.
	suffix := ""
	if len(m[0]) > len(m[1])+len(m[2])+len(m[3])+2 { // +2 for the two dots
		suffix = m[0][len(m[1])+len(m[2])+len(m[3])+2:]
	}
	return parsed{major: maj, minor: min, patch: pat, suffix: suffix, ok: true}
}

// Classify returns the upgrade-impact Class for moving from current to fix.
//
// Rules (blueprint §10):
//   - Either side unparseable           → ClassUnknown
//   - Identical numeric triple          → ClassEmpty
//   - Both pre-1.0 (major==0) and minor differs → ClassPre1Breaking
//   - Both pre-1.0 (major==0) and only patch differs → ClassPatch
//   - Major differs                     → ClassMajor
//   - Minor differs                     → ClassMinor
//   - Otherwise                         → ClassPatch
func Classify(current, fix string) Class {
	c := parse(current)
	f := parse(fix)
	if !c.ok || !f.ok {
		return ClassUnknown
	}
	if c.major == f.major && c.minor == f.minor && c.patch == f.patch {
		if c.suffix == f.suffix {
			return ClassEmpty
		}
		// Same numeric triple but different pre-release / build metadata
		// (e.g. 1.2.3-beta → 1.2.3). Treat as the smallest non-empty bump.
		return ClassPatch
	}
	if c.major == 0 && f.major == 0 {
		if c.minor != f.minor {
			return ClassPre1Breaking
		}
		return ClassPatch
	}
	if c.major != f.major {
		return ClassMajor
	}
	if c.minor != f.minor {
		return ClassMinor
	}
	return ClassPatch
}
