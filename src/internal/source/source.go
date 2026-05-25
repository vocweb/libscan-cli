// Package source defines the abstract interfaces every external data
// source must satisfy. Sources are the only components in libscan-cli
// that talk to the network; everything downstream (aggregator, report)
// consumes them through these interfaces so tests can swap in fakes.
//
// Three roles are recognised, matching blueprint §6:
//
//   - CVESource    — vulnerability lookups (OSV.dev today)
//   - VersionSource — "latest stable" lookups per registry (Packagist, npm)
//   - EOLSource    — runtime / framework end-of-life lookups (endoflife.date)
//
// Implementations live in sub-packages (source/osv, source/packagist, …).
package source

import (
	"context"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/types"
)

// CVESource resolves a list of packages to their known advisories.
//
// QueryBatch MUST return a slice with len == len(pkgs); the result at
// index i contains the vulnerabilities affecting pkgs[i], possibly an
// empty slice. Ordering parity lets the aggregator zip results with the
// original package list without extra bookkeeping.
//
// On any non-recoverable transport / decode error the implementation
// SHOULD return (nil, err) — partial results are not allowed because
// the scan fails-fast per AC-010.
type CVESource interface {
	QueryBatch(ctx context.Context, pkgs []types.Package) ([][]types.Vulnerability, error)
}

// VersionSource resolves a package to the latest stable version
// published in its registry. Implementations should report support for
// a specific ecosystem via Supports so the aggregator can pick the
// right backend.
type VersionSource interface {
	// Supports reports whether this source can answer Latest for eco.
	Supports(eco types.Ecosystem) bool
	// Latest returns the latest stable semver string for pkg, or "N/A"
	// when the package is not present in the registry (AC-013).
	Latest(ctx context.Context, pkg types.Package) (string, error)
}

// EOLSource maps a (product, cycle) pair (e.g. "php", "8.1") to its
// end-of-life record from endoflife.date. Implementations should return
// (nil, nil) when the product is unknown and (status, nil) — possibly
// with EOL=false — when the cycle is still supported.
type EOLSource interface {
	EOL(ctx context.Context, product string, cycle string) (*types.EOLStatus, error)
}

// EPSSSource resolves CVE IDs to their FIRST.org EPSS
// exploit-probability score in [0.0, 1.0].
//
// Scores MUST return a map keyed by the input CVE ID; a CVE missing
// from the upstream dataset is represented by an absent key (callers
// treat that as score 0). Duplicate inputs collapse to one map entry.
//
// On any transport / decode error the implementation returns (nil, err)
// — partial maps are not allowed. The aggregator decides whether the
// failure is fatal or downgraded to a warning via BestEffort.
type EPSSSource interface {
	Scores(ctx context.Context, cveIDs []string) (map[string]float64, error)
}

// KEVSource reports whether a CVE is in CISA's Known Exploited
// Vulnerabilities catalog. Implementations are expected to cache the
// dataset on disk (24h TTL per blueprint §4) so per-CVE lookups are
// O(1) after the first Refresh.
//
// Listed MUST return (false, nil) for unknown CVE IDs (not an error).
// On lookup failure (e.g. cache miss with no network) it returns
// (false, err) so the caller can attribute the gap.
//
// Refresh primes / revalidates the cache. The returned fetched flag is
// true when a network fetch actually occurred; cachedAt is the on-disk
// freshness timestamp (UTC). A non-nil err with a stale-but-usable
// cache still permits subsequent Listed calls — callers should surface
// the err as a warning rather than abort.
type KEVSource interface {
	Listed(ctx context.Context, cveID string) (bool, error)
	Refresh(ctx context.Context) (fetched bool, cachedAt time.Time, err error)
}
