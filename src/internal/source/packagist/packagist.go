// Package packagist implements a VersionSource backed by the public
// Packagist metadata API (https://repo.packagist.org/p2/{vendor}/{name}.json).
//
// The endpoint returns a `packages[name]` array ordered from newest to
// oldest. We pick the first entry whose version is a stable semver
// release; pre-release tags (-dev, -alpha, -beta, -rc, …) are skipped so
// users are not nudged to install unstable upgrades.
//
// Per PRD AC-013 / blueprint §7 error semantics, a 404 from Packagist
// means "library not in registry" and is surfaced as the literal string
// "N/A" with a nil error. All other non-2xx responses propagate as
// errors so the aggregator can abort the run.
package packagist

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/vocweb/libscan-cli/src/internal/httpclient"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// DefaultEndpoint is the production Packagist metadata base URL. Tests
// inject an httptest.Server URL via New.
const DefaultEndpoint = "https://repo.packagist.org"

// NotFound is the sentinel string returned by Latest when the package is
// not present in the registry. Matches PRD AC-013.
const NotFound = "N/A"

// Source queries Packagist for the latest stable version of a Composer
// package.
type Source struct {
	client   *httpclient.Client
	endpoint string
}

// New returns a Source bound to client and endpoint. An empty endpoint
// falls back to DefaultEndpoint so production callers can pass "".
func New(client *httpclient.Client, endpoint string) *Source {
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	endpoint = strings.TrimRight(endpoint, "/")
	return &Source{client: client, endpoint: endpoint}
}

// Supports reports whether this source can answer queries for eco. Only
// the Composer ecosystem is supported.
func (s *Source) Supports(eco types.Ecosystem) bool {
	return eco == types.EcosystemComposer
}

// packagistEnvelope mirrors the subset of the /p2 response we consume.
// We tolerate unknown fields (encoding/json ignores them by default).
type packagistEnvelope struct {
	Packages map[string][]packagistVersion `json:"packages"`
}

type packagistVersion struct {
	Version string `json:"version"`
}

// Latest returns the most recent stable version of pkg.Name. Returns
// NotFound when the package is absent (HTTP 404 or empty version list),
// or when every published version is a pre-release.
func (s *Source) Latest(ctx context.Context, pkg types.Package) (string, error) {
	if s == nil || s.client == nil {
		return "", errors.New("packagist: nil source")
	}
	if !s.Supports(pkg.Ecosystem) {
		return "", fmt.Errorf("packagist: unsupported ecosystem %q", pkg.Ecosystem)
	}
	name := strings.TrimSpace(pkg.Name)
	if name == "" {
		return "", errors.New("packagist: empty package name")
	}

	url := fmt.Sprintf("%s/p2/%s.json", s.endpoint, name)
	var env packagistEnvelope
	if err := s.client.DoJSON(ctx, http.MethodGet, url, nil, &env); err != nil {
		var herr *httpclient.HTTPError
		if errors.As(err, &herr) && herr.StatusCode == http.StatusNotFound {
			return NotFound, nil
		}
		return "", err
	}

	versions, ok := env.Packages[name]
	if !ok || len(versions) == 0 {
		return NotFound, nil
	}
	for _, v := range versions {
		if isStable(v.Version) {
			return v.Version, nil
		}
	}
	// No stable release found — treat as absent rather than returning a
	// dev version we would never recommend installing.
	return NotFound, nil
}

// isStable reports whether v looks like a release version. It rejects
// the common Composer pre-release suffixes (case-insensitive) so users
// are not steered toward unstable upgrades. We deliberately operate on
// the raw string instead of pulling in a semver parser — Packagist's
// version field is not strict SemVer (e.g. "v1.2.3", "dev-master").
func isStable(v string) bool {
	if v == "" {
		return false
	}
	lower := strings.ToLower(v)
	// "dev-master", "dev-main", etc.
	if strings.HasPrefix(lower, "dev-") {
		return false
	}
	for _, marker := range []string{"-dev", "-alpha", "-beta", "-rc", "-pre", "-snapshot"} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	return true
}
