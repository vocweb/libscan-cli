// Package npmregistry implements a VersionSource backed by the public
// npm registry (https://registry.npmjs.org/{name}).
//
// We only need the `dist-tags.latest` field, so the request decodes into
// a small struct that ignores everything else in the (very large)
// package document.
//
// Scoped packages (`@scope/name`) require URL-encoding of the slash so
// the registry routes correctly: `/@scope%2Fname`. Unscoped names are
// passed through unchanged.
//
// Per PRD AC-013 / blueprint §7, a 404 maps to the sentinel "N/A" with
// nil error; all other non-2xx responses surface as errors.
package npmregistry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/vocweb/libscan-cli/src/internal/httpclient"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// DefaultEndpoint is the production npm registry base URL.
const DefaultEndpoint = "https://registry.npmjs.org"

// NotFound is the sentinel returned by Latest when the package is not
// present in the registry. Matches PRD AC-013.
const NotFound = "N/A"

// Source queries the npm registry for the latest dist-tag of a package.
type Source struct {
	client   *httpclient.Client
	endpoint string
}

// New returns a Source bound to client and endpoint. An empty endpoint
// falls back to DefaultEndpoint.
func New(client *httpclient.Client, endpoint string) *Source {
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	endpoint = strings.TrimRight(endpoint, "/")
	return &Source{client: client, endpoint: endpoint}
}

// Supports reports whether eco is the npm ecosystem.
func (s *Source) Supports(eco types.Ecosystem) bool {
	return eco == types.EcosystemNPM
}

type npmDoc struct {
	DistTags map[string]string `json:"dist-tags"`
}

// Latest returns the version pointed at by `dist-tags.latest`. Returns
// NotFound when the package is absent or has no `latest` dist-tag.
func (s *Source) Latest(ctx context.Context, pkg types.Package) (string, error) {
	if s == nil || s.client == nil {
		return "", errors.New("npmregistry: nil source")
	}
	if !s.Supports(pkg.Ecosystem) {
		return "", fmt.Errorf("npmregistry: unsupported ecosystem %q", pkg.Ecosystem)
	}
	name := strings.TrimSpace(pkg.Name)
	if name == "" {
		return "", errors.New("npmregistry: empty package name")
	}

	url := fmt.Sprintf("%s/%s", s.endpoint, encodeName(name))
	var doc npmDoc
	if err := s.client.DoJSON(ctx, http.MethodGet, url, nil, &doc); err != nil {
		var herr *httpclient.HTTPError
		if errors.As(err, &herr) && herr.StatusCode == http.StatusNotFound {
			return NotFound, nil
		}
		return "", err
	}
	latest := strings.TrimSpace(doc.DistTags["latest"])
	if latest == "" {
		return NotFound, nil
	}
	return latest, nil
}

// encodeName encodes pkg name for use in the registry URL path.
//
// Scoped names contain a forward slash that must be percent-encoded
// (`@scope/name` -> `@scope%2Fname`); unscoped names are returned as-is
// because the registry tolerates plain ASCII package names verbatim and
// we do not want to introduce surprising re-encodings.
func encodeName(name string) string {
	if strings.HasPrefix(name, "@") {
		// Only encode the first slash — npm package names never contain
		// more than one.
		if i := strings.Index(name, "/"); i > 0 {
			return name[:i] + "%2F" + name[i+1:]
		}
	}
	return name
}
