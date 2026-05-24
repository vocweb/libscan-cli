// Package endoflife implements an EOLSource backed by the public
// endoflife.date API (https://endoflife.date/api/{product}.json).
//
// Per blueprint §11, this source performs at most one HTTP call per
// product per run: results are memoized in a sync.Map keyed by product
// id. Cycle matching uses string-prefix on the cycle field, which is
// how endoflife.date encodes major / major.minor lines (e.g. "8.1",
// "20", "11").
//
// 404 responses are intentionally treated as a non-error nil result —
// many frameworks libscan-cli detects (yii, codeigniter, ...) may not
// be published on endoflife.date and we do not want a missing product
// to abort the whole scan. Other non-2xx errors propagate via the
// project httpclient's normal retry / fail-fast semantics.
package endoflife

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/vocweb/libscan-cli/src/internal/httpclient"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// DefaultEndpoint is the canonical endoflife.date API root. Tests
// inject an httptest.Server URL instead.
const DefaultEndpoint = "https://endoflife.date"

// Source queries endoflife.date for runtime / framework EOL info.
//
// A Source is safe for concurrent use: every mutable field is either
// the underlying httpclient (already concurrency-safe) or the sync.Map
// product cache.
type Source struct {
	client   *httpclient.Client
	endpoint string
	cache    sync.Map // map[string][]rawCycle
}

// New constructs a Source. If endpoint is empty the public
// endoflife.date endpoint is used. The base URL must not end in
// "/api" — the path is appended internally.
func New(client *httpclient.Client, endpoint string) *Source {
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	return &Source{
		client:   client,
		endpoint: strings.TrimRight(endpoint, "/"),
	}
}

// rawCycle mirrors the shape of one element in the endoflife.date
// array response. The `eol` field is polymorphic: the API returns
// either a boolean (e.g. `false` for an active cycle) or an ISO-8601
// date string ("2024-11-25"). We capture it as json.RawMessage and
// normalize in interpret().
type rawCycle struct {
	Cycle       string          `json:"cycle"`
	EOL         json.RawMessage `json:"eol"`
	Support     json.RawMessage `json:"support"`
	Latest      string          `json:"latest"`
	LatestDate  string          `json:"latestReleaseDate"`
	ReleaseDate string          `json:"releaseDate"`
}

// EOL returns the EOLStatus for (product, cycle), or nil if either the
// product is unknown to endoflife.date (404) or no cycle in the
// product matches the given cycle prefix.
//
// Cycle matching: a cycle field of "8.1" matches inputs "8.1",
// "8.1.10", or "8.1.10-rc1"; "20" matches "20", "20.0.0". This mirrors
// how endoflife.date groups patch releases under a major / minor line.
func (s *Source) EOL(ctx context.Context, product, cycle string) (*types.EOLStatus, error) {
	if s == nil {
		return nil, errors.New("endoflife: nil source")
	}
	product = strings.TrimSpace(product)
	cycle = strings.TrimSpace(cycle)
	if product == "" || cycle == "" {
		return nil, nil
	}

	cycles, err := s.fetch(ctx, product)
	if err != nil {
		return nil, err
	}
	if cycles == nil {
		// 404 — product not tracked.
		return nil, nil
	}

	match := matchCycle(cycles, cycle)
	if match == nil {
		return nil, nil
	}

	isEOL, eolDate := interpretBoolDate(match.EOL)
	return &types.EOLStatus{
		Product:     product,
		Cycle:       match.Cycle,
		EOL:         isEOL,
		EOLDate:     eolDate,
		LatestPatch: match.Latest,
	}, nil
}

// fetch returns the cached cycle list for product, performing at most
// one HTTP GET per (Source, product). A sentinel empty slice is cached
// for 404 so subsequent calls also short-circuit.
func (s *Source) fetch(ctx context.Context, product string) ([]rawCycle, error) {
	if v, ok := s.cache.Load(product); ok {
		if v == nil {
			return nil, nil
		}
		return v.([]rawCycle), nil
	}

	requestURL := fmt.Sprintf("%s/api/%s.json", s.endpoint, url.PathEscape(product))
	var cycles []rawCycle
	err := s.client.DoJSON(ctx, "GET", requestURL, nil, &cycles)
	if err != nil {
		var httpErr *httpclient.HTTPError
		if errors.As(err, &httpErr) && httpErr.StatusCode == 404 {
			// Cache the negative so we don't re-hit the API for the
			// same unknown product (e.g. "yii") later in the run.
			s.cache.Store(product, ([]rawCycle)(nil))
			return nil, nil
		}
		return nil, fmt.Errorf("endoflife: query %q: %w", product, err)
	}

	// LoadOrStore guards against a race where two goroutines fetch the
	// same product concurrently — both results are equivalent, so we
	// keep whichever landed first.
	actual, _ := s.cache.LoadOrStore(product, cycles)
	if existing, ok := actual.([]rawCycle); ok {
		return existing, nil
	}
	return cycles, nil
}

// matchCycle finds the cycle entry whose Cycle string is a prefix of
// the caller-supplied version. The longest matching prefix wins so
// "8.1" beats "8" when both are present.
func matchCycle(cycles []rawCycle, version string) *rawCycle {
	var best *rawCycle
	bestLen := -1
	for i := range cycles {
		c := &cycles[i]
		if c.Cycle == "" {
			continue
		}
		if !cyclePrefixMatch(c.Cycle, version) {
			continue
		}
		if len(c.Cycle) > bestLen {
			best = c
			bestLen = len(c.Cycle)
		}
	}
	return best
}

// cyclePrefixMatch reports whether cycle is a component-aligned prefix
// of version. Example: cycle "8.1" matches "8.1.10" but not "8.10";
// cycle "8.1.10" matches itself exactly.
func cyclePrefixMatch(cycle, version string) bool {
	if cycle == version {
		return true
	}
	if !strings.HasPrefix(version, cycle) {
		return false
	}
	// The next rune after the prefix must be a component separator,
	// otherwise "8.1" would spuriously match "8.10".
	next := version[len(cycle)]
	return next == '.' || next == '-' || next == '+'
}

// interpretBoolDate normalizes the polymorphic eol / support field:
//   - JSON `true`  -> (true, "")
//   - JSON `false` -> (false, "")
//   - JSON string  -> (date-in-past?, date-string)
//   - missing/null -> (false, "")
//
// We do not parse the date relative to time.Now here — that policy
// belongs in the aggregator / renderer. EOLDate is reported verbatim
// so downstream code can decide.
func interpretBoolDate(raw json.RawMessage) (bool, string) {
	if len(raw) == 0 {
		return false, ""
	}
	// Trim leading whitespace defensively.
	trimmed := strings.TrimSpace(string(raw))
	switch trimmed {
	case "true":
		return true, ""
	case "false", "null":
		return false, ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s != "", s
	}
	return false, ""
}

// ProductsForPackages derives the set of endoflife.date product ids
// implied by a slice of packages. Mapping is per task-010 / blueprint
// §7.4. The PHP runtime product is intentionally omitted — v1 cannot
// detect the local PHP version reliably from a lock file alone (the
// `platform` constraint is advisory). Order in the returned slice is
// stable so tests can assert deterministically.
func ProductsForPackages(pkgs []types.Package) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(p string) {
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	for _, p := range pkgs {
		switch p.Ecosystem {
		case types.EcosystemComposer:
			switch p.Name {
			case "laravel/framework":
				add("laravel")
			case "yiisoft/yii2":
				add("yii")
			case "codeigniter/framework":
				add("codeigniter")
			}
		case types.EcosystemNPM:
			switch p.Name {
			case "next":
				add("nextjs")
			case "nuxt":
				add("nuxt")
			case "react":
				add("react")
			}
		}
	}
	return out
}
