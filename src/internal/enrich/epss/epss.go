// Package epss implements source.EPSSSource against FIRST.org's public
// EPSS API (https://api.first.org/data/v1/epss).
//
// The API answers a comma-separated `cve=` query and returns a JSON
// envelope of the shape:
//
//	{"status":"OK","data":[{"cve":"CVE-2024-1234","epss":"0.4233", ...}]}
//
// This client batches input CVE IDs (default 100 per request — the API
// caps URL length around a few KiB) and converts the string `epss`
// field to float64. CVE IDs absent from the response are also absent
// from the returned map; callers (the aggregator) treat that as score 0.
//
// Network policy (timeout, retry, backoff, User-Agent) is delegated to
// httpclient — this file only owns request shaping and response decoding.
package epss

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/vocweb/libscan-cli/src/internal/httpclient"
	"github.com/vocweb/libscan-cli/src/internal/source"
)

// DefaultBatchSize is the per-request CVE count. 100 keeps the URL well
// below typical 8 KiB server limits while minimising round-trips.
const DefaultBatchSize = 100

// Options configures a Client. Endpoint and HTTP are required; BatchSize
// falls back to DefaultBatchSize when non-positive.
type Options struct {
	// Endpoint is the FIRST.org EPSS base URL (no query string).
	Endpoint string
	// HTTP carries the shared retry/timeout policy.
	HTTP *httpclient.Client
	// BatchSize overrides DefaultBatchSize when > 0.
	BatchSize int
}

// Client is a FIRST.org EPSS API client. Safe for concurrent use because
// it holds no mutable state beyond the shared httpclient.
type Client struct {
	Endpoint  string
	HTTP      *httpclient.Client
	BatchSize int
}

// Compile-time assertion that Client satisfies source.EPSSSource.
var _ source.EPSSSource = (*Client)(nil)

// New constructs a Client from Options, applying defaults.
func New(opts Options) *Client {
	bs := opts.BatchSize
	if bs <= 0 {
		bs = DefaultBatchSize
	}
	return &Client{
		Endpoint:  opts.Endpoint,
		HTTP:      opts.HTTP,
		BatchSize: bs,
	}
}

// envelope mirrors the FIRST.org response shape. Only the fields we use
// are decoded; unknown fields are ignored by encoding/json.
type envelope struct {
	Status string  `json:"status"`
	Data   []entry `json:"data"`
}

type entry struct {
	CVE  string `json:"cve"`
	EPSS string `json:"epss"`
}

// Scores returns the EPSS score for each CVE in cveIDs. An empty or nil
// input returns (empty-map, nil) without performing any HTTP call.
// Duplicate inputs collapse to a single map entry. CVE IDs missing from
// the upstream dataset are absent from the result map.
//
// On any transport / decode error the partial map is discarded and
// (nil, err) is returned — the aggregator decides whether the failure is
// fatal or downgraded to a warning.
func (c *Client) Scores(ctx context.Context, cveIDs []string) (map[string]float64, error) {
	if c == nil {
		return nil, errors.New("epss: nil client")
	}
	if ctx == nil {
		return nil, errors.New("epss: nil context")
	}
	out := make(map[string]float64)
	if len(cveIDs) == 0 {
		return out, nil
	}
	if c.HTTP == nil {
		return nil, errors.New("epss: nil http client")
	}
	if strings.TrimSpace(c.Endpoint) == "" {
		return nil, errors.New("epss: empty endpoint")
	}

	// Deduplicate while preserving input order, and drop empty IDs that
	// would otherwise produce a stray `,` in the query string.
	uniq := make([]string, 0, len(cveIDs))
	seen := make(map[string]struct{}, len(cveIDs))
	for _, id := range cveIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		uniq = append(uniq, id)
	}
	if len(uniq) == 0 {
		return out, nil
	}

	batch := c.BatchSize
	if batch <= 0 {
		batch = DefaultBatchSize
	}

	for start := 0; start < len(uniq); start += batch {
		// Honour cancellation between batches even if HTTP layer didn't
		// observe it (e.g. instantaneous responses).
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		end := start + batch
		if end > len(uniq) {
			end = len(uniq)
		}
		chunk := uniq[start:end]

		reqURL := c.Endpoint + "?cve=" + url.QueryEscape(strings.Join(chunk, ","))

		var env envelope
		if err := c.HTTP.DoJSON(ctx, "GET", reqURL, nil, &env); err != nil {
			return nil, fmt.Errorf("epss: fetch batch [%d:%d]: %w", start, end, err)
		}

		for _, e := range env.Data {
			cve := strings.TrimSpace(e.CVE)
			raw := strings.TrimSpace(e.EPSS)
			if cve == "" || raw == "" {
				continue
			}
			score, perr := strconv.ParseFloat(raw, 64)
			if perr != nil {
				return nil, fmt.Errorf("epss: parse score %q for %s: %w", raw, cve, perr)
			}
			out[cve] = score
		}
	}

	return out, nil
}
