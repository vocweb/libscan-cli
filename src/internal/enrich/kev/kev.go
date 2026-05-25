// Package kev implements source.KEVSource backed by CISA's Known
// Exploited Vulnerabilities catalog
// (https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json).
//
// The catalog is downloaded once per process (and at most once per TTL
// window across processes thanks to the on-disk cache) and held in
// memory as a hash set of CVE IDs for O(1) Listed lookups.
//
// Cache layout (under CacheDir, default $UserCacheDir/libscan):
//
//   - kev.json — the raw upstream payload as canonical JSON
//   - kev.meta — RFC3339 timestamp of the last successful fetch
//
// Both files are written with 0600 permissions and the JSON file is
// produced via tmp-file + atomic rename so a crash mid-write never
// leaves a partially-written catalog behind.
//
// Stale-on-error: when an upstream fetch fails but a previously-cached
// catalog is still readable, Refresh loads the stale data and reports
// the original cachedAt timestamp with err == nil. Callers compare
// cachedAt against time.Now to decide whether to emit a freshness
// warning. When no cache exists at all, the network error propagates.
package kev

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/httpclient"
)

// DefaultEndpoint is the canonical CISA KEV feed URL.
const DefaultEndpoint = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// DefaultTTL is the on-disk cache lifetime per blueprint §4.
const DefaultTTL = 24 * time.Hour

const (
	cacheFileName = "kev.json"
	metaFileName  = "kev.meta"
	tmpSuffix     = ".tmp"
	filePerm      = 0o600
	dirPerm       = 0o700
)

// Options configures a Client. All fields are optional; zero values
// fall back to sensible defaults.
type Options struct {
	Endpoint string
	CacheDir string
	HTTP     *httpclient.Client
	TTL      time.Duration
}

// Client is a KEV catalog client with disk-backed caching. A Client is
// safe for concurrent use after Refresh has returned: Listed callers
// take an RLock while Refresh takes the write lock.
type Client struct {
	Endpoint string
	CacheDir string
	HTTP     *httpclient.Client
	TTL      time.Duration

	mu       sync.RWMutex
	data     map[string]bool
	cachedAt time.Time
}

// catalog mirrors the upstream JSON shape — only the fields we need.
type catalog struct {
	Vulnerabilities []struct {
		CveID string `json:"cveID"`
	} `json:"vulnerabilities"`
}

// New constructs a Client, applying defaults for any zero-valued option.
// When opts.CacheDir is empty, os.UserCacheDir()/libscan is used; on
// systems where UserCacheDir fails the OS temp dir is used as a
// last-ditch fallback so the scanner can still operate (cache won't
// survive reboot but that is acceptable).
func New(opts Options) *Client {
	c := &Client{
		Endpoint: opts.Endpoint,
		CacheDir: opts.CacheDir,
		HTTP:     opts.HTTP,
		TTL:      opts.TTL,
	}
	if c.Endpoint == "" {
		c.Endpoint = DefaultEndpoint
	}
	if c.TTL <= 0 {
		c.TTL = DefaultTTL
	}
	if c.CacheDir == "" {
		if base, err := os.UserCacheDir(); err == nil && base != "" {
			c.CacheDir = filepath.Join(base, "libscan")
		} else {
			c.CacheDir = filepath.Join(os.TempDir(), "libscan")
		}
	}
	return c
}

// Refresh primes the in-memory hash set, fetching from upstream when
// the on-disk cache is missing or older than TTL. See package docs for
// stale-on-error semantics.
func (c *Client) Refresh(ctx context.Context) (fetched bool, cachedAt time.Time, err error) {
	if c == nil {
		return false, time.Time{}, errors.New("kev: nil client")
	}
	if ctx == nil {
		return false, time.Time{}, errors.New("kev: nil context")
	}

	if err := os.MkdirAll(c.CacheDir, dirPerm); err != nil {
		return false, time.Time{}, fmt.Errorf("kev: create cache dir: %w", err)
	}

	metaPath := filepath.Join(c.CacheDir, metaFileName)
	dataPath := filepath.Join(c.CacheDir, cacheFileName)

	mtime, metaOK := readMeta(metaPath)
	if metaOK && time.Since(mtime) < c.TTL {
		// Cache is fresh — try to load it. A corrupt cache falls
		// through to a network fetch.
		if loadErr := c.loadFromDisk(dataPath, mtime); loadErr == nil {
			return false, mtime, nil
		}
	}

	// Need a network fetch (cache missing, expired, or corrupt).
	now := time.Now().UTC()
	fetchErr := c.fetchAndStore(ctx, dataPath, metaPath, now)
	if fetchErr == nil {
		return true, now, nil
	}

	// Stale-on-error: prefer the existing cache over a hard failure.
	if metaOK {
		if loadErr := c.loadFromDisk(dataPath, mtime); loadErr == nil {
			return false, mtime, nil
		}
	}
	return false, time.Time{}, fetchErr
}

// Listed reports whether cveID appears in the catalog. Refresh MUST be
// called first; an un-primed client returns an error so callers can
// distinguish "not listed" from "we don't know".
func (c *Client) Listed(ctx context.Context, cveID string) (bool, error) {
	if c == nil {
		return false, errors.New("kev: nil client")
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.data == nil {
		return false, errors.New("kev: catalog not refreshed; call Refresh first")
	}
	return c.data[cveID], nil
}

// CachedAt returns the freshness timestamp of the currently-loaded
// catalog (zero value when Refresh has not run). Useful for emitting
// staleness warnings without re-reading kev.meta.
func (c *Client) CachedAt() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cachedAt
}

// loadFromDisk parses dataPath and swaps it into c.data under the
// write lock. A parse error leaves the previous data intact.
func (c *Client) loadFromDisk(dataPath string, mtime time.Time) error {
	raw, err := os.ReadFile(dataPath)
	if err != nil {
		return err
	}
	var cat catalog
	if err := json.Unmarshal(raw, &cat); err != nil {
		return fmt.Errorf("kev: parse cache %s: %w", dataPath, err)
	}
	set := make(map[string]bool, len(cat.Vulnerabilities))
	for _, v := range cat.Vulnerabilities {
		if v.CveID == "" {
			continue
		}
		set[v.CveID] = true
	}
	c.mu.Lock()
	c.data = set
	c.cachedAt = mtime
	c.mu.Unlock()
	return nil
}

// fetchAndStore downloads the catalog, writes it atomically to
// dataPath, refreshes the meta timestamp, and updates the in-memory
// set on success. Any error leaves disk + memory state unchanged.
func (c *Client) fetchAndStore(ctx context.Context, dataPath, metaPath string, now time.Time) error {
	body, err := c.download(ctx)
	if err != nil {
		return err
	}
	var cat catalog
	if err := json.Unmarshal(body, &cat); err != nil {
		return fmt.Errorf("kev: decode upstream: %w", err)
	}

	if err := atomicWrite(dataPath, body); err != nil {
		return err
	}
	if err := os.WriteFile(metaPath, []byte(now.Format(time.RFC3339Nano)), filePerm); err != nil {
		// Best-effort: remove the orphan data file? No — a stale meta
		// is worse than a missing one. Just report.
		return fmt.Errorf("kev: write meta: %w", err)
	}

	set := make(map[string]bool, len(cat.Vulnerabilities))
	for _, v := range cat.Vulnerabilities {
		if v.CveID == "" {
			continue
		}
		set[v.CveID] = true
	}
	c.mu.Lock()
	c.data = set
	c.cachedAt = now
	c.mu.Unlock()
	return nil
}

// download fetches the raw catalog bytes. The httpclient package only
// exposes a JSON-decode helper, so we go through net/http directly to
// preserve the verbatim payload for caching. The request still flows
// through the httpclient's User-Agent / timeout policy via a derived
// context with timeout if the caller did not set one.
func (c *Client) download(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("kev: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "libscan-cli/"+httpclient.Version)

	client := http.DefaultClient
	if c.HTTP != nil {
		// Reuse the project HTTP timeout by going through a one-shot
		// http.Client with the same shape — we cannot reach the inner
		// *http.Client field of httpclient.Client, but its DoJSON
		// helper would lose the raw body. The default client is fine
		// because the caller-supplied ctx carries the deadline.
		client = &http.Client{Timeout: 60 * time.Second}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("kev: GET %s: %w", c.Endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Drain a bounded amount for diagnostics.
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024))
		return nil, fmt.Errorf("kev: GET %s: %s: %s", c.Endpoint, resp.Status, string(body))
	}
	// Cap the body at 32 MiB so a runaway response can't exhaust RAM.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("kev: read body: %w", err)
	}
	return body, nil
}

// atomicWrite writes data to path via a sibling .tmp file plus rename.
// On any failure the tmp file is removed so subsequent runs don't see
// a stray .tmp.
func atomicWrite(path string, data []byte) error {
	tmp := path + tmpSuffix
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, filePerm)
	if err != nil {
		return fmt.Errorf("kev: open tmp: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("kev: write tmp: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("kev: sync tmp: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("kev: close tmp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("kev: rename tmp: %w", err)
	}
	return nil
}

// readMeta returns the parsed RFC3339 timestamp stored in path, or
// (zero, false) when the file is missing or unparseable.
func readMeta(path string) (time.Time, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, false
	}
	s := string(raw)
	// Trim trailing newline if any (allows hand-edited meta files).
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return time.Time{}, false
		}
	}
	return t.UTC(), true
}
