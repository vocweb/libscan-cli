package kev

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/source"
)

// Compile-time check that *Client satisfies source.KEVSource.
var _ source.KEVSource = (*Client)(nil)

const samplePayload = `{
  "title":"CISA KEV",
  "vulnerabilities":[
    {"cveID":"CVE-2021-44228"},
    {"cveID":"CVE-2017-5638"},
    {"cveID":""}
  ]
}`

func newTestClient(t *testing.T, endpoint, cacheDir string) *Client {
	t.Helper()
	return New(Options{
		Endpoint: endpoint,
		CacheDir: cacheDir,
		TTL:      24 * time.Hour,
	})
}

func TestRefresh_FreshCacheMiss_FetchesAndPopulates(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(samplePayload))
	}))
	defer srv.Close()

	dir := t.TempDir()
	c := newTestClient(t, srv.URL, dir)
	fetched, cachedAt, err := c.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if !fetched {
		t.Fatalf("expected fetched=true on cold cache")
	}
	if cachedAt.IsZero() {
		t.Fatalf("cachedAt should be non-zero")
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("expected 1 HTTP hit, got %d", hits)
	}

	listed, err := c.Listed(context.Background(), "CVE-2021-44228")
	if err != nil || !listed {
		t.Fatalf("expected CVE-2021-44228 listed: listed=%v err=%v", listed, err)
	}
	listed, err = c.Listed(context.Background(), "CVE-9999-0000")
	if err != nil || listed {
		t.Fatalf("expected unknown CVE not listed: listed=%v err=%v", listed, err)
	}

	// Cache files exist with correct perms; no .tmp left.
	for _, name := range []string{cacheFileName, metaFileName} {
		info, statErr := os.Stat(filepath.Join(dir, name))
		if statErr != nil {
			t.Fatalf("stat %s: %v", name, statErr)
		}
		if info.Mode().Perm() != filePerm {
			t.Fatalf("%s perm = %o, want %o", name, info.Mode().Perm(), filePerm)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, cacheFileName+tmpSuffix)); !os.IsNotExist(err) {
		t.Fatalf("tmp leftover after happy path: err=%v", err)
	}
}

func TestRefresh_WithinTTL_NoHTTP(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte(samplePayload))
	}))
	defer srv.Close()

	dir := t.TempDir()
	c := newTestClient(t, srv.URL, dir)
	if _, _, err := c.Refresh(context.Background()); err != nil {
		t.Fatalf("first Refresh: %v", err)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("hits after first: %d", got)
	}

	// New client over same cache dir should NOT trigger HTTP.
	c2 := newTestClient(t, srv.URL, dir)
	fetched, _, err := c2.Refresh(context.Background())
	if err != nil {
		t.Fatalf("second Refresh: %v", err)
	}
	if fetched {
		t.Fatalf("expected fetched=false on cache hit")
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("expected still 1 hit, got %d", got)
	}
	listed, err := c2.Listed(context.Background(), "CVE-2017-5638")
	if err != nil || !listed {
		t.Fatalf("Listed on reloaded cache: listed=%v err=%v", listed, err)
	}
}

func TestRefresh_TTLExpired_Refetches(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte(samplePayload))
	}))
	defer srv.Close()

	dir := t.TempDir()
	c := newTestClient(t, srv.URL, dir)
	if _, _, err := c.Refresh(context.Background()); err != nil {
		t.Fatalf("first Refresh: %v", err)
	}

	// Backdate the meta file to expire the TTL.
	old := time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339Nano)
	if err := os.WriteFile(filepath.Join(dir, metaFileName), []byte(old), filePerm); err != nil {
		t.Fatalf("backdate meta: %v", err)
	}

	c2 := newTestClient(t, srv.URL, dir)
	fetched, _, err := c2.Refresh(context.Background())
	if err != nil {
		t.Fatalf("expired Refresh: %v", err)
	}
	if !fetched {
		t.Fatalf("expected re-fetch on expired TTL")
	}
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Fatalf("expected 2 total hits, got %d", got)
	}
}

func TestRefresh_HTTPFails_StaleCacheExists_LoadsStale(t *testing.T) {
	dir := t.TempDir()

	// Seed cache with stale data, then point endpoint at an unreachable URL.
	if err := os.WriteFile(filepath.Join(dir, cacheFileName), []byte(samplePayload), filePerm); err != nil {
		t.Fatalf("seed cache: %v", err)
	}
	old := time.Now().Add(-48 * time.Hour).UTC()
	if err := os.WriteFile(filepath.Join(dir, metaFileName), []byte(old.Format(time.RFC3339Nano)), filePerm); err != nil {
		t.Fatalf("seed meta: %v", err)
	}

	// Endpoint returns 500 to force failure.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL, dir)
	fetched, cachedAt, err := c.Refresh(context.Background())
	if err != nil {
		t.Fatalf("expected stale-on-error to succeed, got err=%v", err)
	}
	if fetched {
		t.Fatalf("expected fetched=false when serving stale")
	}
	if !cachedAt.Equal(old) {
		// Allow sub-second drift due to RFC3339 formatting.
		if cachedAt.Unix() != old.Unix() {
			t.Fatalf("cachedAt = %v, want stale %v", cachedAt, old)
		}
	}
	listed, err := c.Listed(context.Background(), "CVE-2021-44228")
	if err != nil || !listed {
		t.Fatalf("Listed on stale cache: listed=%v err=%v", listed, err)
	}
}

func TestRefresh_HTTPFails_NoCache_ReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	dir := t.TempDir()
	c := newTestClient(t, srv.URL, dir)
	_, _, err := c.Refresh(context.Background())
	if err == nil {
		t.Fatalf("expected error when fetch fails with no cache")
	}
}

func TestListed_BeforeRefresh_Errors(t *testing.T) {
	c := newTestClient(t, "http://unused", t.TempDir())
	_, err := c.Listed(context.Background(), "CVE-2021-44228")
	if err == nil {
		t.Fatalf("expected error when Listed called before Refresh")
	}
}

func TestRefresh_CorruptCache_TriggersRefetch(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte(samplePayload))
	}))
	defer srv.Close()

	dir := t.TempDir()
	// Place a corrupt cache + fresh meta. Refresh should still recover.
	if err := os.WriteFile(filepath.Join(dir, cacheFileName), []byte("{not json"), filePerm); err != nil {
		t.Fatalf("seed corrupt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, metaFileName), []byte(time.Now().UTC().Format(time.RFC3339Nano)), filePerm); err != nil {
		t.Fatalf("seed meta: %v", err)
	}

	c := newTestClient(t, srv.URL, dir)
	fetched, _, err := c.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if !fetched {
		t.Fatalf("corrupt cache should trigger a network fetch")
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", hits)
	}
}

func TestRefresh_MalformedUpstream_Errors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	c := newTestClient(t, srv.URL, dir)
	_, _, err := c.Refresh(context.Background())
	if err == nil {
		t.Fatalf("expected error on malformed upstream JSON")
	}
	// No cache files should have been written on failure.
	if _, err := os.Stat(filepath.Join(dir, cacheFileName)); !os.IsNotExist(err) {
		t.Fatalf("cache file should not exist after malformed upstream, err=%v", err)
	}
}

func TestRefresh_EmptyVulnerabilities(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities":[]}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	c := newTestClient(t, srv.URL, dir)
	if _, _, err := c.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	listed, err := c.Listed(context.Background(), "CVE-2021-44228")
	if err != nil || listed {
		t.Fatalf("expected nothing listed on empty catalog: listed=%v err=%v", listed, err)
	}
}

func TestRefresh_AutoCreatesMissingCacheDir(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(samplePayload))
	}))
	defer srv.Close()

	base := t.TempDir()
	dir := filepath.Join(base, "nested", "does-not-exist")
	c := newTestClient(t, srv.URL, dir)
	if _, _, err := c.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("cache dir should be auto-created: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("cache path is not a dir")
	}
}

func TestListed_ConcurrentReads_NoRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(samplePayload))
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL, t.TempDir())
	if _, _, err := c.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cveIDs := []string{"CVE-2021-44228", "CVE-2017-5638", "CVE-9999-0000"}
			for j := 0; j < 200; j++ {
				if _, err := c.Listed(context.Background(), cveIDs[j%len(cveIDs)]); err != nil {
					t.Errorf("Listed err: %v", err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestNew_AppliesDefaults(t *testing.T) {
	c := New(Options{})
	if c.Endpoint != DefaultEndpoint {
		t.Fatalf("Endpoint default: %s", c.Endpoint)
	}
	if c.TTL != DefaultTTL {
		t.Fatalf("TTL default: %s", c.TTL)
	}
	if c.CacheDir == "" {
		t.Fatalf("CacheDir default should be non-empty")
	}
}

func TestRefresh_NilContext_Errors(t *testing.T) {
	c := newTestClient(t, "http://unused", t.TempDir())
	_, _, err := c.Refresh(nil) //nolint:staticcheck // testing nil-guard
	if err == nil {
		t.Fatalf("expected error on nil context")
	}
}

func TestReadMeta_TrailingWhitespace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "m")
	want := time.Now().UTC().Truncate(time.Second)
	if err := os.WriteFile(path, []byte(want.Format(time.RFC3339)+"\n"), filePerm); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, ok := readMeta(path)
	if !ok {
		t.Fatalf("readMeta returned not-ok")
	}
	if !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}
