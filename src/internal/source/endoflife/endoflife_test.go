package endoflife

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/httpclient"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// newTestSource wires a httpclient with tight timeouts at a test
// server. Retries are disabled so 404 / 5xx behavior is deterministic
// and the test suite stays fast.
func newTestSource(t *testing.T, handler http.HandlerFunc) (*Source, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	client := httpclient.New(2*time.Second, 0, 10*time.Millisecond)
	return New(client, srv.URL), srv
}

func TestEOL_HappyPath_BooleanEOL(t *testing.T) {
	body := `[
		{"cycle":"8.2","eol":false,"latest":"8.2.20"},
		{"cycle":"8.1","eol":"2025-11-25","latest":"8.1.30"},
		{"cycle":"8.0","eol":"2023-11-26","latest":"8.0.30"}
	]`
	src, _ := newTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/php.json" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(body))
	})

	got, err := src.EOL(context.Background(), "php", "8.2.10")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got == nil {
		t.Fatal("expected status, got nil")
	}
	if got.EOL {
		t.Errorf("expected EOL=false, got true")
	}
	if got.EOLDate != "" {
		t.Errorf("expected empty EOLDate for boolean false, got %q", got.EOLDate)
	}
	if got.Cycle != "8.2" || got.LatestPatch != "8.2.20" || got.Product != "php" {
		t.Errorf("unexpected status: %+v", got)
	}
}

func TestEOL_DateEOL(t *testing.T) {
	body := `[
		{"cycle":"8.1","eol":"2025-11-25","latest":"8.1.30"}
	]`
	src, _ := newTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	})

	got, err := src.EOL(context.Background(), "php", "8.1.5")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got == nil || !got.EOL || got.EOLDate != "2025-11-25" {
		t.Errorf("expected EOL=true with date, got %+v", got)
	}
}

func TestEOL_CycleNotFound_ReturnsNil(t *testing.T) {
	body := `[{"cycle":"8.2","eol":false}]`
	src, _ := newTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	})
	got, err := src.EOL(context.Background(), "php", "7.4.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for non-matching cycle, got %+v", got)
	}
}

func TestEOL_404_ReturnsNilNoError(t *testing.T) {
	var calls int32
	src, _ := newTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		http.NotFound(w, r)
	})

	// First call hits the server and observes 404.
	got, err := src.EOL(context.Background(), "yii", "2.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for 404, got %+v", got)
	}

	// Second call must come out of the negative cache.
	_, err = src.EOL(context.Background(), "yii", "2.0")
	if err != nil {
		t.Fatalf("unexpected error on cached call: %v", err)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Errorf("expected 404 to be cached (1 call), got %d", n)
	}
}

func TestEOL_CacheHit_OneCallForManyLookups(t *testing.T) {
	body := `[
		{"cycle":"20","eol":"2026-04-30","latest":"20.18.0"},
		{"cycle":"22","eol":false,"latest":"22.5.0"}
	]`
	var calls int32
	src, _ := newTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Write([]byte(body))
	})

	for i := 0; i < 3; i++ {
		if _, err := src.EOL(context.Background(), "nodejs", "20.18.0"); err != nil {
			t.Fatalf("lookup %d failed: %v", i, err)
		}
	}
	// And one different cycle from the same product — still 1 call.
	if _, err := src.EOL(context.Background(), "nodejs", "22.5.0"); err != nil {
		t.Fatalf("cross-cycle lookup failed: %v", err)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Errorf("expected exactly 1 HTTP call, got %d", n)
	}
}

func TestEOL_LongestPrefixWins(t *testing.T) {
	body := `[
		{"cycle":"8","eol":true,"latest":"8.x"},
		{"cycle":"8.1","eol":false,"latest":"8.1.30"}
	]`
	src, _ := newTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	})
	got, err := src.EOL(context.Background(), "php", "8.1.10")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got == nil || got.Cycle != "8.1" {
		t.Errorf("expected cycle 8.1 to win, got %+v", got)
	}
}

func TestEOL_PrefixIsComponentAligned(t *testing.T) {
	// cycle "8.1" must NOT match "8.10.0".
	body := `[
		{"cycle":"8.1","eol":false,"latest":"8.1.30"},
		{"cycle":"8.10","eol":false,"latest":"8.10.0"}
	]`
	src, _ := newTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	})
	got, err := src.EOL(context.Background(), "x", "8.10.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got == nil || got.Cycle != "8.10" {
		t.Errorf("expected cycle 8.10 to match, got %+v", got)
	}
}

func TestEOL_MissingEOLField(t *testing.T) {
	body := `[{"cycle":"1.0","latest":"1.0.5"}]`
	src, _ := newTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	})
	got, err := src.EOL(context.Background(), "x", "1.0.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got == nil || got.EOL || got.EOLDate != "" {
		t.Errorf("expected EOL=false, empty date; got %+v", got)
	}
}

func TestEOL_ServerError_Propagates(t *testing.T) {
	src, _ := newTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	_, err := src.EOL(context.Background(), "php", "8.1")
	if err == nil {
		t.Fatal("expected error on 500, got nil")
	}
	var httpErr *httpclient.HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != 500 {
		t.Errorf("expected 500 HTTPError, got %v", err)
	}
}

func TestEOL_NetworkError(t *testing.T) {
	// Server closed immediately to force a connection-refused.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Close()
	client := httpclient.New(200*time.Millisecond, 0, 10*time.Millisecond)
	src := New(client, srv.URL)
	_, err := src.EOL(context.Background(), "php", "8.1")
	if err == nil {
		t.Fatal("expected network error, got nil")
	}
	if !strings.Contains(err.Error(), "endoflife: query") {
		t.Errorf("expected wrapped error, got %v", err)
	}
}

func TestEOL_EmptyArgs(t *testing.T) {
	src, _ := newTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("server should not be called for empty args")
	})
	for _, tc := range []struct{ product, cycle string }{
		{"", "8.1"},
		{"php", ""},
		{"  ", " "},
	} {
		got, err := src.EOL(context.Background(), tc.product, tc.cycle)
		if err != nil || got != nil {
			t.Errorf("EOL(%q,%q) = (%+v, %v), want (nil, nil)", tc.product, tc.cycle, got, err)
		}
	}
}

func TestEOL_NilSource(t *testing.T) {
	var s *Source
	if _, err := s.EOL(context.Background(), "php", "8.1"); err == nil {
		t.Error("expected error on nil source")
	}
}

func TestNew_DefaultEndpoint(t *testing.T) {
	s := New(nil, "")
	if s.endpoint != DefaultEndpoint {
		t.Errorf("expected default endpoint, got %q", s.endpoint)
	}
	s = New(nil, "https://example.com/")
	if s.endpoint != "https://example.com" {
		t.Errorf("expected trailing slash trimmed, got %q", s.endpoint)
	}
}

func TestProductsForPackages(t *testing.T) {
	pkgs := []types.Package{
		{Name: "laravel/framework", Ecosystem: types.EcosystemComposer},
		{Name: "monolog/monolog", Ecosystem: types.EcosystemComposer},
		{Name: "yiisoft/yii2", Ecosystem: types.EcosystemComposer},
		{Name: "codeigniter/framework", Ecosystem: types.EcosystemComposer},
		{Name: "next", Ecosystem: types.EcosystemNPM},
		{Name: "next", Ecosystem: types.EcosystemNPM}, // dedupe
		{Name: "nuxt", Ecosystem: types.EcosystemNPM},
		{Name: "react", Ecosystem: types.EcosystemNPM},
		{Name: "lodash", Ecosystem: types.EcosystemNPM},
	}
	got := ProductsForPackages(pkgs)
	want := []string{"laravel", "yii", "codeigniter", "nextjs", "nuxt", "react"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("at %d: got %q, want %q", i, got[i], want[i])
		}
	}
}

func TestProductsForPackages_Empty(t *testing.T) {
	if got := ProductsForPackages(nil); got != nil {
		t.Errorf("expected nil, got %v", got)
	}
	if got := ProductsForPackages([]types.Package{}); got != nil {
		t.Errorf("expected nil, got %v", got)
	}
}
