package packagist

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/httpclient"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

func newClient() *httpclient.Client {
	return httpclient.New(2*time.Second, 0, 10*time.Millisecond)
}

func mustWriteJSON(t *testing.T, w http.ResponseWriter, payload any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		t.Fatalf("encode fixture: %v", err)
	}
}

func TestLatest_ReturnsFirstStableVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/p2/laravel/framework.json" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		mustWriteJSON(t, w, map[string]any{
			"packages": map[string]any{
				"laravel/framework": []map[string]string{
					{"version": "11.2.0"},
					{"version": "11.1.0"},
				},
			},
		})
	}))
	defer srv.Close()

	src := New(newClient(), srv.URL)
	got, err := src.Latest(context.Background(), types.Package{
		Name: "laravel/framework", Ecosystem: types.EcosystemComposer,
	})
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if got != "11.2.0" {
		t.Fatalf("want 11.2.0, got %q", got)
	}
}

func TestLatest_SkipsPreReleases(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mustWriteJSON(t, w, map[string]any{
			"packages": map[string]any{
				"acme/widget": []map[string]string{
					{"version": "2.0.0-RC1"},
					{"version": "2.0.0-beta.2"},
					{"version": "1.9.0-dev"},
					{"version": "1.8.4"},
					{"version": "1.8.3"},
				},
			},
		})
	}))
	defer srv.Close()

	src := New(newClient(), srv.URL)
	got, err := src.Latest(context.Background(), types.Package{
		Name: "acme/widget", Ecosystem: types.EcosystemComposer,
	})
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if got != "1.8.4" {
		t.Fatalf("want 1.8.4, got %q", got)
	}
}

func TestLatest_404ReturnsNA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()

	src := New(newClient(), srv.URL)
	got, err := src.Latest(context.Background(), types.Package{
		Name: "ghost/pkg", Ecosystem: types.EcosystemComposer,
	})
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if got != NotFound {
		t.Fatalf("want %q, got %q", NotFound, got)
	}
}

func TestLatest_NoStableReturnsNA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mustWriteJSON(t, w, map[string]any{
			"packages": map[string]any{
				"acme/only-dev": []map[string]string{
					{"version": "1.0.0-dev"},
					{"version": "0.9.0-alpha"},
				},
			},
		})
	}))
	defer srv.Close()

	src := New(newClient(), srv.URL)
	got, err := src.Latest(context.Background(), types.Package{
		Name: "acme/only-dev", Ecosystem: types.EcosystemComposer,
	})
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if got != NotFound {
		t.Fatalf("want %q, got %q", NotFound, got)
	}
}

func TestLatest_EmptyPackagesReturnsNA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mustWriteJSON(t, w, map[string]any{"packages": map[string]any{}})
	}))
	defer srv.Close()

	src := New(newClient(), srv.URL)
	got, err := src.Latest(context.Background(), types.Package{
		Name: "acme/missing", Ecosystem: types.EcosystemComposer,
	})
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if got != NotFound {
		t.Fatalf("want %q, got %q", NotFound, got)
	}
}

func TestLatest_ServerError_PropagatesAfterRetries(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	// retries=1 so the test stays fast.
	client := httpclient.New(2*time.Second, 1, 1*time.Millisecond)
	src := New(client, srv.URL)
	_, err := src.Latest(context.Background(), types.Package{
		Name: "acme/down", Ecosystem: types.EcosystemComposer,
	})
	if err == nil {
		t.Fatal("expected error from 500 response")
	}
}

func TestLatest_MalformedJSON_IsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{not-json"))
	}))
	defer srv.Close()

	src := New(newClient(), srv.URL)
	_, err := src.Latest(context.Background(), types.Package{
		Name: "acme/bad", Ecosystem: types.EcosystemComposer,
	})
	if err == nil {
		t.Fatal("expected decode error")
	}
	if !strings.Contains(err.Error(), "decode") {
		t.Fatalf("expected decode error, got %v", err)
	}
}

func TestLatest_UnsupportedEcosystem(t *testing.T) {
	src := New(newClient(), "http://unused.invalid")
	if _, err := src.Latest(context.Background(), types.Package{
		Name: "x", Ecosystem: types.EcosystemNPM,
	}); err == nil {
		t.Fatal("expected unsupported-ecosystem error")
	}
}

func TestSupports(t *testing.T) {
	src := New(newClient(), "")
	if !src.Supports(types.EcosystemComposer) {
		t.Error("Composer must be supported")
	}
	if src.Supports(types.EcosystemNPM) {
		t.Error("npm must not be supported by packagist source")
	}
}
