package npmregistry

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

func TestLatest_ReturnsDistTagLatest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/next" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		mustWriteJSON(t, w, map[string]any{
			"dist-tags": map[string]string{"latest": "14.2.5", "beta": "15.0.0-beta.1"},
		})
	}))
	defer srv.Close()

	src := New(newClient(), srv.URL)
	got, err := src.Latest(context.Background(), types.Package{
		Name: "next", Ecosystem: types.EcosystemNPM,
	})
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if got != "14.2.5" {
		t.Fatalf("want 14.2.5, got %q", got)
	}
}

func TestLatest_ScopedPackage_URLEncoded(t *testing.T) {
	var seenRawPath, seenPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenRawPath = r.URL.EscapedPath()
		seenPath = r.URL.Path
		mustWriteJSON(t, w, map[string]any{
			"dist-tags": map[string]string{"latest": "1.4.0"},
		})
	}))
	defer srv.Close()

	src := New(newClient(), srv.URL)
	got, err := src.Latest(context.Background(), types.Package{
		Name: "@nuxt/ui", Ecosystem: types.EcosystemNPM,
	})
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if got != "1.4.0" {
		t.Fatalf("want 1.4.0, got %q", got)
	}
	if !strings.Contains(seenRawPath, "%2F") {
		t.Fatalf("expected URL-encoded scope separator, got raw=%q decoded=%q", seenRawPath, seenPath)
	}
	if seenPath != "/@nuxt/ui" {
		t.Fatalf("decoded path mismatch: %q", seenPath)
	}
}

func TestLatest_404ReturnsNA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()

	src := New(newClient(), srv.URL)
	got, err := src.Latest(context.Background(), types.Package{
		Name: "ghost-pkg-xyz", Ecosystem: types.EcosystemNPM,
	})
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if got != NotFound {
		t.Fatalf("want %q, got %q", NotFound, got)
	}
}

func TestLatest_MissingLatestTagReturnsNA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mustWriteJSON(t, w, map[string]any{
			"dist-tags": map[string]string{"beta": "2.0.0-beta"},
		})
	}))
	defer srv.Close()

	src := New(newClient(), srv.URL)
	got, err := src.Latest(context.Background(), types.Package{
		Name: "no-latest", Ecosystem: types.EcosystemNPM,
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

	client := httpclient.New(2*time.Second, 1, 1*time.Millisecond)
	src := New(client, srv.URL)
	if _, err := src.Latest(context.Background(), types.Package{
		Name: "down", Ecosystem: types.EcosystemNPM,
	}); err == nil {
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
	if _, err := src.Latest(context.Background(), types.Package{
		Name: "bad", Ecosystem: types.EcosystemNPM,
	}); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestLatest_UnsupportedEcosystem(t *testing.T) {
	src := New(newClient(), "http://unused.invalid")
	if _, err := src.Latest(context.Background(), types.Package{
		Name: "x", Ecosystem: types.EcosystemComposer,
	}); err == nil {
		t.Fatal("expected unsupported-ecosystem error")
	}
}

func TestSupports(t *testing.T) {
	src := New(newClient(), "")
	if !src.Supports(types.EcosystemNPM) {
		t.Error("npm must be supported")
	}
	if src.Supports(types.EcosystemComposer) {
		t.Error("composer must not be supported by npm source")
	}
}

func TestEncodeName(t *testing.T) {
	cases := map[string]string{
		"next":            "next",
		"@nuxt/ui":        "@nuxt%2Fui",
		"@scope/sub-pkg":  "@scope%2Fsub-pkg",
		"@onlyScope":      "@onlyScope",
		"plain-pkg":       "plain-pkg",
	}
	for in, want := range cases {
		if got := encodeName(in); got != want {
			t.Errorf("encodeName(%q): want %q, got %q", in, want, got)
		}
	}
}
