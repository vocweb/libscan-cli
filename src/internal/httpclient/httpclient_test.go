package httpclient_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/httpclient"
)

type payload struct {
	OK   bool   `json:"ok"`
	Name string `json:"name"`
}

func TestDoJSON_Success(t *testing.T) {
	t.Parallel()

	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		// Assert headers we promised in the package doc.
		if got := r.Header.Get("User-Agent"); !strings.HasPrefix(got, "libscan-cli/") {
			t.Errorf("missing User-Agent prefix, got %q", got)
		}
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Errorf("Accept = %q, want application/json", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintln(w, `{"ok":true,"name":"laravel"}`)
	}))
	defer srv.Close()

	c := httpclient.New(2*time.Second, 3, 10*time.Millisecond)
	var got payload
	if err := c.DoJSON(context.Background(), http.MethodGet, srv.URL, nil, &got); err != nil {
		t.Fatalf("DoJSON: %v", err)
	}
	if !got.OK || got.Name != "laravel" {
		t.Fatalf("payload = %+v", got)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("calls = %d, want 1", n)
	}
}

func TestDoJSON_RetriesOn5xxThenSucceeds(t *testing.T) {
	t.Parallel()

	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			http.Error(w, "boom", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintln(w, `{"ok":true}`)
	}))
	defer srv.Close()

	c := httpclient.New(2*time.Second, 3, 1*time.Millisecond)
	var got payload
	if err := c.DoJSON(context.Background(), http.MethodGet, srv.URL, nil, &got); err != nil {
		t.Fatalf("DoJSON: %v", err)
	}
	if !got.OK {
		t.Fatalf("payload = %+v", got)
	}
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Fatalf("calls = %d, want 2 (1 fail + 1 success)", n)
	}
}

func TestDoJSON_NoRetryOn4xx(t *testing.T) {
	t.Parallel()

	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		http.Error(w, "nope", http.StatusNotFound)
	}))
	defer srv.Close()

	c := httpclient.New(2*time.Second, 3, 1*time.Millisecond)
	var got payload
	err := c.DoJSON(context.Background(), http.MethodGet, srv.URL, nil, &got)
	if err == nil {
		t.Fatal("expected error on 404, got nil")
	}
	var herr *httpclient.HTTPError
	if !errors.As(err, &herr) {
		t.Fatalf("error type = %T, want *HTTPError", err)
	}
	if herr.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", herr.StatusCode)
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("calls = %d, want 1 (no retry on 4xx)", n)
	}
}

func TestDoJSON_Retries429(t *testing.T) {
	t.Parallel()

	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n < 2 {
			http.Error(w, "rate", http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintln(w, `{"ok":true}`)
	}))
	defer srv.Close()

	c := httpclient.New(2*time.Second, 3, 1*time.Millisecond)
	var got payload
	if err := c.DoJSON(context.Background(), http.MethodGet, srv.URL, nil, &got); err != nil {
		t.Fatalf("DoJSON: %v", err)
	}
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Fatalf("calls = %d, want 2", n)
	}
}

func TestDoJSON_ExhaustsRetries(t *testing.T) {
	t.Parallel()

	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer srv.Close()

	c := httpclient.New(2*time.Second, 2, 1*time.Millisecond)
	var got payload
	err := c.DoJSON(context.Background(), http.MethodGet, srv.URL, nil, &got)
	if err == nil {
		t.Fatal("expected error after exhausting retries")
	}
	var herr *httpclient.HTTPError
	if !errors.As(err, &herr) || herr.StatusCode != http.StatusBadGateway {
		t.Fatalf("err = %v, want HTTPError 502", err)
	}
	// retries=2 means 3 attempts total (1 initial + 2 retries).
	if n := atomic.LoadInt32(&calls); n != 3 {
		t.Fatalf("calls = %d, want 3", n)
	}
}

func TestDoJSON_Timeout(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Sleep longer than the client timeout to force a transport error.
		select {
		case <-time.After(500 * time.Millisecond):
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	c := httpclient.New(20*time.Millisecond, 1, 1*time.Millisecond)
	var got payload
	start := time.Now()
	err := c.DoJSON(context.Background(), http.MethodGet, srv.URL, nil, &got)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("timeout took too long: %v", time.Since(start))
	}
}

func TestDoJSON_ContextCancellation(t *testing.T) {
	t.Parallel()

	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	// Use a generous backoff so the cancel races the sleep, not the request.
	c := httpclient.New(2*time.Second, 5, 200*time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	// Cancel after first response so retry sleep is interrupted.
	go func() {
		// Wait for at least one call to land.
		for atomic.LoadInt32(&calls) == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()

	var got payload
	err := c.DoJSON(ctx, http.MethodGet, srv.URL, nil, &got)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestDoJSON_PostSendsBody(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", ct)
		}
		var in payload
		if err := jsonDecode(r, &in); err != nil {
			t.Errorf("decode: %v", err)
		}
		if in.Name != "next" {
			t.Errorf("body name = %q, want next", in.Name)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintln(w, `{"ok":true}`)
	}))
	defer srv.Close()

	c := httpclient.New(2*time.Second, 0, 0)
	var got payload
	err := c.DoJSON(context.Background(), http.MethodPost, srv.URL, payload{Name: "next"}, &got)
	if err != nil {
		t.Fatalf("DoJSON: %v", err)
	}
	if !got.OK {
		t.Fatalf("got = %+v", got)
	}
}

func TestDoJSON_NilIntoDiscardsBody(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintln(w, `{"ok":true}`)
	}))
	defer srv.Close()

	c := httpclient.New(time.Second, 0, 0)
	if err := c.DoJSON(context.Background(), http.MethodGet, srv.URL, nil, nil); err != nil {
		t.Fatalf("DoJSON: %v", err)
	}
}

func TestDoJSON_RejectsBadInputs(t *testing.T) {
	t.Parallel()

	c := httpclient.New(time.Second, 0, 0)
	if err := c.DoJSON(nil, http.MethodGet, "http://example", nil, nil); err == nil { //nolint:staticcheck // testing nil ctx guard
		t.Fatal("expected error for nil context")
	}

	var nilC *httpclient.Client
	if err := nilC.DoJSON(context.Background(), http.MethodGet, "http://example", nil, nil); err == nil {
		t.Fatal("expected error on nil client")
	}

	// Unmarshalable request body (channel is not JSON-encodable).
	if err := c.DoJSON(context.Background(), http.MethodPost, "http://example", make(chan int), nil); err == nil {
		t.Fatal("expected error for unmarshalable body")
	}
}

func TestIsRetryable(t *testing.T) {
	t.Parallel()

	retryable := []int{500, 502, 503, 504, 599, 429}
	for _, s := range retryable {
		if !httpclient.IsRetryable(s) {
			t.Errorf("IsRetryable(%d) = false, want true", s)
		}
	}
	terminal := []int{200, 201, 301, 400, 401, 403, 404, 422}
	for _, s := range terminal {
		if httpclient.IsRetryable(s) {
			t.Errorf("IsRetryable(%d) = true, want false", s)
		}
	}
}

// jsonDecode is a tiny helper used only by the body-bearing test.
func jsonDecode(r *http.Request, into any) error {
	defer r.Body.Close()
	return json.NewDecoder(r.Body).Decode(into)
}
