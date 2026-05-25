package epss

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/httpclient"
)

func newTestClient(endpoint string, batchSize int) *Client {
	return New(Options{
		Endpoint:  endpoint,
		HTTP:      httpclient.New(2*time.Second, 0, 10*time.Millisecond),
		BatchSize: batchSize,
	})
}

func TestScores_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("cve")
		if q == "" {
			t.Errorf("missing cve query")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"OK","data":[
			{"cve":"CVE-2024-0001","epss":"0.4233","percentile":"0.97"},
			{"cve":"CVE-2024-0002","epss":"0.01"}
		]}`)
	}))
	defer srv.Close()

	c := newTestClient(srv.URL, 0)
	got, err := c.Scores(context.Background(), []string{"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"})
	if err != nil {
		t.Fatalf("Scores: %v", err)
	}
	if g := got["CVE-2024-0001"]; g != 0.4233 {
		t.Errorf("CVE-2024-0001 = %v, want 0.4233 (no rounding)", g)
	}
	if g := got["CVE-2024-0002"]; g != 0.01 {
		t.Errorf("CVE-2024-0002 = %v, want 0.01", g)
	}
	if _, ok := got["CVE-2024-0003"]; ok {
		t.Errorf("CVE-2024-0003 should be absent (missing from response)")
	}
}

func TestScores_EmptyInput_NoHTTP(t *testing.T) {
	var hit int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hit, 1)
	}))
	defer srv.Close()

	c := newTestClient(srv.URL, 0)

	for _, in := range [][]string{nil, {}, {"", "  "}} {
		got, err := c.Scores(context.Background(), in)
		if err != nil {
			t.Fatalf("empty input %v err: %v", in, err)
		}
		if len(got) != 0 {
			t.Errorf("empty input %v map = %v, want empty", in, got)
		}
	}
	if h := atomic.LoadInt32(&hit); h != 0 {
		t.Errorf("server hit %d times for empty input, want 0", h)
	}
}

func TestScores_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := newTestClient(srv.URL, 0)
	got, err := c.Scores(context.Background(), []string{"CVE-2024-9999"})
	if err == nil {
		t.Fatalf("expected error on 500, got map=%v", got)
	}
	if got != nil {
		t.Errorf("expected nil map on error, got %v", got)
	}
}

func TestScores_Batching(t *testing.T) {
	var mu sync.Mutex
	var batchSizes []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("cve")
		ids := strings.Split(q, ",")
		mu.Lock()
		batchSizes = append(batchSizes, len(ids))
		mu.Unlock()
		// Echo back each ID with a fixed score so we can verify the map.
		var b strings.Builder
		b.WriteString(`{"status":"OK","data":[`)
		for i, id := range ids {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"cve":%q,"epss":"0.1"}`, id)
		}
		b.WriteString("]}")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, b.String())
	}))
	defer srv.Close()

	c := newTestClient(srv.URL, 100)

	in := make([]string, 250)
	for i := range in {
		in[i] = fmt.Sprintf("CVE-2024-%04d", i)
	}
	got, err := c.Scores(context.Background(), in)
	if err != nil {
		t.Fatalf("Scores: %v", err)
	}
	if len(got) != 250 {
		t.Errorf("got %d scores, want 250", len(got))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(batchSizes) != 3 {
		t.Fatalf("got %d HTTP calls, want 3 (sizes=%v)", len(batchSizes), batchSizes)
	}
	want := []int{100, 100, 50}
	for i, w := range want {
		if batchSizes[i] != w {
			t.Errorf("batch[%d] size = %d, want %d", i, batchSizes[i], w)
		}
	}
}

func TestScores_MalformedJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"OK","data":[`) // truncated
	}))
	defer srv.Close()

	c := newTestClient(srv.URL, 0)
	got, err := c.Scores(context.Background(), []string{"CVE-2024-0001"})
	if err == nil {
		t.Fatalf("expected decode error, got map=%v", got)
	}
	if got != nil {
		t.Errorf("expected nil map on error, got %v", got)
	}
}

func TestScores_MalformedScore(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"OK","data":[{"cve":"CVE-2024-0001","epss":"not-a-float"}]}`)
	}))
	defer srv.Close()

	c := newTestClient(srv.URL, 0)
	_, err := c.Scores(context.Background(), []string{"CVE-2024-0001"})
	if err == nil {
		t.Fatalf("expected parse error")
	}
}

func TestScores_ContextCancel(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block
	}))
	defer srv.Close()
	defer close(block)

	c := newTestClient(srv.URL, 0)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.Scores(ctx, []string{"CVE-2024-0001"})
		done <- err
	}()
	// Give the goroutine a moment to start the request, then cancel.
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("expected ctx error, got nil")
		}
		if !strings.Contains(err.Error(), "context canceled") {
			t.Errorf("expected context-canceled error, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Scores did not return after cancel")
	}
}

func TestScores_DuplicateInputCollapses(t *testing.T) {
	var seenCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("cve")
		seenCount = len(strings.Split(q, ","))
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"OK","data":[{"cve":"CVE-2024-0001","epss":"0.5"}]}`)
	}))
	defer srv.Close()

	c := newTestClient(srv.URL, 0)
	got, err := c.Scores(context.Background(), []string{"CVE-2024-0001", "CVE-2024-0001", "CVE-2024-0001"})
	if err != nil {
		t.Fatalf("Scores: %v", err)
	}
	if seenCount != 1 {
		t.Errorf("server saw %d ids, want 1 (dedup)", seenCount)
	}
	if got["CVE-2024-0001"] != 0.5 {
		t.Errorf("score = %v, want 0.5", got["CVE-2024-0001"])
	}
}

func TestScores_NilEndpoint(t *testing.T) {
	c := New(Options{HTTP: httpclient.New(time.Second, 0, 10*time.Millisecond)})
	_, err := c.Scores(context.Background(), []string{"CVE-2024-0001"})
	if err == nil {
		t.Fatalf("expected error on empty endpoint")
	}
}

func TestScores_DefaultBatchSize(t *testing.T) {
	c := New(Options{Endpoint: "http://x", HTTP: httpclient.New(time.Second, 0, 10*time.Millisecond)})
	if c.BatchSize != DefaultBatchSize {
		t.Errorf("BatchSize = %d, want %d", c.BatchSize, DefaultBatchSize)
	}
}
