package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/httpclient"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// newTestClient wires the OSV client to a test server with a tight
// timeout and zero retries so failure tests don't drag.
func newTestClient(t *testing.T, srvURL string) *Client {
	t.Helper()
	hc := httpclient.New(2*time.Second, 0, 10*time.Millisecond)
	return New(hc, srvURL)
}

// fakeOSV returns a handler that serves a configurable set of batch
// results and vuln details. The handler records all batch requests so
// tests can assert chunking behaviour.
type fakeOSV struct {
	batches    [][]batchQuery
	results    map[string]batchResult // keyed by pkg name+version
	details    map[string]string      // id → raw JSON body
	batchCalls atomic.Int32
	detailHits atomic.Int32
}

func (f *fakeOSV) handler(t *testing.T) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		f.batchCalls.Add(1)
		var req batchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.batches = append(f.batches, req.Queries)
		resp := batchResponse{Results: make([]batchResult, len(req.Queries))}
		for i, q := range req.Queries {
			key := q.Package.Name + "@" + q.Version
			if br, ok := f.results[key]; ok {
				resp.Results[i] = br
			} else {
				resp.Results[i] = batchResult{Vulns: []batchVuln{}}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/v1/vulns/", func(w http.ResponseWriter, r *http.Request) {
		f.detailHits.Add(1)
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		body, ok := f.details[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})
	return mux
}

func TestQueryBatchEmptyPackages(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("server should not be hit for empty input, got %s", r.URL.Path)
	}))
	defer srv.Close()
	c := newTestClient(t, srv.URL)
	res, err := c.QueryBatch(context.Background(), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res) != 0 {
		t.Fatalf("want len=0, got %d", len(res))
	}
}

func TestQueryBatchSinglePackageWithCVSS(t *testing.T) {
	t.Parallel()
	f := &fakeOSV{
		results: map[string]batchResult{
			"laravel/framework@11.2.0": {Vulns: []batchVuln{{ID: "GHSA-1234"}}},
		},
		details: map[string]string{
			"GHSA-1234": `{
				"id": "GHSA-1234",
				"aliases": ["CVE-2024-9999"],
				"summary": "RCE in laravel",
				"severity": [{"type": "CVSS_V3", "score": "9.8"}],
				"affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced":"0"},{"fixed":"11.2.1"},{"fixed":"11.3.0"}]}]}],
				"references": [{"type":"ADVISORY","url":"https://github.com/advisories/GHSA-1234"}]
			}`,
		},
	}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := newTestClient(t, srv.URL)

	pkgs := []types.Package{{Name: "laravel/framework", Version: "11.2.0", Ecosystem: types.EcosystemComposer}}
	res, err := c.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatch: %v", err)
	}
	if len(res) != 1 || len(res[0]) != 1 {
		t.Fatalf("want 1x1 result, got %#v", res)
	}
	v := res[0][0]
	if v.ID != "CVE-2024-9999" {
		t.Errorf("ID = %q, want CVE alias", v.ID)
	}
	if v.Severity != types.SeverityCritical {
		t.Errorf("Severity = %q, want CRITICAL", v.Severity)
	}
	if v.CVSSScore != 9.8 {
		t.Errorf("CVSSScore = %v, want 9.8", v.CVSSScore)
	}
	if v.FixedIn != "11.2.1" {
		t.Errorf("FixedIn = %q, want 11.2.1 (smallest)", v.FixedIn)
	}
	if v.Reference == "" {
		t.Errorf("Reference must be populated")
	}
	if v.Summary != "RCE in laravel" {
		t.Errorf("Summary = %q", v.Summary)
	}

	// Verify the request used the OSV ecosystem name "Packagist".
	if len(f.batches) != 1 || len(f.batches[0]) != 1 || f.batches[0][0].Package.Ecosystem != "Packagist" {
		t.Errorf("ecosystem mapping wrong: %#v", f.batches)
	}
}

func TestQueryBatchChunksAt1000(t *testing.T) {
	t.Parallel()
	f := &fakeOSV{results: map[string]batchResult{}}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := newTestClient(t, srv.URL)

	pkgs := make([]types.Package, 2300)
	for i := range pkgs {
		pkgs[i] = types.Package{Name: fmt.Sprintf("p%d", i), Version: "1.0.0", Ecosystem: types.EcosystemNPM}
	}
	res, err := c.QueryBatch(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("QueryBatch: %v", err)
	}
	if len(res) != 2300 {
		t.Fatalf("len(res)=%d", len(res))
	}
	if got := f.batchCalls.Load(); got != 3 {
		t.Errorf("batchCalls = %d, want 3 (2300/1000 → 3 chunks)", got)
	}
	if len(f.batches) != 3 {
		t.Fatalf("recorded batches = %d", len(f.batches))
	}
	if len(f.batches[0]) != 1000 || len(f.batches[1]) != 1000 || len(f.batches[2]) != 300 {
		t.Errorf("chunk sizes = %d/%d/%d, want 1000/1000/300",
			len(f.batches[0]), len(f.batches[1]), len(f.batches[2]))
	}
	// All results must be empty non-nil slices.
	for i, vs := range res {
		if vs == nil {
			t.Errorf("res[%d] is nil", i)
		}
	}
}

func TestQueryBatchDedupDetailFetch(t *testing.T) {
	t.Parallel()
	f := &fakeOSV{
		results: map[string]batchResult{
			"a@1.0.0": {Vulns: []batchVuln{{ID: "GHSA-X"}}},
			"b@1.0.0": {Vulns: []batchVuln{{ID: "GHSA-X"}}}, // shared advisory
		},
		details: map[string]string{
			"GHSA-X": `{"id":"GHSA-X","summary":"s","severity":[{"type":"CVSS_V3","score":"5.0"}]}`,
		},
	}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := newTestClient(t, srv.URL)

	res, err := c.QueryBatch(context.Background(), []types.Package{
		{Name: "a", Version: "1.0.0", Ecosystem: types.EcosystemNPM},
		{Name: "b", Version: "1.0.0", Ecosystem: types.EcosystemNPM},
	})
	if err != nil {
		t.Fatalf("QueryBatch: %v", err)
	}
	if len(res[0]) != 1 || len(res[1]) != 1 {
		t.Fatalf("missing vulns: %#v", res)
	}
	if got := f.detailHits.Load(); got != 1 {
		t.Errorf("detail fetched %d times, want 1 (dedup)", got)
	}
	if res[0][0].Severity != types.SeverityMedium {
		t.Errorf("severity = %q, want MEDIUM for 5.0", res[0][0].Severity)
	}
}

func TestQueryBatchNetworkErrorPropagates(t *testing.T) {
	t.Parallel()
	// Closed server → connection refused.
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close()
	c := newTestClient(t, srv.URL)
	_, err := c.QueryBatch(context.Background(), []types.Package{
		{Name: "a", Version: "1.0.0", Ecosystem: types.EcosystemNPM},
	})
	if err == nil {
		t.Fatal("expected network error, got nil")
	}
	if !strings.Contains(err.Error(), "osv:") {
		t.Errorf("error not wrapped by osv package: %v", err)
	}
}

func TestQueryBatchMalformedJSON(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{this is not json"))
	}))
	defer srv.Close()
	c := newTestClient(t, srv.URL)
	_, err := c.QueryBatch(context.Background(), []types.Package{
		{Name: "a", Version: "1.0.0", Ecosystem: types.EcosystemNPM},
	})
	if err == nil {
		t.Fatal("expected decode error, got nil")
	}
}

func TestQueryBatchMissingCVSSFallsBackToGHSA(t *testing.T) {
	t.Parallel()
	f := &fakeOSV{
		results: map[string]batchResult{
			"a@1.0.0": {Vulns: []batchVuln{{ID: "GHSA-Y"}}},
		},
		details: map[string]string{
			"GHSA-Y": `{
				"id": "GHSA-Y",
				"summary": "no cvss provided",
				"database_specific": {"severity": "HIGH"}
			}`,
		},
	}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := newTestClient(t, srv.URL)
	res, err := c.QueryBatch(context.Background(), []types.Package{
		{Name: "a", Version: "1.0.0", Ecosystem: types.EcosystemNPM},
	})
	if err != nil {
		t.Fatalf("QueryBatch: %v", err)
	}
	if got := res[0][0].Severity; got != types.SeverityHigh {
		t.Errorf("severity fallback = %q, want HIGH", got)
	}
}

func TestQueryBatchMultipleSeverityPicksMax(t *testing.T) {
	t.Parallel()
	f := &fakeOSV{
		results: map[string]batchResult{
			"a@1.0.0": {Vulns: []batchVuln{{ID: "GHSA-M"}}},
		},
		details: map[string]string{
			"GHSA-M": `{
				"id":"GHSA-M",
				"summary":"s",
				"severity":[
					{"type":"CVSS_V3","score":"4.5"},
					{"type":"CVSS_V3","score":"8.1"},
					{"type":"CVSS_V3","score":"6.2"}
				]
			}`,
		},
	}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := newTestClient(t, srv.URL)
	res, err := c.QueryBatch(context.Background(), []types.Package{
		{Name: "a", Version: "1.0.0", Ecosystem: types.EcosystemNPM},
	})
	if err != nil {
		t.Fatalf("QueryBatch: %v", err)
	}
	if got := res[0][0].CVSSScore; got != 8.1 {
		t.Errorf("score = %v, want 8.1 (max)", got)
	}
	if res[0][0].Severity != types.SeverityHigh {
		t.Errorf("severity = %q, want HIGH", res[0][0].Severity)
	}
}

func TestQueryBatchDetail404Tolerated(t *testing.T) {
	t.Parallel()
	f := &fakeOSV{
		results: map[string]batchResult{
			"a@1.0.0": {Vulns: []batchVuln{{ID: "GHSA-GONE"}}},
		},
		details: map[string]string{}, // 404
	}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	c := newTestClient(t, srv.URL)
	res, err := c.QueryBatch(context.Background(), []types.Package{
		{Name: "a", Version: "1.0.0", Ecosystem: types.EcosystemNPM},
	})
	if err != nil {
		t.Fatalf("404 on detail must not fail the scan: %v", err)
	}
	if len(res[0]) != 0 {
		t.Errorf("withdrawn advisory should yield no vuln, got %#v", res[0])
	}
}

func TestQueryBatchDetail500Propagates(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-BAD"}]}]}`))
	})
	mux.HandleFunc("/v1/vulns/", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := newTestClient(t, srv.URL)
	_, err := c.QueryBatch(context.Background(), []types.Package{
		{Name: "a", Version: "1.0.0", Ecosystem: types.EcosystemNPM},
	})
	if err == nil {
		t.Fatal("expected 500 to propagate")
	}
}

func TestEcosystemMapping(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   types.Ecosystem
		want string
	}{
		{types.EcosystemComposer, "Packagist"},
		{types.EcosystemNPM, "npm"},
		{types.Ecosystem("weird"), "weird"},
	}
	for _, c := range cases {
		if got := ecosystemFor(c.in); got != c.want {
			t.Errorf("ecosystemFor(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestParseCVSSScore(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want float64
	}{
		{"9.8", 9.8},
		{"  7.5 ", 7.5},
		// CVSS v3.1 vectors — base scores per FIRST calculator.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},  // canonical "RCE"
		{"CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:L/I:N/A:N", 3.5},  // low / scope changed
		{"CVSS:3.0/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 6.7},  // local privileged
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5},  // DoS
		// No impact at all → score 0 (early-return path).
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0},
		// CVSS v4 vector — not implemented, falls through to GHSA fallback.
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", 0},
		// Malformed v3 vector (missing required metric).
		{"CVSS:3.1/AV:N/AC:L", 0},
		{"", 0},
		{"15.0", 10},
		{"-1", 0},
	}
	for _, c := range cases {
		if got := parseCVSSScore(c.in); got != c.want {
			t.Errorf("parseCVSSScore(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestCompareSemverLoose(t *testing.T) {
	t.Parallel()
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.4", -1},
		{"1.2.10", "1.2.9", 1},
		{"1.2.3", "1.2.3", 0},
		{"1.2", "1.2.0", -1},
		{"1.0.0-beta", "1.0.0", 1}, // string compare: '-' > ''
	}
	for _, c := range cases {
		got := compareSemverLoose(c.a, c.b)
		if (got < 0) != (c.want < 0) || (got > 0) != (c.want > 0) || (got == 0) != (c.want == 0) {
			t.Errorf("compareSemverLoose(%q,%q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}
