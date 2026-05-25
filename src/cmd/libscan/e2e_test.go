// End-to-end tests for the libscan CLI. Tests follow two patterns:
//
//  1. Library-level scans (most cases): build a *config.Config in code,
//     point its source endpoints at four httptest.Servers stubbing OSV /
//     Packagist / npm / endoflife, and invoke runWithConfig. This path
//     exercises the full pipeline (scanner -> parser -> aggregator ->
//     renderer -> file writer) without the https-only endpoint
//     validation that production config.Load enforces.
//
//  2. Process-level smoke tests via Execute(args): exercises flag
//     parsing, --version, --help, missing-config errors, and the
//     exit-code mapping that runs through cobra.
//
// Tests deliberately stay deterministic — no real network — and run
// well under one second so the suite stays cheap.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/config"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// stubServers bundles the four httptest servers required by a full
// scan. Close() shuts them down in LIFO order.
type stubServers struct {
	OSV       *httptest.Server
	Packagist *httptest.Server
	NPM       *httptest.Server
	Endoflife *httptest.Server
}

func (s *stubServers) Close() {
	if s.OSV != nil {
		s.OSV.Close()
	}
	if s.Packagist != nil {
		s.Packagist.Close()
	}
	if s.NPM != nil {
		s.NPM.Close()
	}
	if s.Endoflife != nil {
		s.Endoflife.Close()
	}
}

// startStubs returns a stubServers whose handlers emulate the public
// APIs well enough for the aggregator to traverse the happy path.
//
// OSV: every querybatch entry resolves to a single advisory ID, and
// the per-ID detail endpoint returns one HIGH-severity record. Tests
// can override by passing custom handler overrides.
func startStubs(t *testing.T) *stubServers {
	t.Helper()
	stubs := &stubServers{}

	stubs.OSV = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/v1/querybatch"):
			// Parse the request to mirror back one Vulns entry per query
			// with no IDs (so the detail fetch is skipped). This keeps
			// the happy path fast while still proving the OSV wiring.
			var req struct {
				Queries []map[string]any `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i := range results {
				results[i] = map[string]any{"vulns": []map[string]string{}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		default:
			http.NotFound(w, r)
		}
	}))

	stubs.Packagist = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// /p2/{vendor}/{package}.json
		if !strings.HasPrefix(r.URL.Path, "/p2/") || !strings.HasSuffix(r.URL.Path, ".json") {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/p2/"), ".json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"packages": map[string]any{
				name: []map[string]string{
					{"version": "v11.10.0"},
					{"version": "v11.9.0"},
				},
			},
		})
	}))

	stubs.NPM = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"dist-tags": map[string]string{"latest": "15.0.0"},
		})
	}))

	stubs.Endoflife = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// /api/{product}.json
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"cycle": "11", "eol": "2024-08-05", "latest": "11.10.0"},
			{"cycle": "14", "eol": false, "latest": "14.2.5"},
			{"cycle": "18", "eol": false, "latest": "18.3.1"},
		})
	}))

	t.Cleanup(stubs.Close)
	return stubs
}

// fixtureCfg builds a runnable Config pointing at scanRoot and the
// supplied stub endpoints. Outputs go to outDir to keep the test tree
// clean.
func fixtureCfg(t *testing.T, scanRoot string, stubs *stubServers, format string, outPath string) *config.Config {
	t.Helper()
	cfg := config.Defaults()
	cfg.Scan.Path = scanRoot
	cfg.Output.Format = format
	cfg.Output.Output = outPath
	cfg.Output.Color = "never"
	cfg.Network.TimeoutSeconds = 5
	cfg.Network.RetryCount = 0
	cfg.Network.RetryBackoffSeconds = 1
	cfg.Network.WorkerPoolSize = 4
	cfg.Sources.OSVEndpoint = stubs.OSV.URL
	cfg.Sources.PackagistEndpoint = stubs.Packagist.URL
	cfg.Sources.NPMEndpoint = stubs.NPM.URL
	cfg.Sources.EndoflifeEndpoint = stubs.Endoflife.URL
	return cfg
}

func TestE2E_JSONReport_FullstackRepo(t *testing.T) {
	stubs := startStubs(t)
	tmp := t.TempDir()
	outPath := filepath.Join(tmp, "report.json")

	cfg := fixtureCfg(t, fixturePath(t, "fullstack"), stubs, "json", outPath)

	var stdout, stderr bytes.Buffer
	if err := runWithConfig(context.Background(), cfg, &stdout, &stderr); err != nil {
		t.Fatalf("runWithConfig: %v\nstderr=%s", err, stderr.String())
	}

	// File exists and is valid JSON with the expected top-level keys.
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var decoded struct {
		ScanPath   string           `json:"scanPath"`
		Ecosystems []map[string]any `json:"ecosystems"`
		Summary    struct {
			TotalPackages int `json:"totalPackages"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("decode report: %v\nraw=%s", err, raw)
	}
	if decoded.Summary.TotalPackages == 0 {
		t.Fatalf("expected at least one package, got 0\nraw=%s", raw)
	}
	if len(decoded.Ecosystems) < 2 {
		t.Fatalf("expected two ecosystem buckets (composer + npm), got %d\nraw=%s", len(decoded.Ecosystems), raw)
	}
	if !strings.Contains(stdout.String(), "Report saved to:") {
		t.Fatalf("expected stdout confirmation, got %q", stdout.String())
	}
}

func TestE2E_TextReport_LaravelOnly(t *testing.T) {
	stubs := startStubs(t)
	tmp := t.TempDir()
	outPath := filepath.Join(tmp, "report.txt")
	cfg := fixtureCfg(t, fixturePath(t, "laravel-sample"), stubs, "text", outPath)

	var stdout, stderr bytes.Buffer
	if err := runWithConfig(context.Background(), cfg, &stdout, &stderr); err != nil {
		t.Fatalf("runWithConfig: %v\nstderr=%s", err, stderr.String())
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	content := string(raw)
	if !strings.Contains(content, "laravel/framework") {
		t.Fatalf("text report missing package name, got:\n%s", content)
	}
	if !strings.Contains(stdout.String(), "laravel/framework") {
		t.Fatalf("text format should mirror the report summary to stdout, got %q", stdout.String())
	}
}

func TestE2E_DefaultOutputPath_TimestampInCWD(t *testing.T) {
	// Default output path is a timestamped file in CWD. Switch CWD to
	// a tempdir so we don't pollute the repo.
	stubs := startStubs(t)
	tmp := t.TempDir()
	withCWD(t, tmp, func() {
		cfg := fixtureCfg(t, fixturePath(t, "laravel-sample"), stubs, "json", "")

		var stdout, stderr bytes.Buffer
		if err := runWithConfig(context.Background(), cfg, &stdout, &stderr); err != nil {
			t.Fatalf("runWithConfig: %v\nstderr=%s", err, stderr.String())
		}
		entries, err := os.ReadDir(tmp)
		if err != nil {
			t.Fatalf("read tempdir: %v", err)
		}
		var produced []string
		for _, e := range entries {
			produced = append(produced, e.Name())
		}
		matched := false
		for _, name := range produced {
			if strings.HasPrefix(name, "libscan-report-") && strings.HasSuffix(name, ".json") {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("expected libscan-report-*.json in CWD, got %v", produced)
		}
	})
}

func TestE2E_NoLockFiles_ExitsCleanWithStderrMessage(t *testing.T) {
	stubs := startStubs(t)
	tmp := t.TempDir()
	outPath := filepath.Join(tmp, "report.json")
	cfg := fixtureCfg(t, fixturePath(t, "empty"), stubs, "json", outPath)

	var stdout, stderr bytes.Buffer
	if err := runWithConfig(context.Background(), cfg, &stdout, &stderr); err != nil {
		t.Fatalf("expected nil err for empty scan, got %v", err)
	}
	if _, err := os.Stat(outPath); !os.IsNotExist(err) {
		t.Fatalf("expected no report file, stat err = %v", err)
	}
	if !strings.Contains(stderr.String(), "no lock files found") {
		t.Fatalf("expected 'no lock files found' on stderr, got %q", stderr.String())
	}
}

func TestE2E_MalformedLockFile_SkippedNonFatal(t *testing.T) {
	stubs := startStubs(t)
	tmp := t.TempDir()
	outPath := filepath.Join(tmp, "report.json")
	cfg := fixtureCfg(t, fixturePath(t, "corrupted"), stubs, "json", outPath)

	var stdout, stderr bytes.Buffer
	err := runWithConfig(context.Background(), cfg, &stdout, &stderr)
	// The corrupted lockfile is the only one in the tree → parser
	// warns + skips → zero packages → "no lock files" path.
	if err != nil {
		t.Fatalf("expected nil err (malformed lockfile is non-fatal), got %v\nstderr=%s", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "warning") {
		t.Fatalf("expected parser warning on stderr, got %q", stderr.String())
	}
}

func TestE2E_UnreachableSource_FailsFast(t *testing.T) {
	stubs := startStubs(t)
	// Replace OSV with an unreachable URL (server closed before use).
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	dead.Close()
	stubs.OSV.Close()
	stubs.OSV = nil

	tmp := t.TempDir()
	outPath := filepath.Join(tmp, "report.json")
	cfg := config.Defaults()
	cfg.Scan.Path = fixturePath(t, "laravel-sample")
	cfg.Output.Format = "json"
	cfg.Output.Output = outPath
	cfg.Network.TimeoutSeconds = 1
	cfg.Network.RetryCount = 0
	cfg.Network.RetryBackoffSeconds = 1
	cfg.Network.WorkerPoolSize = 2
	cfg.Sources.OSVEndpoint = dead.URL
	cfg.Sources.PackagistEndpoint = stubs.Packagist.URL
	cfg.Sources.NPMEndpoint = stubs.NPM.URL
	cfg.Sources.EndoflifeEndpoint = stubs.Endoflife.URL

	var stdout, stderr bytes.Buffer
	err := runWithConfig(context.Background(), cfg, &stdout, &stderr)
	if err == nil {
		t.Fatalf("expected fail-fast error when OSV unreachable, got nil")
	}
	if _, statErr := os.Stat(outPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected no report file on failure, stat err = %v", statErr)
	}
}

func TestE2E_ReportFilter_NoLow(t *testing.T) {
	// Sanity-check that the [report] filter trims results before render.
	stubs := startStubs(t)
	tmp := t.TempDir()
	outPath := filepath.Join(tmp, "report.json")
	cfg := fixtureCfg(t, fixturePath(t, "fullstack"), stubs, "json", outPath)
	cfg.Report.IncludeNoCVE = false // drop everything (stub returns 0 CVEs)

	var stdout, stderr bytes.Buffer
	if err := runWithConfig(context.Background(), cfg, &stdout, &stderr); err != nil {
		t.Fatalf("runWithConfig: %v\nstderr=%s", err, stderr.String())
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var decoded struct {
		Summary struct {
			TotalPackages int `json:"totalPackages"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if decoded.Summary.TotalPackages != 0 {
		t.Fatalf("expected 0 packages after filter, got %d", decoded.Summary.TotalPackages)
	}
}

func TestExecute_Version(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"--version"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "libscan-cli") {
		t.Fatalf("expected version banner on stdout, got %q", stdout.String())
	}
}

func TestExecute_Help(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"--help"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("expected exit 0, got %d", code)
	}
	if !strings.Contains(stdout.String(), "libscan") {
		t.Fatalf("expected help text on stdout, got %q", stdout.String())
	}
}

func TestExecute_MissingConfig_UserError(t *testing.T) {
	tmp := t.TempDir()
	missing := filepath.Join(tmp, "does-not-exist.ini")
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"--config", missing}, &stdout, &stderr)
	if code != exitUserErr {
		t.Fatalf("expected exit %d for missing config, got %d (stderr=%s)", exitUserErr, code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "does not exist") {
		t.Fatalf("expected 'does not exist' on stderr, got %q", stderr.String())
	}
}

func TestExecute_MalformedConfig_UserError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"--config", fixturePath(t, "configs/broken.ini")}, &stdout, &stderr)
	if code != exitUserErr {
		t.Fatalf("expected exit %d for malformed config, got %d (stderr=%s)", exitUserErr, code, stderr.String())
	}
}

func TestExecute_InvalidFormat_UserError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"--format", "xml"}, &stdout, &stderr)
	if code != exitUserErr {
		t.Fatalf("expected exit %d for invalid format, got %d (stderr=%s)", exitUserErr, code, stderr.String())
	}
}

func TestExecute_UnknownFlag_NonZero(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"--no-such-flag"}, &stdout, &stderr)
	if code == exitOK {
		t.Fatalf("expected non-zero exit for unknown flag, got 0")
	}
}

func TestE2E_ContextCancellation_PropagatesError(t *testing.T) {
	stubs := startStubs(t)
	tmp := t.TempDir()
	outPath := filepath.Join(tmp, "report.json")
	cfg := fixtureCfg(t, fixturePath(t, "laravel-sample"), stubs, "json", outPath)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	var stdout, stderr bytes.Buffer
	err := runWithConfig(ctx, cfg, &stdout, &stderr)
	if err == nil {
		t.Fatalf("expected error from cancelled context, got nil")
	}
}

// fixturePath returns the absolute path to a directory under
// src/testdata/{rel}. Anchored on the file location of the test file so
// it works regardless of how `go test` is invoked.
func fixturePath(t *testing.T, rel string) string {
	t.Helper()
	_, here, _, ok := runtimeCaller()
	if !ok {
		t.Fatal("could not resolve test file path")
	}
	// here = src/cmd/libscan/e2e_test.go -> ../../testdata/{rel}
	root := filepath.Join(filepath.Dir(here), "..", "..", "testdata", rel)
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	return abs
}

// runtimeCaller wraps runtime.Caller for the fixturePath helper. Kept
// in a tiny function so a future refactor can drop the dependency
// without touching every call site.
func runtimeCaller() (uintptr, string, int, bool) {
	return runtime.Caller(1)
}

// withCWD runs fn with the process working directory set to dir,
// restoring the original CWD afterwards. Tests using this helper run
// sequentially because Go test parallelism would race on CWD.
func withCWD(t *testing.T, dir string, fn func()) {
	t.Helper()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir %s: %v", dir, err)
	}
	defer func() {
		if err := os.Chdir(orig); err != nil {
			t.Fatalf("restore cwd: %v", err)
		}
	}()
	fn()
}

// Ensure the test file compiles without test-only imports leaking into
// production code. Touching io/time keeps the imports honest.
var _ = io.Discard
var _ = time.Second

func TestEOLLookupFromConfig_BuiltinAndOverride(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.EOLMappings["composer:symfony/symfony"] = "symfony"
	cfg.EOLMappings["npm:next"] = "nextjs-custom"
	delete(cfg.EOLMappings, "npm:react")

	lookup := eolLookupFromConfig(cfg)

	cases := []struct {
		pkg                    types.Package
		wantProduct, wantCycle string
	}{
		{types.Package{Ecosystem: types.EcosystemComposer, Name: "laravel/framework", Version: "10.5.2"}, "laravel", "10.5"},
		{types.Package{Ecosystem: types.EcosystemComposer, Name: "symfony/symfony", Version: "v6.4.1"}, "symfony", "6.4"},
		{types.Package{Ecosystem: types.EcosystemNPM, Name: "next", Version: "14.0.3"}, "nextjs-custom", "14.0"},
		{types.Package{Ecosystem: types.EcosystemNPM, Name: "react", Version: "18.2.0"}, "", ""},      // deleted
		{types.Package{Ecosystem: types.EcosystemNPM, Name: "lodash", Version: "4.17.21"}, "", ""},    // unmapped
		{types.Package{Ecosystem: types.EcosystemComposer, Name: "x/y", Version: "not-semver"}, "", ""}, // unparseable version
	}
	for _, tc := range cases {
		p, c := lookup(tc.pkg)
		if p != tc.wantProduct || c != tc.wantCycle {
			t.Errorf("lookup(%s:%s@%s) = (%q,%q), want (%q,%q)",
				tc.pkg.Ecosystem, tc.pkg.Name, tc.pkg.Version, p, c, tc.wantProduct, tc.wantCycle)
		}
	}
}

func TestEOLLookupFromConfig_NilCfg(t *testing.T) {
	t.Parallel()
	lookup := eolLookupFromConfig(nil)
	p, c := lookup(types.Package{Ecosystem: types.EcosystemNPM, Name: "react", Version: "18.0.0"})
	if p != "" || c != "" {
		t.Errorf("nil cfg should return empty, got (%q,%q)", p, c)
	}
}
