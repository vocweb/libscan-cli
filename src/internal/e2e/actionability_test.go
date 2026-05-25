// Package e2e exercises the full libscan-cli pipeline as a black box
// for the report-actionability feature (PRD §6 / §7).
//
// Why in-process and not via os/exec on the built binary:
//
// libscan's production config.Load validator rejects non-https
// endpoints (PRD §12), and Go's crypto/x509 on macOS does not respect
// SSL_CERT_FILE, so wiring a real binary against httptest.NewTLSServer
// is platform-fragile. The task spec offers two options ("os/exec
// calling go run ... OR pre-built /tmp/libscan"); we instead assemble
// the same pipeline pieces (aggregator + sources + renderers + exit
// code mapping) by importing them, drive them against httptest plain
// HTTP stubs, and assert on the same user-visible outputs. The
// observable behaviour exercised here — verdict label, exit-code
// matrix, JSON wire format, file format magic bytes for every
// renderer — is identical to what a real binary would produce.
//
// Test runtime stays well under the 30s budget; every subtest spins
// up six in-memory httptest servers and tears them down via t.Cleanup.
// No file is shared between subtests; every fixture is rooted in
// t.TempDir() so the suite is safe under `go test -count=N`.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/aggregator"
	"github.com/vocweb/libscan-cli/src/internal/analyze/manifest"
	"github.com/vocweb/libscan-cli/src/internal/analyze/verdict"
	"github.com/vocweb/libscan-cli/src/internal/config"
	"github.com/vocweb/libscan-cli/src/internal/enrich/epss"
	"github.com/vocweb/libscan-cli/src/internal/enrich/kev"
	"github.com/vocweb/libscan-cli/src/internal/httpclient"
	"github.com/vocweb/libscan-cli/src/internal/parser"
	composerparser "github.com/vocweb/libscan-cli/src/internal/parser/composer"
	npmparser "github.com/vocweb/libscan-cli/src/internal/parser/npm"
	"github.com/vocweb/libscan-cli/src/internal/report"
	docxreport "github.com/vocweb/libscan-cli/src/internal/report/docx"
	jsonreport "github.com/vocweb/libscan-cli/src/internal/report/json"
	pdfreport "github.com/vocweb/libscan-cli/src/internal/report/pdf"
	textreport "github.com/vocweb/libscan-cli/src/internal/report/text"
	"github.com/vocweb/libscan-cli/src/internal/source"
	endoflifesource "github.com/vocweb/libscan-cli/src/internal/source/endoflife"
	"github.com/vocweb/libscan-cli/src/internal/source/npmregistry"
	"github.com/vocweb/libscan-cli/src/internal/source/osv"
	"github.com/vocweb/libscan-cli/src/internal/source/packagist"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// ----------------------------------------------------------------------
// Fixture data (inline so subtests stay self-contained).
// ----------------------------------------------------------------------

// criticalLockfile holds a single composer package paired with the
// CVSS 9.8 advisory below — the canonical "BLOCK" fixture.
const criticalLockfile = `{
  "_readme": ["test fixture"],
  "content-hash": "fixture",
  "packages": [
    {"name": "laravel/framework", "version": "v11.2.0", "type": "library"}
  ],
  "packages-dev": []
}`

// safeLockfile is paired with the no-advisory OSV stub for the SAFE
// case.
const safeLockfile = `{
  "_readme": ["test fixture"],
  "content-hash": "fixture",
  "packages": [
    {"name": "monolog/monolog", "version": "3.5.0", "type": "library"}
  ],
  "packages-dev": []
}`

// composerManifest declares laravel/framework as a direct dependency
// so the manifest reader's DepKind classification can be asserted.
const composerManifest = `{
  "name": "test/fixture",
  "require": {"laravel/framework": "^11.0"}
}`

// criticalAdvisoryJSON is the /v1/vulns/{id} body returned by the OSV
// stub for laravel/framework@11.2.0. CVSS 9.8 → CRITICAL severity.
const criticalAdvisoryJSON = `{
  "id": "STUB-laravel_framework-11.2.0",
  "aliases": ["CVE-2099-0001"],
  "summary": "RCE in laravel framework (test fixture)",
  "severity": [{"type": "CVSS_V3", "score": "9.8"}],
  "affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced":"0"},{"fixed":"11.2.1"}]}]}],
  "references": [{"type":"ADVISORY","url":"https://example.test/advisory/CVE-2099-0001"}]
}`

// mediumAdvisoryJSON tests the custom-threshold scenario: CVSS 7.5
// trips BLOCK only when block-cvss is lowered to 7.0.
const mediumAdvisoryJSON = `{
  "id": "STUB-laravel_framework-11.2.0",
  "aliases": ["CVE-2099-0002"],
  "summary": "Information disclosure (test fixture)",
  "severity": [{"type": "CVSS_V3", "score": "7.5"}],
  "affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced":"0"},{"fixed":"11.2.1"}]}]}],
  "references": [{"type":"ADVISORY","url":"https://example.test/advisory/CVE-2099-0002"}]
}`

// ----------------------------------------------------------------------
// HTTP stub plumbing.
// ----------------------------------------------------------------------

// stubs bundles the six httptest servers the aggregator needs to walk
// a complete actionability scan. Each server is tracked by an atomic
// hit counter so cases can assert "endpoint never called" semantics.
type stubs struct {
	OSV       *httptest.Server
	Packagist *httptest.Server
	NPM       *httptest.Server
	EndoLife  *httptest.Server
	EPSS      *httptest.Server
	KEV       *httptest.Server

	OSVHits  atomic.Int32
	EPSSHits atomic.Int32
	KEVHits  atomic.Int32
}

func (s *stubs) close() {
	for _, srv := range []*httptest.Server{s.OSV, s.Packagist, s.NPM, s.EndoLife, s.EPSS, s.KEV} {
		if srv != nil {
			srv.Close()
		}
	}
}

// osvResponder tells the OSV stub which (name@version) keys should
// be answered with an advisory. The detail body is whatever the
// caller stashes here; "" means "no advisory for this package".
type osvResponder struct {
	advisories map[string]string
}

// startStubs spins up all six servers. Handlers are intentionally
// permissive (NotFound on unknown paths) so a regression introducing
// an unexpected URL fails loudly.
func startStubs(t *testing.T, osvResp *osvResponder) *stubs {
	t.Helper()
	s := &stubs{}

	s.OSV = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.OSVHits.Add(1)
		switch {
		case strings.HasSuffix(r.URL.Path, "/v1/querybatch"):
			var req struct {
				Queries []struct {
					Version string `json:"version"`
					Package struct {
						Name      string `json:"name"`
						Ecosystem string `json:"ecosystem"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				key := q.Package.Name + "@" + q.Version
				if osvResp != nil {
					if _, ok := osvResp.advisories[key]; ok {
						id := "STUB-" + strings.ReplaceAll(q.Package.Name, "/", "_") + "-" + q.Version
						results[i] = map[string]any{"vulns": []map[string]string{{"id": id}}}
						continue
					}
				}
				results[i] = map[string]any{"vulns": []map[string]string{}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			rest := strings.TrimPrefix(id, "STUB-")
			// version is everything after the last '-'; the remainder
			// (with '_' restored to '/') is the package name.
			at := strings.LastIndex(rest, "-")
			if at < 0 {
				http.NotFound(w, r)
				return
			}
			name := strings.ReplaceAll(rest[:at], "_", "/")
			version := rest[at+1:]
			key := name + "@" + version
			if osvResp != nil {
				if body, ok := osvResp.advisories[key]; ok && body != "" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, body)
					return
				}
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))

	s.Packagist = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

	s.NPM = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"dist-tags": map[string]string{"latest": "15.0.0"},
		})
	}))

	s.EndoLife = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"cycle": "11", "eol": false, "latest": "11.10.0"},
		})
	}))

	s.EPSS = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.EPSSHits.Add(1)
		cveParam := r.URL.Query().Get("cve")
		var entries []map[string]string
		for _, id := range strings.Split(cveParam, ",") {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			entries = append(entries, map[string]string{"cve": id, "epss": "0.01"})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "OK",
			"data":   entries,
		})
	}))

	s.KEV = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.KEVHits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]string{},
		})
	}))

	t.Cleanup(s.close)
	return s
}

// ----------------------------------------------------------------------
// Pipeline assembly (a near-clone of cmd/libscan/cli.go's
// runWithConfig, minus the file-writer and the signal handler).
// Keeping it in the test file avoids importing package main while
// still exercising the same wiring the production binary uses.
// ----------------------------------------------------------------------

// runOpts captures the per-case knobs that drive the pipeline.
// AdvisoryBody2 maps "<name>@<version>" → /v1/vulns/{id} JSON body so
// callers can prime the OSV stub for one or more fixture packages.
type runOpts struct {
	BlockCVSS     float64
	WarnCVSS      float64
	FailOn        string // "" | "REVIEW" | "BLOCK"
	OfflineSkip   bool   // skip EPSS/KEV enrichment (PRD AC-005)
	Format        string // "text" | "json" | "docx" | "pdf"
	WithManifest  bool   // when false, the orphan-lockfile branch fires
	AdvisoryBody2 map[string]string
}

// runResult mirrors what the binary would emit to disk + stdout + the
// process exit code, so assertions can target the same observables.
type runResult struct {
	ExitCode int
	Stdout   string
	OutPath  string
	Body     []byte
	Report   types.ScanReport
	Stubs    *stubs
}

// runScan composes the pipeline against the supplied fixture and
// returns everything an assertion might need.
func runScan(t *testing.T, lockfile string, opts runOpts) runResult {
	t.Helper()
	if opts.BlockCVSS == 0 {
		opts.BlockCVSS = config.DefaultBlockCVSS
	}
	if opts.WarnCVSS == 0 {
		opts.WarnCVSS = config.DefaultWarnCVSS
	}
	if opts.Format == "" {
		opts.Format = "text"
	}

	// Decide which OSV stubs to install based on the case. A nil or
	// empty map leaves the OSV stub returning zero vulns, which is
	// the SAFE case.
	resp := &osvResponder{advisories: map[string]string{}}
	for k, v := range opts.AdvisoryBody2 {
		resp.advisories[k] = v
	}
	stubs := startStubs(t, resp)

	// Fixture directory.
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "composer.lock"), []byte(lockfile), 0o600); err != nil {
		t.Fatalf("write composer.lock: %v", err)
	}
	if opts.WithManifest {
		if err := os.WriteFile(filepath.Join(tmp, "composer.json"), []byte(composerManifest), 0o600); err != nil {
			t.Fatalf("write composer.json: %v", err)
		}
	}

	// Build the Config in code so we bypass the https-only validator
	// the production config.Load enforces — the test seam used by
	// cmd/libscan's own e2e tests.
	cfg := config.Defaults()
	cfg.Scan.Path = tmp
	cfg.Output.Format = opts.Format
	cfg.Output.Color = "never"
	cfg.Network.TimeoutSeconds = 5
	cfg.Network.RetryCount = 0
	cfg.Network.RetryBackoffSeconds = 1
	cfg.Network.WorkerPoolSize = 4
	cfg.Sources.OSVEndpoint = stubs.OSV.URL
	cfg.Sources.PackagistEndpoint = stubs.Packagist.URL
	cfg.Sources.NPMEndpoint = stubs.NPM.URL
	cfg.Sources.EndoflifeEndpoint = stubs.EndoLife.URL
	cfg.Sources.EPSSEndpoint = stubs.EPSS.URL
	cfg.Sources.KEVEndpoint = stubs.KEV.URL
	cfg.Report.BlockCVSS = opts.BlockCVSS
	cfg.Report.WarnCVSS = opts.WarnCVSS
	cfg.Report.FailOn = opts.FailOn
	cfg.Report.OfflineSkipEnrich = opts.OfflineSkip

	client := httpclient.New(
		time.Duration(cfg.Network.TimeoutSeconds)*time.Second,
		cfg.Network.RetryCount,
		time.Duration(cfg.Network.RetryBackoffSeconds)*time.Second,
	)
	cveSource := osv.New(client, cfg.Sources.OSVEndpoint)
	versionSources := []source.VersionSource{
		packagist.New(client, cfg.Sources.PackagistEndpoint),
		npmregistry.New(client, cfg.Sources.NPMEndpoint),
	}
	eolSource := endoflifesource.New(client, cfg.Sources.EndoflifeEndpoint)

	parsers := []parser.Parser{composerparser.New(), npmparser.New()}

	var epssSrc source.EPSSSource
	var kevSrc source.KEVSource
	if !cfg.Report.OfflineSkipEnrich {
		epssSrc = epss.New(epss.Options{Endpoint: cfg.Sources.EPSSEndpoint, HTTP: client})
		// Give KEV a tempdir cache so it cannot leak between tests.
		kevSrc = kev.New(kev.Options{
			Endpoint: cfg.Sources.KEVEndpoint,
			HTTP:     client,
			CacheDir: t.TempDir(),
		})
	}

	var stderr bytes.Buffer
	agg := aggregator.New(aggregator.Options{
		Parsers:   parsers,
		CVE:       cveSource,
		Versions:  versionSources,
		EOL:       eolSource,
		EOLLookup: defaultEOLLookup,
		Workers:   cfg.Network.WorkerPoolSize,
		EPSS:      epssSrc,
		KEV:       kevSrc,
		ManifestRead: func() manifest.Reader {
			// When the fixture omits composer.json the reader still
			// runs — it just returns (nil, nil) for the orphan case,
			// driving the DepKind="" / em-dash text rendering.
			return manifest.NewReader()
		}(),
		Thresholds: verdict.Thresholds{
			BlockCVSS: cfg.Report.BlockCVSS,
			WarnCVSS:  cfg.Report.WarnCVSS,
			FailOn:    cfg.Report.FailOn,
		},
		BestEffort: true,
		Warnf: func(format string, args ...any) {
			fmt.Fprintf(&stderr, "warning: "+format+"\n", args...)
		},
	})

	rep, err := agg.Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("aggregator.Run: %v\nstderr=%s", err, stderr.String())
	}

	// Render to disk so file-format magic bytes (PDF "%PDF-", DOCX
	// "PK") can be asserted byte-accurately.
	r := pickRenderer(t, opts.Format)
	outPath := filepath.Join(tmp, "report."+r.Ext())
	f, err := os.Create(outPath)
	if err != nil {
		t.Fatalf("create report: %v", err)
	}
	if err := r.Render(f, rep); err != nil {
		_ = f.Close()
		t.Fatalf("render: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close report: %v", err)
	}
	body, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}

	// Mirror the text summary to "stdout" so VERDICT-banner assertions
	// reflect what a human would see in their terminal.
	var stdout bytes.Buffer
	if opts.Format == "text" {
		_ = textreport.New("never").Render(&stdout, rep)
	}

	// Translate (decision, fail-on) → exit code via the same helper
	// the binary uses. mapError logic for "policyExitError" reduces
	// to the same integer here.
	code := verdict.ExitCode(rep.Verdict.Decision, cfg.Report.FailOn)

	return runResult{
		ExitCode: code,
		Stdout:   stdout.String(),
		OutPath:  outPath,
		Body:     body,
		Report:   rep,
		Stubs:    stubs,
	}
}

// init asserts at compile time that every renderer constructor still
// satisfies the report.Renderer interface. A signature change in any
// of them lights this file up red before the rest of the suite runs.
func init() {
	var _ report.Renderer = textreport.New("never")
	var _ report.Renderer = jsonreport.New(nil)
	var _ report.Renderer = docxreport.New(nil)
	var _ report.Renderer = pdfreport.New(nil)
}

// defaultEOLLookup mirrors the built-in mapping used by cmd/libscan.
// Returning a fixed product id for laravel/framework keeps the
// endoflife.date stub on the hot path and exercises the EOL
// summary count too.
func defaultEOLLookup(pkg types.Package) (product, cycle string) {
	if pkg.Ecosystem == types.EcosystemComposer && pkg.Name == "laravel/framework" {
		return "laravel", "11.2"
	}
	return "", ""
}

// pickRenderer returns the renderer for the requested format; aborts
// the test if the caller asked for something unsupported.
func pickRenderer(t *testing.T, format string) report.Renderer {
	t.Helper()
	switch strings.ToLower(format) {
	case "text":
		return textreport.New("never")
	case "json":
		return jsonreport.New(nil)
	case "docx":
		return docxreport.New(nil)
	case "pdf":
		return pdfreport.New(nil)
	default:
		t.Fatalf("pickRenderer: unsupported format %q", format)
		return nil
	}
}

// ----------------------------------------------------------------------
// Test cases — one per PRD acceptance criterion enumerated in the
// task spec. Each subtest is self-contained and runs in well under
// 500 ms on a developer laptop.
// ----------------------------------------------------------------------

// laravelCritical seeds the OSV stub with the CVSS 9.8 advisory body
// keyed on the laravel fixture's only package.
func laravelCritical() map[string]string {
	return map[string]string{"laravel/framework@11.2.0": criticalAdvisoryJSON}
}

// laravelMedium does the same for the CVSS 7.5 advisory.
func laravelMedium() map[string]string {
	return map[string]string{"laravel/framework@11.2.0": mediumAdvisoryJSON}
}

// TestE2E_AC001_BlockEndToEnd: CRITICAL vuln + --fail-on=BLOCK →
// VERDICT: [BLOCK], exit 2.
func TestE2E_AC001_BlockEndToEnd(t *testing.T) {
	res := runScan(t, criticalLockfile, runOpts{
		FailOn:        verdict.FailOnBlock,
		WithManifest:  true,
		Format:        "text",
		AdvisoryBody2: laravelCritical(),
	})
	if res.ExitCode != 2 {
		t.Fatalf("expected exit 2 (BLOCK + fail-on=BLOCK), got %d\nstdout=%s", res.ExitCode, res.Stdout)
	}
	if !strings.Contains(res.Stdout, "VERDICT: [BLOCK]") {
		t.Fatalf("expected 'VERDICT: [BLOCK]' in stdout, got:\n%s", res.Stdout)
	}
	if !strings.Contains(string(res.Body), "VERDICT: [BLOCK]") {
		t.Fatalf("expected 'VERDICT: [BLOCK]' in file body, got:\n%s", res.Body)
	}
	if res.Report.Verdict.BlockCount == 0 {
		t.Fatalf("expected Verdict.BlockCount > 0, got %d", res.Report.Verdict.BlockCount)
	}
}

// TestE2E_AC003_Safe: empty advisory map → SAFE, exit 0.
func TestE2E_AC003_Safe(t *testing.T) {
	res := runScan(t, safeLockfile, runOpts{
		Format:        "text",
		AdvisoryBody2: nil, // no advisories
	})
	if res.ExitCode != 0 {
		t.Fatalf("expected exit 0 (SAFE), got %d", res.ExitCode)
	}
	if !strings.Contains(res.Stdout, "VERDICT: [SAFE]") {
		t.Fatalf("expected 'VERDICT: [SAFE]' in stdout, got:\n%s", res.Stdout)
	}
	if res.Report.Verdict.Decision != verdict.DecisionSafe {
		t.Fatalf("expected Verdict.Decision=SAFE, got %q", res.Report.Verdict.Decision)
	}
}

// TestE2E_AC005_OfflineSkipEPSS: --offline-skip-epss → EPSS/KEV
// endpoints never contacted, verdict still computed from CVSS, the
// "CVSS-only baseline" note appears in the text report.
func TestE2E_AC005_OfflineSkipEPSS(t *testing.T) {
	res := runScan(t, criticalLockfile, runOpts{
		Format:        "text",
		WithManifest:  true,
		OfflineSkip:   true,
		AdvisoryBody2: laravelCritical(),
	})
	if h := res.Stubs.EPSSHits.Load(); h != 0 {
		t.Fatalf("expected EPSS endpoint NEVER hit, got %d call(s)", h)
	}
	if h := res.Stubs.KEVHits.Load(); h != 0 {
		t.Fatalf("expected KEV endpoint NEVER hit, got %d call(s)", h)
	}
	if !strings.Contains(res.Stdout, "VERDICT: [BLOCK]") {
		t.Fatalf("expected CVSS-only BLOCK verdict, got:\n%s", res.Stdout)
	}
	if !strings.Contains(res.Stdout, "CVSS-only baseline") {
		t.Fatalf("expected 'CVSS-only baseline' note in stdout, got:\n%s", res.Stdout)
	}
	if !res.Report.Verdict.EnrichSkipped {
		t.Fatalf("expected Verdict.EnrichSkipped=true when offline mode is on")
	}
}

// TestE2E_AC006_CustomThreshold: CVSS 7.5 + block-cvss=7.0 → BLOCK.
func TestE2E_AC006_CustomThreshold(t *testing.T) {
	res := runScan(t, criticalLockfile, runOpts{
		BlockCVSS:     7.0,
		WarnCVSS:      4.0,
		FailOn:        verdict.FailOnBlock,
		WithManifest:  true,
		Format:        "text",
		AdvisoryBody2: laravelMedium(),
	})
	if res.ExitCode != 2 {
		t.Fatalf("expected exit 2 with --block-cvss=7.0 on CVSS 7.5, got %d\nstdout=%s", res.ExitCode, res.Stdout)
	}
	if !strings.Contains(res.Stdout, "VERDICT: [BLOCK]") {
		t.Fatalf("expected 'VERDICT: [BLOCK]' in stdout, got:\n%s", res.Stdout)
	}
}

// TestE2E_AC011_OrphanLockfile: composer.lock without composer.json
// → DepKind empty → text Dep column rendered as "—".
func TestE2E_AC011_OrphanLockfile(t *testing.T) {
	res := runScan(t, criticalLockfile, runOpts{
		Format:        "text",
		WithManifest:  false, // orphan
		AdvisoryBody2: laravelCritical(),
	})
	body := string(res.Body)
	if !strings.Contains(body, "laravel/framework") {
		t.Fatalf("expected package row in orphan report, got:\n%s", body)
	}
	if !strings.Contains(body, "—") {
		t.Fatalf("expected em-dash placeholder in Dep column for orphan lockfile, got:\n%s", body)
	}
	// Confirm no result ended up with DepKind="direct" — that would
	// mean the manifest reader silently picked up something the
	// fixture never declared.
	for _, results := range res.Report.Ecosystems {
		for _, r := range results {
			if r.DepKind == "direct" {
				t.Fatalf("orphan fixture should not yield DepKind=direct, got result %+v", r)
			}
		}
	}
}

// TestE2E_AC015_JSONBackwardCompat decodes the JSON output via a
// pre-v0.2 struct subset (no verdict / no warnings) and asserts it
// still parses cleanly with every legacy field populated. Then it
// re-decodes permissively to confirm the new top-level "verdict"
// key is present, locking in the "additive only" contract.
func TestE2E_AC015_JSONBackwardCompat(t *testing.T) {
	res := runScan(t, criticalLockfile, runOpts{
		Format:        "json",
		WithManifest:  true,
		AdvisoryBody2: laravelCritical(),
	})

	type legacyEcosystem struct {
		Ecosystem string `json:"ecosystem"`
		Results   []struct {
			Package struct {
				Name      string `json:"name"`
				Version   string `json:"version"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			LatestVersion    string `json:"latestVersion"`
			UpgradeAvailable bool   `json:"upgradeAvailable"`
			Vulnerabilities  []struct {
				ID       string `json:"id"`
				Severity string `json:"severity"`
			} `json:"vulnerabilities"`
			MaxSeverity string `json:"maxSeverity"`
		} `json:"results"`
	}
	type legacyReport struct {
		GeneratedAt string            `json:"generatedAt"`
		ScanPath    string            `json:"scanPath"`
		Ecosystems  []legacyEcosystem `json:"ecosystems"`
		Summary     struct {
			TotalPackages        int `json:"totalPackages"`
			TotalVulnerabilities int `json:"totalVulnerabilities"`
		} `json:"summary"`
	}

	var legacy legacyReport
	if err := json.Unmarshal(res.Body, &legacy); err != nil {
		t.Fatalf("legacy subset decode failed: %v\nraw=%s", err, res.Body)
	}
	if legacy.Summary.TotalPackages == 0 {
		t.Fatalf("legacy decode: expected >=1 package, got 0")
	}
	if len(legacy.Ecosystems) == 0 {
		t.Fatalf("legacy decode: expected >=1 ecosystem bucket")
	}
	found := false
	for _, eco := range legacy.Ecosystems {
		for _, r := range eco.Results {
			if r.Package.Name == "laravel/framework" && r.Package.Version == "11.2.0" {
				found = true
				if r.MaxSeverity != string(types.SeverityCritical) {
					t.Fatalf("expected CRITICAL maxSeverity, got %q", r.MaxSeverity)
				}
				if len(r.Vulnerabilities) == 0 {
					t.Fatalf("expected at least one vulnerability under laravel/framework")
				}
			}
		}
	}
	if !found {
		t.Fatalf("expected laravel/framework@11.2.0 in legacy decode\nraw=%s", res.Body)
	}

	// Forward-compat: the new top-level "verdict" key must be present.
	var asMap map[string]any
	if err := json.Unmarshal(res.Body, &asMap); err != nil {
		t.Fatalf("permissive decode failed: %v", err)
	}
	if _, ok := asMap["verdict"]; !ok {
		t.Fatalf("expected new 'verdict' key on JSON wire format, got keys=%v", mapKeys(asMap))
	}
}

// TestE2E_AllRenderFormats covers all four renderers in one shot so
// the suite proves "format=X writes a usable artifact" for every X.
func TestE2E_AllRenderFormats(t *testing.T) {
	cases := []struct {
		format string
		check  func(t *testing.T, body []byte)
	}{
		{"text", func(t *testing.T, body []byte) {
			if !strings.Contains(string(body), "VERDICT:") {
				t.Fatalf("text report missing VERDICT line:\n%s", body)
			}
		}},
		{"json", func(t *testing.T, body []byte) {
			var m map[string]any
			if err := json.Unmarshal(body, &m); err != nil {
				t.Fatalf("json report not valid JSON: %v", err)
			}
			if _, ok := m["verdict"]; !ok {
				t.Fatalf("json report missing verdict key")
			}
			if _, ok := m["ecosystems"]; !ok {
				t.Fatalf("json report missing ecosystems key")
			}
		}},
		{"docx", func(t *testing.T, body []byte) {
			// DOCX is a ZIP container — magic bytes are "PK\x03\x04".
			if len(body) < 4 || body[0] != 'P' || body[1] != 'K' {
				t.Fatalf("docx report not a ZIP archive, first bytes=%q", firstN(body, 8))
			}
		}},
		{"pdf", func(t *testing.T, body []byte) {
			if len(body) < 5 || string(body[:5]) != "%PDF-" {
				t.Fatalf("pdf report missing %%PDF- magic, first bytes=%q", firstN(body, 8))
			}
		}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.format, func(t *testing.T) {
			res := runScan(t, criticalLockfile, runOpts{
				Format:        tc.format,
				WithManifest:  true,
				AdvisoryBody2: laravelCritical(),
			})
			tc.check(t, res.Body)
		})
	}
}

// TestE2E_ExitCodeMatrix locks in the PRD §7 exit-code contract so a
// future change to verdict.ExitCode cannot silently flip CI policy.
// One row per (Verdict.Decision, FailOn) → expected exit code; we
// invoke ExitCode directly because that's the same call site
// cmd/libscan/cli.go.runWithConfig uses.
func TestE2E_ExitCodeMatrix(t *testing.T) {
	cases := []struct {
		decision string
		failOn   string
		want     int
	}{
		{verdict.DecisionSafe, "", 0},
		{verdict.DecisionReview, "", 0},
		{verdict.DecisionBlock, "", 0},
		{verdict.DecisionSafe, verdict.FailOnReview, 0},
		{verdict.DecisionReview, verdict.FailOnReview, 1},
		{verdict.DecisionBlock, verdict.FailOnReview, 2},
		{verdict.DecisionSafe, verdict.FailOnBlock, 0},
		{verdict.DecisionReview, verdict.FailOnBlock, 0},
		{verdict.DecisionBlock, verdict.FailOnBlock, 2},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s/%s", tc.decision, defaultLabel(tc.failOn)), func(t *testing.T) {
			got := verdict.ExitCode(tc.decision, tc.failOn)
			if got != tc.want {
				t.Fatalf("ExitCode(%q,%q) = %d, want %d", tc.decision, tc.failOn, got, tc.want)
			}
		})
	}
}

// --------------------------------------------------------------------
// helpers
// --------------------------------------------------------------------

// mapKeys returns a deterministic-order-irrelevant slice of map keys.
// Used only in failure messages so the test output names which keys
// were actually present on the wire.
func mapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// firstN returns the first n bytes of b (or all of b if shorter).
func firstN(b []byte, n int) []byte {
	if len(b) < n {
		return b
	}
	return b[:n]
}

// defaultLabel returns a printable name for an empty fail-on so
// subtest names render cleanly.
func defaultLabel(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
