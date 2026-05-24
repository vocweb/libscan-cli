// aggregator_test.go covers the unit-level invariants of the
// aggregator package: per-package enrichment correctness, worker pool
// sizing, fail-fast error propagation, parser dispatch, dedup, and
// summary assembly. All tests use in-memory fakes — there is no
// httptest server here; the source-level integration is exercised in
// the source/* packages.
package aggregator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/config"
	"github.com/vocweb/libscan-cli/src/internal/parser"
	"github.com/vocweb/libscan-cli/src/internal/scanner"
	"github.com/vocweb/libscan-cli/src/internal/source"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// --- Fakes ---------------------------------------------------------------

type fakeCVE struct {
	// vulns maps "name@version" to a vulnerability list.
	vulns map[string][]types.Vulnerability
	err   error
	delay time.Duration
	calls atomic.Int32
}

func (f *fakeCVE) QueryBatch(ctx context.Context, pkgs []types.Package) ([][]types.Vulnerability, error) {
	f.calls.Add(1)
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if f.err != nil {
		return nil, f.err
	}
	out := make([][]types.Vulnerability, len(pkgs))
	for i, p := range pkgs {
		key := p.Name + "@" + p.Version
		if v, ok := f.vulns[key]; ok {
			out[i] = v
		} else {
			out[i] = []types.Vulnerability{}
		}
	}
	return out, nil
}

type fakeVersion struct {
	eco      types.Ecosystem
	latest   map[string]string
	err      error
	delay    time.Duration
	inFlight atomic.Int32
	maxSeen  atomic.Int32
	calls    atomic.Int32
}

func (f *fakeVersion) Supports(eco types.Ecosystem) bool { return eco == f.eco }

func (f *fakeVersion) Latest(ctx context.Context, pkg types.Package) (string, error) {
	f.calls.Add(1)
	cur := f.inFlight.Add(1)
	defer f.inFlight.Add(-1)
	for {
		m := f.maxSeen.Load()
		if cur <= m || f.maxSeen.CompareAndSwap(m, cur) {
			break
		}
	}
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if f.err != nil {
		return "", f.err
	}
	if v, ok := f.latest[pkg.Name]; ok {
		return v, nil
	}
	return "N/A", nil
}

type fakeEOL struct {
	// status keyed by "product@cycle".
	status map[string]*types.EOLStatus
	err    error
	calls  atomic.Int32
}

func (f *fakeEOL) EOL(ctx context.Context, product, cycle string) (*types.EOLStatus, error) {
	f.calls.Add(1)
	if f.err != nil {
		return nil, f.err
	}
	if s, ok := f.status[product+"@"+cycle]; ok {
		// Return a fresh copy so callers don't share state.
		cp := *s
		return &cp, nil
	}
	return nil, nil
}

// --- Helpers -------------------------------------------------------------

func pkg(name, ver string, eco types.Ecosystem) types.Package {
	return types.Package{Name: name, Version: ver, Ecosystem: eco, LockFile: "test.lock"}
}

func mustCfg(t *testing.T, dir string) *config.Config {
	t.Helper()
	scanPath := t.TempDir()
	tmp := filepath.Join(scanPath, "libscan.ini")
	if dir != "" {
		scanPath = dir
	}
	_ = tmp
	cfg := &config.Config{
		Scan:    config.ScanConfig{Path: scanPath},
		Network: config.NetworkConfig{WorkerPoolSize: 4, TimeoutSeconds: 30},
		Output:  config.OutputConfig{Format: "json", Color: "never"},
	}
	return cfg
}

// --- Tests: Enrich -------------------------------------------------------

func TestEnrich_HappyPath_VulnsAndSeverityAndFix(t *testing.T) {
	t.Parallel()
	pkgs := []types.Package{
		pkg("a", "1.0.0", types.EcosystemNPM),
		pkg("b", "2.0.0", types.EcosystemNPM),
		pkg("c", "3.0.0", types.EcosystemNPM),
	}
	cve := &fakeCVE{vulns: map[string][]types.Vulnerability{
		"a@1.0.0": {
			{ID: "CVE-1", Severity: types.SeverityMedium, CVSSScore: 5, FixedIn: "1.2.0"},
			{ID: "CVE-2", Severity: types.SeverityCritical, CVSSScore: 9.5, FixedIn: "1.5.0"},
		},
		"b@2.0.0": {
			{ID: "CVE-3", Severity: types.SeverityHigh, CVSSScore: 7.5, FixedIn: "2.1.0"},
		},
	}}
	vsrc := &fakeVersion{eco: types.EcosystemNPM, latest: map[string]string{
		"a": "1.5.0", "b": "2.2.0", "c": "3.0.0",
	}}

	agg := New(Options{
		CVE:      cve,
		Versions: []source.VersionSource{vsrc},
		Workers:  3,
	})

	results, err := agg.Enrich(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("len(results)=%d want 3", len(results))
	}

	// a: max severity CRITICAL, suggested fix = max(1.2.0, 1.5.0) = 1.5.0
	if got, want := results[0].MaxSeverity, types.SeverityCritical; got != want {
		t.Errorf("a.MaxSeverity=%s want %s", got, want)
	}
	if got, want := results[0].SuggestedFix, "1.5.0"; got != want {
		t.Errorf("a.SuggestedFix=%s want %s", got, want)
	}
	if got, want := results[0].LatestVersion, "1.5.0"; got != want {
		t.Errorf("a.LatestVersion=%s want %s", got, want)
	}
	if !results[0].UpgradeAvailable {
		t.Errorf("a.UpgradeAvailable=false want true")
	}

	// b: HIGH, fix 2.1.0
	if got, want := results[1].MaxSeverity, types.SeverityHigh; got != want {
		t.Errorf("b.MaxSeverity=%s want %s", got, want)
	}
	if got, want := results[1].SuggestedFix, "2.1.0"; got != want {
		t.Errorf("b.SuggestedFix=%s want %s", got, want)
	}

	// c: no vulns, no upgrade
	if got, want := results[2].MaxSeverity, types.SeverityUnknown; got != want {
		t.Errorf("c.MaxSeverity=%s want %s", got, want)
	}
	if results[2].UpgradeAvailable {
		t.Errorf("c.UpgradeAvailable=true want false (latest==current)")
	}
	if len(results[2].Vulnerabilities) != 0 {
		t.Errorf("c.Vulnerabilities=%v want empty", results[2].Vulnerabilities)
	}
}

func TestEnrich_FailFast_OnCVEError(t *testing.T) {
	t.Parallel()
	pkgs := make([]types.Package, 50)
	for i := range pkgs {
		pkgs[i] = pkg(fmt.Sprintf("p%d", i), "1.0.0", types.EcosystemNPM)
	}
	cve := &fakeCVE{err: errors.New("boom")}
	// Version source with a long delay so we'd time out if we waited for it.
	vsrc := &fakeVersion{eco: types.EcosystemNPM, delay: 5 * time.Second}
	agg := New(Options{CVE: cve, Versions: []source.VersionSource{vsrc}, Workers: 2})

	deadline := time.Now().Add(1 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()

	start := time.Now()
	_, err := agg.Enrich(ctx, pkgs)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected error from Enrich")
	}
	if elapsed > 900*time.Millisecond {
		t.Fatalf("Enrich did not fail-fast: took %v", elapsed)
	}
}

func TestEnrich_WorkerPoolSizeRespected(t *testing.T) {
	t.Parallel()
	pkgs := make([]types.Package, 30)
	for i := range pkgs {
		pkgs[i] = pkg(fmt.Sprintf("p%d", i), "1.0.0", types.EcosystemNPM)
	}
	cve := &fakeCVE{}
	vsrc := &fakeVersion{eco: types.EcosystemNPM, delay: 25 * time.Millisecond}
	agg := New(Options{CVE: cve, Versions: []source.VersionSource{vsrc}, Workers: 4})

	_, err := agg.Enrich(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	if got := vsrc.maxSeen.Load(); got > 4 {
		t.Errorf("max concurrent version calls = %d want <= 4", got)
	}
	if got := vsrc.calls.Load(); got != 30 {
		t.Errorf("version calls = %d want 30", got)
	}
}

func TestEnrich_EmptyPackages(t *testing.T) {
	t.Parallel()
	agg := New(Options{})
	res, err := agg.Enrich(context.Background(), nil)
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	if len(res) != 0 {
		t.Errorf("len(res)=%d want 0", len(res))
	}
}

func TestEnrich_NoCVESource_VulnsEmpty(t *testing.T) {
	t.Parallel()
	pkgs := []types.Package{pkg("a", "1", types.EcosystemNPM)}
	agg := New(Options{})
	res, err := agg.Enrich(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	if len(res[0].Vulnerabilities) != 0 {
		t.Errorf("vulns=%v want empty", res[0].Vulnerabilities)
	}
	if res[0].LatestVersion != "N/A" {
		t.Errorf("latest=%q want N/A", res[0].LatestVersion)
	}
	if res[0].MaxSeverity != types.SeverityUnknown {
		t.Errorf("MaxSeverity=%s want UNKNOWN", res[0].MaxSeverity)
	}
}

func TestEnrich_EOLLookup_DedupedPerProduct(t *testing.T) {
	t.Parallel()
	pkgs := []types.Package{
		pkg("next", "13.4.0", types.EcosystemNPM),
		pkg("next", "13.4.1", types.EcosystemNPM),
		pkg("react", "18.0.0", types.EcosystemNPM),
	}
	cve := &fakeCVE{}
	eol := &fakeEOL{status: map[string]*types.EOLStatus{
		"nextjs@13": {Product: "nextjs", Cycle: "13", EOL: true, EOLDate: "2024-01-01"},
	}}
	lookup := func(p types.Package) (string, string) {
		switch p.Name {
		case "next":
			return "nextjs", "13"
		case "react":
			return "react", "18"
		}
		return "", ""
	}
	agg := New(Options{CVE: cve, EOL: eol, EOLLookup: lookup})
	res, err := agg.Enrich(context.Background(), pkgs)
	if err != nil {
		t.Fatalf("Enrich: %v", err)
	}
	if eol.calls.Load() != 2 {
		t.Errorf("eol calls=%d want 2 (one per unique product+cycle)", eol.calls.Load())
	}
	if res[0].EOL == nil || !res[0].EOL.EOL {
		t.Errorf("next[0].EOL = %+v want EOL=true", res[0].EOL)
	}
	if res[1].EOL == nil || !res[1].EOL.EOL {
		t.Errorf("next[1].EOL = %+v want EOL=true", res[1].EOL)
	}
	if res[2].EOL != nil {
		t.Errorf("react.EOL = %+v want nil (no data)", res[2].EOL)
	}
}

func TestEnrich_CtxCanceled(t *testing.T) {
	t.Parallel()
	pkgs := []types.Package{pkg("a", "1", types.EcosystemNPM)}
	cve := &fakeCVE{delay: 200 * time.Millisecond}
	agg := New(Options{CVE: cve})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := agg.Enrich(ctx, pkgs)
	if err == nil {
		t.Fatalf("want error on canceled ctx")
	}
}

// --- Tests: Run (full pipeline) ------------------------------------------

// fakeParser is a parser that returns a fixed package list for any file.
type fakeParser struct {
	basename string
	eco      types.Ecosystem
	pkgs     []types.Package
	err      error
}

func (f *fakeParser) Match(name string) bool       { return filepath.Base(name) == f.basename }
func (f *fakeParser) Ecosystem() types.Ecosystem   { return f.eco }
func (f *fakeParser) Parse(path string) ([]types.Package, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := make([]types.Package, len(f.pkgs))
	copy(out, f.pkgs)
	for i := range out {
		out[i].LockFile = path
	}
	return out, nil
}

func TestRun_NoLockFiles_ReturnsEmptyReport(t *testing.T) {
	t.Parallel()
	cfg := mustCfg(t, "")
	agg := New(Options{
		Walker: func(*config.Config) ([]scanner.LockFile, error) {
			return []scanner.LockFile{}, nil
		},
	})
	report, err := agg.Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if report.Summary.TotalPackages != 0 {
		t.Errorf("TotalPackages=%d want 0", report.Summary.TotalPackages)
	}
	if len(report.Ecosystems) != 0 {
		t.Errorf("Ecosystems=%v want empty", report.Ecosystems)
	}
	// BySeverity bucket should still be populated (zeros for each).
	if _, ok := report.Summary.BySeverity[types.SeverityCritical]; !ok {
		t.Errorf("BySeverity not initialised")
	}
}

func TestRun_ParserErrorSkipped(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	good := filepath.Join(tmp, "package-lock.json")
	bad := filepath.Join(tmp, "composer.lock")
	if err := os.WriteFile(good, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := mustCfg(t, tmp)
	pNPM := &fakeParser{basename: "package-lock.json", eco: types.EcosystemNPM, pkgs: []types.Package{pkg("a", "1.0.0", types.EcosystemNPM)}}
	pBad := &fakeParser{basename: "composer.lock", eco: types.EcosystemComposer, err: errors.New("malformed")}

	warns := []string{}
	var warnMu sync.Mutex
	agg := New(Options{
		Parsers: []parser.Parser{pNPM, pBad},
		Walker: func(*config.Config) ([]scanner.LockFile, error) {
			return []scanner.LockFile{
				{Path: good, Basename: "package-lock.json", Ecosystem: types.EcosystemNPM},
				{Path: bad, Basename: "composer.lock", Ecosystem: types.EcosystemComposer},
			}, nil
		},
		CVE: &fakeCVE{},
		Warnf: func(f string, a ...any) {
			warnMu.Lock()
			warns = append(warns, fmt.Sprintf(f, a...))
			warnMu.Unlock()
		},
	})
	report, err := agg.Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if report.Summary.TotalPackages != 1 {
		t.Fatalf("TotalPackages=%d want 1 (bad lockfile skipped)", report.Summary.TotalPackages)
	}
	warnMu.Lock()
	defer warnMu.Unlock()
	if len(warns) == 0 {
		t.Errorf("expected a warning for the bad parser")
	}
}

func TestRun_DedupPackages(t *testing.T) {
	t.Parallel()
	cfg := mustCfg(t, "")
	dup := []types.Package{
		pkg("a", "1", types.EcosystemNPM),
		pkg("a", "1", types.EcosystemNPM),
		pkg("a", "2", types.EcosystemNPM),
	}
	p := &fakeParser{basename: "package-lock.json", eco: types.EcosystemNPM, pkgs: dup}
	agg := New(Options{
		Parsers: []parser.Parser{p},
		Walker: func(*config.Config) ([]scanner.LockFile, error) {
			return []scanner.LockFile{{Path: "x/package-lock.json", Basename: "package-lock.json", Ecosystem: types.EcosystemNPM}}, nil
		},
		CVE: &fakeCVE{},
	})
	report, err := agg.Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if report.Summary.TotalPackages != 2 {
		t.Errorf("TotalPackages=%d want 2 (dedup)", report.Summary.TotalPackages)
	}
}

func TestRun_SummaryCountsBySeverity(t *testing.T) {
	t.Parallel()
	cfg := mustCfg(t, "")
	pkgs := []types.Package{
		pkg("a", "1.0.0", types.EcosystemNPM),
		pkg("b", "1.0.0", types.EcosystemNPM),
		pkg("c", "1.0.0", types.EcosystemNPM),
		pkg("d", "1.0.0", types.EcosystemNPM),
	}
	cve := &fakeCVE{vulns: map[string][]types.Vulnerability{
		"a@1.0.0": {{ID: "1", Severity: types.SeverityCritical, CVSSScore: 9.5}},
		"b@1.0.0": {{ID: "2", Severity: types.SeverityHigh, CVSSScore: 7.5}},
		"c@1.0.0": {{ID: "3", Severity: types.SeverityMedium, CVSSScore: 5}},
	}}
	parser0 := &fakeParser{basename: "package-lock.json", eco: types.EcosystemNPM, pkgs: pkgs}
	agg := New(Options{
		Parsers: []parser.Parser{parser0},
		Walker: func(*config.Config) ([]scanner.LockFile, error) {
			return []scanner.LockFile{{Path: "p/package-lock.json", Basename: "package-lock.json", Ecosystem: types.EcosystemNPM}}, nil
		},
		CVE: cve,
	})
	r, err := agg.Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	wants := map[types.Severity]int{
		types.SeverityCritical: 1,
		types.SeverityHigh:     1,
		types.SeverityMedium:   1,
		types.SeverityLow:      0,
		types.SeverityUnknown:  1, // package d has no vulns
	}
	for sev, want := range wants {
		if got := r.Summary.BySeverity[sev]; got != want {
			t.Errorf("BySeverity[%s]=%d want %d", sev, got, want)
		}
	}
	if r.Summary.TotalVulnerabilities != 3 {
		t.Errorf("TotalVulnerabilities=%d want 3", r.Summary.TotalVulnerabilities)
	}
	if r.Summary.TotalPackages != 4 {
		t.Errorf("TotalPackages=%d want 4", r.Summary.TotalPackages)
	}
}

func TestRun_NilConfig(t *testing.T) {
	t.Parallel()
	agg := New(Options{})
	_, err := agg.Run(context.Background(), nil)
	if err == nil {
		t.Fatalf("want error on nil config")
	}
}
