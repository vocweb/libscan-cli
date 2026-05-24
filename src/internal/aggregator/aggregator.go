// Package aggregator is the fourth pipeline stage in libscan-cli. It
// orchestrates the work between the scanner / parser stages (which
// produce a flat []types.Package) and the report stage (which consumes
// a fully-resolved types.ScanReport).
//
// The aggregator owns three concerns:
//
//  1. Discovery & parsing — given a *config.Config, it drives the
//     scanner to enumerate lock files and dispatches each one to the
//     parser whose Match() claims it. Parse errors are non-fatal: a
//     malformed lock file in a multi-repo monorepo must not abort the
//     whole scan (PRD AC-016).
//
//  2. Enrichment — given the parsed []types.Package, it fans out to
//     the CVE / Version / EOL sources concurrently:
//
//        * one batch CVE call (OSV.dev supports gather-all-at-once);
//        * per-package latest-version lookups via a worker pool sized
//          to cfg.Network.WorkerPoolSize;
//        * per-product EOL lookups, deduped across packages.
//
//     The three fan-outs run in parallel goroutines and are reduced
//     into per-package types.EnrichedResult records once all three
//     complete. The first non-nil error from any branch cancels the
//     remaining work and is returned (fail-fast per PRD AC-010).
//
//  3. Assembly — builds the final types.ScanReport: groups results by
//     ecosystem, populates Summary counts, and stamps GeneratedAt.
//
// The aggregator is the only stage that holds references to every
// source / parser concretion at runtime; everything is consumed via
// the interfaces defined in source/source.go and parser/parser.go so
// the unit tests can swap in in-memory fakes without touching the
// network.
package aggregator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/config"
	"github.com/vocweb/libscan-cli/src/internal/parser"
	"github.com/vocweb/libscan-cli/src/internal/remediation"
	"github.com/vocweb/libscan-cli/src/internal/scanner"
	"github.com/vocweb/libscan-cli/src/internal/severity"
	"github.com/vocweb/libscan-cli/src/internal/source"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// Walker is the function signature the aggregator uses to enumerate
// lock files. It mirrors scanner.Walk exactly so the production wiring
// is a no-op assignment; tests inject an in-memory implementation to
// avoid touching the filesystem.
type Walker func(cfg *config.Config) ([]scanner.LockFile, error)

// EOLLookup describes how to map a Package to an (endoflife.date
// product, cycle) pair. Returning an empty product instructs the
// aggregator to skip the EOL lookup for that package.
//
// Centralising this as a function field keeps the aggregator
// decoupled from the concrete source/endoflife package and lets tests
// exercise EOL plumbing with a deterministic mapping.
type EOLLookup func(pkg types.Package) (product, cycle string)

// Options configures a fresh Aggregator. Every field except Workers
// has a "do-nothing" zero value, so callers can leave whole concerns
// (e.g. EOL) unset and still get a working scan.
type Options struct {
	// Parsers are the lock-file parsers the aggregator dispatches to
	// during the discovery phase. Each lock file is offered to every
	// parser in order; the first whose Match() returns true wins.
	Parsers []parser.Parser

	// CVE is the vulnerability data source. When nil, every package's
	// Vulnerabilities slice is left empty (and MaxSeverity = UNKNOWN).
	CVE source.CVESource

	// Versions is the ordered list of registry sources consulted for
	// "latest stable" lookups. The first source whose Supports() returns
	// true for the package's ecosystem is used.
	Versions []source.VersionSource

	// EOL is the runtime / framework EOL source. May be nil.
	EOL source.EOLSource

	// EOLLookup decides which packages map onto an endoflife.date
	// product. May be nil — in that case EOL lookups are skipped
	// entirely (useful for unit tests that don't exercise EOL).
	EOLLookup EOLLookup

	// Walker enumerates lock files; defaults to scanner.Walk.
	Walker Walker

	// Workers caps the version-lookup goroutine fan-out. Values <= 0
	// fall back to a small default so a misconfigured caller still
	// makes progress.
	Workers int

	// Warnf, when non-nil, receives a single-line warning for each
	// non-fatal issue (parse failure, EOL lookup miss). Defaults to a
	// stderr writer. Tests inject a capturing function.
	Warnf func(format string, args ...any)
}

// Aggregator orchestrates the discovery -> enrichment -> assembly
// pipeline. It is safe to call Run concurrently from different
// goroutines provided the injected sources are themselves
// concurrency-safe (all production implementations are).
type Aggregator struct {
	parsers   []parser.Parser
	cve       source.CVESource
	versions  []source.VersionSource
	eol       source.EOLSource
	eolLookup EOLLookup
	walker    Walker
	workers   int
	warnf     func(format string, args ...any)
}

// defaultWorkers is the fallback worker-pool size when Options.Workers
// is non-positive. Matches blueprint §11.
const defaultWorkers = 8

// New constructs an Aggregator from opts. All sanitisation of optional
// fields lives here so the hot path doesn't need defensive checks.
func New(opts Options) *Aggregator {
	walker := opts.Walker
	if walker == nil {
		walker = scanner.Walk
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	warnf := opts.Warnf
	if warnf == nil {
		warnf = func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "aggregator: "+format+"\n", args...)
		}
	}
	return &Aggregator{
		parsers:   opts.Parsers,
		cve:       opts.CVE,
		versions:  opts.Versions,
		eol:       opts.EOL,
		eolLookup: opts.EOLLookup,
		walker:    walker,
		workers:   workers,
		warnf:     warnf,
	}
}

// Run executes the full pipeline: walk the configured tree, parse the
// discovered lock files, enrich the resulting packages, and assemble
// the final ScanReport.
//
// A zero-lockfile result is not an error — Run returns a ScanReport
// with empty Ecosystems and a zeroed Summary so the renderer layer can
// render a "no packages found" report without special-casing.
func (a *Aggregator) Run(ctx context.Context, cfg *config.Config) (types.ScanReport, error) {
	report := types.ScanReport{
		GeneratedAt: time.Now().UTC(),
		Ecosystems:  map[types.Ecosystem][]types.EnrichedResult{},
		Summary: types.Summary{
			BySeverity: map[types.Severity]int{},
		},
	}
	if cfg == nil {
		return report, errors.New("aggregator: nil config")
	}
	report.ScanPath = cfg.Scan.Path

	if err := ctx.Err(); err != nil {
		return report, err
	}

	lockFiles, err := a.walker(cfg)
	if err != nil {
		return report, fmt.Errorf("aggregator: walk: %w", err)
	}

	pkgs := a.parseAll(ctx, lockFiles)
	if err := ctx.Err(); err != nil {
		return report, err
	}

	pkgs = dedupPackages(pkgs)

	results, err := a.Enrich(ctx, pkgs)
	if err != nil {
		return report, err
	}

	assemble(&report, results)
	return report, nil
}

// parseAll dispatches each lock file to the first matching parser.
// Per AC-016, parser errors are warned and skipped — a single broken
// lock file must not abort the run.
func (a *Aggregator) parseAll(ctx context.Context, lockFiles []scanner.LockFile) []types.Package {
	out := make([]types.Package, 0, len(lockFiles)*16)
	for _, lf := range lockFiles {
		if ctx.Err() != nil {
			return out
		}
		p := a.parserFor(lf.Basename)
		if p == nil {
			a.warnf("no parser for %s", lf.Path)
			continue
		}
		parsed, err := p.Parse(lf.Path)
		if err != nil {
			a.warnf("parse %s: %v", lf.Path, err)
			continue
		}
		out = append(out, parsed...)
	}
	return out
}

// parserFor returns the first registered parser that claims basename.
func (a *Aggregator) parserFor(basename string) parser.Parser {
	for _, p := range a.parsers {
		if p.Match(basename) {
			return p
		}
	}
	return nil
}

// Enrich is the public entry-point for the enrichment phase. It
// performs the three concurrent fan-outs (CVE / Versions / EOL),
// merges them per-package, and returns the EnrichedResult slice in
// the same order as pkgs.
//
// Errors propagate fail-fast: the first non-nil error from any branch
// cancels the others (via a derived context) and is returned. Source
// 404s — those that the source layer surfaces as "no data" rather
// than a transport error — translate to empty vulns / "N/A" version /
// nil EOL on the affected package without aborting the run.
func (a *Aggregator) Enrich(ctx context.Context, pkgs []types.Package) ([]types.EnrichedResult, error) {
	if len(pkgs) == 0 {
		return []types.EnrichedResult{}, nil
	}

	branchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		vulnLists [][]types.Vulnerability
		latest    []string
		eols      []*types.EOLStatus

		wg      sync.WaitGroup
		errMu   sync.Mutex
		firstE  error
		setErr  = func(e error) {
			if e == nil {
				return
			}
			errMu.Lock()
			if firstE == nil {
				firstE = e
				cancel()
			}
			errMu.Unlock()
		}
	)

	// Branch 1: CVE batch lookup.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if a.cve == nil {
			vulnLists = emptyVulnGrid(len(pkgs))
			return
		}
		v, err := a.cve.QueryBatch(branchCtx, pkgs)
		if err != nil {
			setErr(fmt.Errorf("aggregator: cve: %w", err))
			return
		}
		if len(v) != len(pkgs) {
			// Defensive: pad / truncate so downstream indexing is
			// always safe. A misbehaving source should not panic.
			fixed := make([][]types.Vulnerability, len(pkgs))
			for i := range fixed {
				if i < len(v) && v[i] != nil {
					fixed[i] = v[i]
				} else {
					fixed[i] = []types.Vulnerability{}
				}
			}
			v = fixed
		}
		vulnLists = v
	}()

	// Branch 2: per-package latest-version worker pool.
	wg.Add(1)
	go func() {
		defer wg.Done()
		latest = a.runVersionPool(branchCtx, pkgs, setErr)
	}()

	// Branch 3: per-product EOL lookups.
	wg.Add(1)
	go func() {
		defer wg.Done()
		eols = a.runEOL(branchCtx, pkgs, setErr)
	}()

	wg.Wait()

	if firstE != nil {
		return nil, firstE
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	out := make([]types.EnrichedResult, len(pkgs))
	for i, p := range pkgs {
		vs := vulnLists[i]
		if vs == nil {
			vs = []types.Vulnerability{}
		}
		maxSev := types.SeverityUnknown
		for _, v := range vs {
			maxSev = severity.Max(maxSev, v.Severity)
		}
		lv := latest[i]
		if lv == "" {
			lv = "N/A"
		}
		out[i] = types.EnrichedResult{
			Package:          p,
			LatestVersion:    lv,
			UpgradeAvailable: lv != "N/A" && lv != "" && lv != p.Version && remediation.SuggestFix(p.Version, syntheticFix(lv)) != "",
			EOL:              eols[i],
			Vulnerabilities:  vs,
			MaxSeverity:      maxSev,
			SuggestedFix:     remediation.SuggestFix(p.Version, vs),
		}
	}
	return out, nil
}

// syntheticFix wraps a "latest version" into a single Vulnerability so
// we can reuse remediation.SuggestFix for the "is upgrade available?"
// semver comparison without re-implementing it here. The vulnerability
// is never surfaced — only the boolean result matters.
func syntheticFix(latest string) []types.Vulnerability {
	if latest == "" {
		return nil
	}
	return []types.Vulnerability{{FixedIn: latest}}
}

// runVersionPool dispatches every package through the configured
// VersionSources via a worker pool sized to a.workers. The returned
// slice has the same length and ordering as pkgs; entries default to
// "N/A" when no source supports the package's ecosystem.
func (a *Aggregator) runVersionPool(ctx context.Context, pkgs []types.Package, setErr func(error)) []string {
	out := make([]string, len(pkgs))
	for i := range out {
		out[i] = "N/A"
	}
	if len(a.versions) == 0 {
		return out
	}

	workers := a.workers
	if workers > len(pkgs) {
		workers = len(pkgs)
	}
	if workers <= 0 {
		workers = 1
	}

	jobs := make(chan int)
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				pkg := pkgs[i]
				src := a.versionSourceFor(pkg.Ecosystem)
				if src == nil {
					continue
				}
				v, err := src.Latest(ctx, pkg)
				if err != nil {
					// Context cancellation propagates as a single
					// failure — don't overwrite the original error.
					if errors.Is(err, context.Canceled) {
						return
					}
					setErr(fmt.Errorf("aggregator: latest %s/%s: %w", pkg.Ecosystem, pkg.Name, err))
					return
				}
				if v == "" {
					v = "N/A"
				}
				out[i] = v
			}
		}()
	}
	for i := range pkgs {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return out
		case jobs <- i:
		}
	}
	close(jobs)
	wg.Wait()
	return out
}

// versionSourceFor returns the first VersionSource whose Supports()
// returns true for eco, or nil if none matches.
func (a *Aggregator) versionSourceFor(eco types.Ecosystem) source.VersionSource {
	for _, vs := range a.versions {
		if vs.Supports(eco) {
			return vs
		}
	}
	return nil
}

// runEOL maps every package to its (product, cycle) via a.eolLookup,
// performs a single EOL call per unique product+cycle, and returns a
// per-package slice indexed identically to pkgs.
func (a *Aggregator) runEOL(ctx context.Context, pkgs []types.Package, setErr func(error)) []*types.EOLStatus {
	out := make([]*types.EOLStatus, len(pkgs))
	if a.eol == nil || a.eolLookup == nil {
		return out
	}

	// Collect unique (product, cycle) pairs.
	type key struct{ product, cycle string }
	keys := make(map[key][]int)
	for i, p := range pkgs {
		product, cycle := a.eolLookup(p)
		product = strings.TrimSpace(product)
		cycle = strings.TrimSpace(cycle)
		if product == "" || cycle == "" {
			continue
		}
		k := key{product, cycle}
		keys[k] = append(keys[k], i)
	}
	if len(keys) == 0 {
		return out
	}

	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	// Cap concurrency at workers; EOL is one HTTP call per key.
	sem := make(chan struct{}, a.workers)
	for k, idxs := range keys {
		if ctx.Err() != nil {
			break
		}
		k := k
		idxs := idxs
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			status, err := a.eol.EOL(ctx, k.product, k.cycle)
			if err != nil {
				if errors.Is(err, context.Canceled) {
					return
				}
				setErr(fmt.Errorf("aggregator: eol %s/%s: %w", k.product, k.cycle, err))
				return
			}
			if status == nil {
				return
			}
			mu.Lock()
			for _, i := range idxs {
				// Copy the pointer's payload so different packages
				// don't share a mutable EOLStatus instance.
				s := *status
				out[i] = &s
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// emptyVulnGrid returns a non-nil slice of n empty Vulnerability
// slices. Used when no CVE source is configured.
func emptyVulnGrid(n int) [][]types.Vulnerability {
	out := make([][]types.Vulnerability, n)
	for i := range out {
		out[i] = []types.Vulnerability{}
	}
	return out
}

// dedupPackages removes duplicate (ecosystem, name, version) tuples
// from pkgs while preserving the first occurrence order. The lock file
// path of the first occurrence wins; subsequent paths are dropped to
// keep the report deterministic.
func dedupPackages(pkgs []types.Package) []types.Package {
	type key struct {
		eco           types.Ecosystem
		name, version string
	}
	seen := make(map[key]struct{}, len(pkgs))
	out := make([]types.Package, 0, len(pkgs))
	for _, p := range pkgs {
		k := key{p.Ecosystem, p.Name, p.Version}
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, p)
	}
	return out
}

// assemble fills report.Ecosystems and report.Summary from results.
// Results are appended in their pre-existing order; ecosystem-internal
// sorting is the renderer's responsibility (it owns the human display
// policy).
func assemble(report *types.ScanReport, results []types.EnrichedResult) {
	eolProducts := map[string]struct{}{}
	for _, r := range results {
		report.Ecosystems[r.Package.Ecosystem] = append(report.Ecosystems[r.Package.Ecosystem], r)

		report.Summary.TotalPackages++
		report.Summary.TotalVulnerabilities += len(r.Vulnerabilities)
		report.Summary.BySeverity[r.MaxSeverity]++
		if r.UpgradeAvailable {
			report.Summary.UpgradesAvailable++
		}
		if r.EOL != nil && r.EOL.EOL {
			eolProducts[r.EOL.Product] = struct{}{}
		}
	}
	report.Summary.EOLRuntimes = len(eolProducts)

	// Guarantee every defined severity bucket has an entry so JSON
	// consumers don't have to nil-check missing keys.
	for _, s := range []types.Severity{
		types.SeverityCritical,
		types.SeverityHigh,
		types.SeverityMedium,
		types.SeverityLow,
		types.SeverityUnknown,
	} {
		if _, ok := report.Summary.BySeverity[s]; !ok {
			report.Summary.BySeverity[s] = 0
		}
	}
}
