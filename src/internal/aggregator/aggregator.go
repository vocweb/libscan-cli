// Package aggregator is the fourth pipeline stage in libscan-cli. It
// orchestrates the work between the scanner / parser stages (which
// produce a flat []types.Package) and the report stage (which consumes
// a fully-resolved types.ScanReport).
//
// The aggregator owns four concerns:
//
//  1. Discovery & parsing — given a *config.Config, it drives the
//     scanner to enumerate lock files and dispatches each one to the
//     parser whose Match() claims it. Parse errors are non-fatal: a
//     malformed lock file in a multi-repo monorepo must not abort the
//     whole scan (PRD AC-016). During the same wave, an optional
//     manifest.Reader is consulted per-lockfile to capture direct-
//     dependency declarations.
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
//     In parallel with the CVE/Version/EOL wave, the aggregator also
//     refreshes the KEV catalog (best-effort) so that decoration is
//     ready by the time CVE results arrive.
//
//  3. Decoration — once CVE results are in, the aggregator performs a
//     second wave: one batched EPSS.Scores() call across every CVE ID,
//     per-vulnerability EPSS/KEV flag stamping, and per-result
//     RiskScore / DepKind / UpgradeRiskClass computation. Failures in
//     this wave are downgraded to warnings when BestEffort=true.
//
//  4. Assembly — sorts results by risk, computes a single Verdict, and
//     builds the final types.ScanReport: groups results by ecosystem,
//     populates Summary counts, stamps GeneratedAt, and copies
//     accumulated Warnings.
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

	"github.com/vocweb/libscan-cli/src/internal/analyze/manifest"
	"github.com/vocweb/libscan-cli/src/internal/analyze/risk"
	"github.com/vocweb/libscan-cli/src/internal/analyze/semver"
	"github.com/vocweb/libscan-cli/src/internal/analyze/verdict"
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

	// EPSS is the exploit-prediction score source. When nil, every
	// vulnerability's EPSSScore is left at zero (and RiskScore uses
	// the risk.MinEPSS floor).
	EPSS source.EPSSSource

	// KEV is the CISA Known Exploited Vulnerabilities catalog. When
	// nil, every vulnerability's KEVListed flag is left false.
	KEV source.KEVSource

	// ManifestRead reads a sibling manifest (package.json /
	// composer.json) per lockfile to classify direct vs transitive
	// dependencies. When nil, every result's DepKind is left empty.
	ManifestRead manifest.Reader

	// Thresholds drive the verdict computation (BlockCVSS, WarnCVSS,
	// FailOn). The zero value yields a "always SAFE" verdict, which
	// is the correct fallback for callers that do not opt into the
	// actionability feature.
	Thresholds verdict.Thresholds

	// BestEffort, when true, downgrades EPSS / KEV / manifest failures
	// to warnings (recorded in ScanReport.Warnings) instead of
	// aborting the run. CVE / Version / EOL failures remain fatal
	// regardless to preserve PRD AC-010.
	BestEffort bool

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

	// Now, when non-nil, returns the UTC clock the aggregator stamps on
	// ScanReport.GeneratedAt and feeds into EOLStatus.Urgency at
	// assemble time. Defaults to time.Now().UTC(). E2E tests inject a
	// fixed clock so EOL urgency buckets stay deterministic across
	// machines and over real-time months.
	Now func() time.Time
}

// Aggregator orchestrates the discovery -> enrichment -> assembly
// pipeline. It is safe to call Run concurrently from different
// goroutines provided the injected sources are themselves
// concurrency-safe (all production implementations are).
type Aggregator struct {
	parsers      []parser.Parser
	cve          source.CVESource
	versions     []source.VersionSource
	eol          source.EOLSource
	eolLookup    EOLLookup
	epss         source.EPSSSource
	kev          source.KEVSource
	manifestRead manifest.Reader
	thresholds   verdict.Thresholds
	bestEffort   bool
	walker       Walker
	workers      int
	warnf        func(format string, args ...any)
	now          func() time.Time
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
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Aggregator{
		parsers:      opts.Parsers,
		cve:          opts.CVE,
		versions:     opts.Versions,
		eol:          opts.EOL,
		eolLookup:    opts.EOLLookup,
		epss:         opts.EPSS,
		kev:          opts.KEV,
		manifestRead: opts.ManifestRead,
		thresholds:   opts.Thresholds,
		bestEffort:   opts.BestEffort,
		walker:       walker,
		workers:      workers,
		warnf:        warnf,
		now:          now,
	}
}

// runState is the per-Run mutable scratchpad. Kept on the stack of
// Run so concurrent Run calls do not share enrichSkipped / warnings.
type runState struct {
	mu            sync.Mutex
	warnings      []string
	enrichSkipped bool
	directDeps    map[string]manifest.DirectDeps // lockfile path → declared deps (nil if missing/error)
	fatalErr      error                          // first manifest error captured when BestEffort=false
}

func (s *runState) setFatal(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	if s.fatalErr == nil {
		s.fatalErr = err
	}
	s.mu.Unlock()
}

func (s *runState) appendWarning(msg string) {
	s.mu.Lock()
	s.warnings = append(s.warnings, msg)
	s.mu.Unlock()
}

func (s *runState) markEnrichSkipped() {
	s.mu.Lock()
	s.enrichSkipped = true
	s.mu.Unlock()
}

// Run executes the full pipeline: walk the configured tree, parse the
// discovered lock files, enrich the resulting packages, decorate with
// EPSS/KEV/dep-kind, sort by risk, compute a verdict, and assemble the
// final ScanReport.
//
// A zero-lockfile result is not an error — Run returns a ScanReport
// with empty Ecosystems and a zeroed Summary so the renderer layer can
// render a "no packages found" report without special-casing.
func (a *Aggregator) Run(ctx context.Context, cfg *config.Config) (types.ScanReport, error) {
	report := types.ScanReport{
		GeneratedAt: a.now().UTC(),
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

	state := &runState{directDeps: map[string]manifest.DirectDeps{}}

	// Kick off KEV.Refresh in parallel with parse/manifest read so that
	// by the time CVE results land in Enrich, the KEV cache is hot.
	kevDone := make(chan struct{})
	go func() {
		defer close(kevDone)
		a.refreshKEV(ctx, state)
	}()

	// Parse all lockfiles + read sibling manifests in parallel.
	pkgs := a.parseAndManifest(ctx, lockFiles, state)
	if err := ctx.Err(); err != nil {
		<-kevDone
		return report, err
	}

	pkgs = dedupPackages(pkgs)

	// Wait for KEV refresh before decoration. Refresh itself bounded by
	// ctx so we don't hang on a cancelled run.
	<-kevDone

	// If the parse/manifest stage stashed a fatal manifest error (only
	// possible when BestEffort=false), propagate it now.
	if state.fatalErr != nil {
		return report, state.fatalErr
	}

	results, err := a.Enrich(ctx, pkgs)
	if err != nil {
		return report, err
	}

	// Decoration wave: EPSS batch + per-vuln/per-result stamping.
	if err := a.decorate(ctx, results, state); err != nil {
		return report, err
	}

	// Sort by RiskScore BEFORE grouping; ecosystem buckets inherit the
	// global order so renderers see deterministic top-of-list rows.
	risk.Sort(results)

	// Compute verdict against the (now-decorated) results.
	v := verdict.Compute(results, a.thresholds, state.enrichSkipped)
	report.Verdict = types.Verdict{
		Decision:      v.Decision,
		Reason:        v.Reason,
		BlockCount:    v.BlockCount,
		ReviewCount:   v.ReviewCount,
		SafeCount:     v.SafeCount,
		BlockCVSS:     a.thresholds.BlockCVSS,
		WarnCVSS:      a.thresholds.WarnCVSS,
		EnrichSkipped: v.EnrichSkipped,
	}

	assemble(&report, results, report.GeneratedAt, cfg.Report.EOLWarnMonths)

	// Copy accumulated warnings last so they survive assembly.
	state.mu.Lock()
	if len(state.warnings) > 0 {
		report.Warnings = append([]string(nil), state.warnings...)
	}
	state.mu.Unlock()

	return report, nil
}

// refreshKEV primes the KEV catalog cache. Failures are warning-level
// when BestEffort=true, fatal-as-warning-only otherwise (KEV failures
// never abort the run regardless of BestEffort because Listed()
// returns (false, nil) for unknowns — the worst case is missing flags,
// which is acceptable).
func (a *Aggregator) refreshKEV(ctx context.Context, state *runState) {
	if a.kev == nil {
		return
	}
	if _, _, err := a.kev.Refresh(ctx); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return
		}
		if !a.bestEffort {
			state.setFatal(fmt.Errorf("aggregator: kev refresh: %w", err))
			return
		}
		state.markEnrichSkipped()
		msg := fmt.Sprintf("KEV refresh failed (best-effort): %v", err)
		a.warnf("%s", msg)
		state.appendWarning(msg)
	}
}

// parseAndManifest dispatches each lock file to the first matching
// parser AND (if ManifestRead is configured) reads its sibling
// manifest. Both happen in a single goroutine pool so a monorepo with
// many lockfiles parallelises across cores.
//
// Per AC-016, parser errors are warned and skipped — a single broken
// lock file must not abort the run. Manifest read errors are likewise
// warning-level; the affected group simply gets DepKind="".
func (a *Aggregator) parseAndManifest(ctx context.Context, lockFiles []scanner.LockFile, state *runState) []types.Package {
	if len(lockFiles) == 0 {
		return nil
	}

	type job struct {
		lf  scanner.LockFile
		idx int
	}

	workers := a.workers
	if workers > len(lockFiles) {
		workers = len(lockFiles)
	}
	if workers <= 0 {
		workers = 1
	}

	jobs := make(chan job)
	results := make(chan result, len(lockFiles))
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					results <- result{idx: j.idx}
					continue
				}
				r := result{idx: j.idx, path: j.lf.Path}
				p := a.parserFor(j.lf.Basename)
				if p == nil {
					a.warnf("no parser for %s", j.lf.Path)
				} else {
					parsed, err := p.Parse(j.lf.Path)
					if err != nil {
						a.warnf("parse %s: %v", j.lf.Path, err)
					} else {
						r.pkgs = parsed
					}
				}
				if a.manifestRead != nil {
					deps, err := a.manifestRead.Read(j.lf.Path)
					if err != nil {
						if a.bestEffort {
							msg := fmt.Sprintf("manifest read %s: %v", j.lf.Path, err)
							a.warnf("%s", msg)
							state.appendWarning(msg)
							// Leave deps nil → DepKind="" for the group.
						} else {
							state.setFatal(fmt.Errorf("aggregator: manifest %s: %w", j.lf.Path, err))
						}
					} else if deps != nil {
						r.deps = deps
						r.hadDeps = true
					}
					// deps == nil && err == nil: orphan lockfile (no
					// sibling manifest). Not an error; leave deps nil.
				}
				results <- r
			}
		}()
	}
	for i, lf := range lockFiles {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			close(results)
			return drainPackages(results)
		case jobs <- job{lf: lf, idx: i}:
		}
	}
	close(jobs)
	wg.Wait()
	close(results)

	// Reassemble in stable lockFiles order so output is deterministic.
	ordered := make([]result, len(lockFiles))
	for r := range results {
		ordered[r.idx] = r
	}
	out := make([]types.Package, 0, len(lockFiles)*16)
	for _, r := range ordered {
		out = append(out, r.pkgs...)
		if r.hadDeps && r.path != "" {
			state.mu.Lock()
			state.directDeps[r.path] = r.deps
			state.mu.Unlock()
		}
	}
	return out
}

// drainPackages flushes the result channel after a context-cancel
// short-circuit. It preserves no ordering — the caller has already
// decided to bail.
func drainPackages(results chan result) []types.Package {
	out := []types.Package{}
	for r := range results {
		out = append(out, r.pkgs...)
	}
	return out
}

// result is hoisted to package scope so drainPackages can reference it.
type result struct {
	idx     int
	pkgs    []types.Package
	path    string
	deps    manifest.DirectDeps
	hadDeps bool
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

		wg     sync.WaitGroup
		errMu  sync.Mutex
		firstE error
		setErr = func(e error) {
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

// decorate runs the second enrichment wave: a single EPSS batch call
// followed by per-vulnerability EPSS/KEV stamping and per-result
// RiskScore / DepKind / UpgradeRiskClass computation.
//
// Failures in this wave never abort the run when BestEffort=true; they
// are logged as warnings and the affected fields keep their zero
// values. When BestEffort=false an EPSS error is recorded as a
// warning but the run still completes — fail-fast for CVE/Version/EOL
// is preserved upstream in Enrich; decoration is intentionally lenient
// because partial data is still useful (CVSS-only verdict).
//
// When BestEffort=false the first EPSS/KEV error is returned to the
// caller (Run) which surfaces it as a Run failure — matching the
// pre-actionability fail-fast contract for opt-in callers.
func (a *Aggregator) decorate(ctx context.Context, results []types.EnrichedResult, state *runState) error {
	// --- EPSS batch ---------------------------------------------------
	epssScores := map[string]float64{}
	if a.epss != nil {
		// Gather unique CVE IDs across all vulns.
		ids := gatherCVEIDs(results)
		if len(ids) > 0 && ctx.Err() == nil {
			scores, err := a.epss.Scores(ctx, ids)
			switch {
			case err == nil:
				epssScores = scores
			case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
				// Honour cancellation silently — the caller already
				// observed the cancel via ctx.
				return ctx.Err()
			default:
				if !a.bestEffort {
					return fmt.Errorf("aggregator: epss: %w", err)
				}
				state.markEnrichSkipped()
				msg := fmt.Sprintf("EPSS lookup failed (best-effort): %v", err)
				a.warnf("%s", msg)
				state.appendWarning(msg)
				// epssScores stays empty → per-vuln EPSSScore stays 0.
			}
		}
	} else {
		// EPSS disabled — flag enrichSkipped so the verdict banner can
		// note the CVSS-only baseline.
		state.markEnrichSkipped()
	}

	// --- KEV-disabled fast-path ---------------------------------------
	if a.kev == nil {
		state.markEnrichSkipped()
	}

	// --- Per-vuln decoration (EPSS, KEV) ------------------------------
	for ri := range results {
		r := &results[ri]
		for vi := range r.Vulnerabilities {
			v := &r.Vulnerabilities[vi]
			if s, ok := epssScores[v.ID]; ok {
				v.EPSSScore = s
			}
			if a.kev != nil && v.ID != "" {
				listed, err := a.kev.Listed(ctx, v.ID)
				if err != nil {
					if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
						return ctx.Err()
					}
					if !a.bestEffort {
						return fmt.Errorf("aggregator: kev %s: %w", v.ID, err)
					}
					// Per-CVE KEV miss → record once per run, keep going.
					state.markEnrichSkipped()
					a.warnf("KEV lookup %s: %v", v.ID, err)
					continue
				}
				v.KEVListed = listed
			}
		}
	}

	// --- Per-result decoration (DepKind, UpgradeRiskClass, RiskScore) -
	for ri := range results {
		r := &results[ri]

		// DepKind: orphan lockfile (no manifest read) → "".
		if a.manifestRead != nil {
			state.mu.Lock()
			deps, ok := state.directDeps[r.Package.LockFile]
			state.mu.Unlock()
			if ok {
				if deps[r.Package.Name] {
					r.DepKind = risk.DepKindDirect
				} else {
					r.DepKind = risk.DepKindTransitive
				}
			}
			// !ok → group is orphan; leave DepKind="".
		}

		// UpgradeRiskClass — only meaningful when there's a suggested fix.
		if r.SuggestedFix != "" {
			r.UpgradeRiskClass = string(semver.Classify(r.Package.Version, r.SuggestedFix))
		}

		// RiskScore = max across vulns.
		var maxScore float64
		for vi := range r.Vulnerabilities {
			s := risk.Score(r.Vulnerabilities[vi], r.Vulnerabilities[vi].KEVListed, r.DepKind)
			if s > maxScore {
				maxScore = s
			}
		}
		r.RiskScore = maxScore
	}
	return nil
}

// gatherCVEIDs returns the distinct, non-empty CVE IDs referenced by
// any vulnerability in results, in stable first-seen order so the EPSS
// query is deterministic across runs.
func gatherCVEIDs(results []types.EnrichedResult) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, 16)
	for ri := range results {
		for vi := range results[ri].Vulnerabilities {
			id := strings.TrimSpace(results[ri].Vulnerabilities[vi].ID)
			if id == "" {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out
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
// Results are appended in their pre-existing (risk-sorted) order;
// downstream renderers may apply their own per-section policy on top.
//
// now and warnMonths drive the 4-bucket EOL urgency breakdown
// (EOLExpired / EOLWarnSoon / EOLSupported / EOLUnknown) via the
// types.EOLStatus.Urgency helper. The same call sets each result's
// UrgencyRank so renderers (text/pdf/docx/json) can sort and bucket
// rows without re-injecting the clock. EOLRuntimes retains its
// pre-eol-enrichment semantics (unique products with EOL=true) for
// backward compat with consumers of v0.1.x JSON.
func assemble(report *types.ScanReport, results []types.EnrichedResult, now time.Time, warnMonths int) {
	eolProducts := map[string]struct{}{}
	// Reset every bucket so a freshly-zeroed Summary still has
	// deterministic counts when results is empty.
	report.Summary.EOLExpired = 0
	report.Summary.EOLWarnSoon = 0
	report.Summary.EOLSupported = 0
	report.Summary.EOLUnknown = 0
	for i := range results {
		r := &results[i]

		// Classify EOL urgency once and stamp the per-result rank so
		// downstream renderers reuse it instead of recomputing with a
		// drifted clock. Nil EOL → zero-value EOLStatus → UrgencyUnknown
		// (Product=="" branch in the helper).
		var status types.EOLStatus
		if r.EOL != nil {
			status = *r.EOL
		}
		urg := status.Urgency(now, warnMonths)
		r.UrgencyRank = int(urg)
		switch urg {
		case types.UrgencyExpired:
			report.Summary.EOLExpired++
		case types.UrgencyWarn:
			report.Summary.EOLWarnSoon++
		case types.UrgencySupported:
			report.Summary.EOLSupported++
		default:
			report.Summary.EOLUnknown++
		}

		report.Ecosystems[r.Package.Ecosystem] = append(report.Ecosystems[r.Package.Ecosystem], *r)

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

