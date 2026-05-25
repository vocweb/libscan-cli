// CLI orchestration for libscan-cli.
//
// This file owns three concerns:
//
//  1. Flag parsing and config loading via cobra + internal/config.
//  2. Pipeline assembly — building the concrete parsers, sources, and
//     aggregator that drive a scan.
//  3. Output rendering — picking the right Renderer, resolving the
//     output file path, writing both the file and the stdout summary.
//
// Exit code mapping (see PRD §6 and main.go):
//
//	0  — clean scan
//	2  — user error  (bad flag, malformed config, missing scan path)
//	3  — runtime    (network failure, render error, walker error)
//
// Vulnerabilities discovered during a scan are NOT exit-code-significant
// in v1 — `libscan` always exits 0 when the scan completed, leaving CI
// policy (block-on-high-severity, etc.) for a future release.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/vocweb/libscan-cli/src/internal/aggregator"
	"github.com/vocweb/libscan-cli/src/internal/analyze/manifest"
	"github.com/vocweb/libscan-cli/src/internal/analyze/verdict"
	"github.com/vocweb/libscan-cli/src/internal/config"
	"github.com/vocweb/libscan-cli/src/internal/enrich/epss"
	"github.com/vocweb/libscan-cli/src/internal/enrich/kev"
	"github.com/vocweb/libscan-cli/src/internal/httpclient"
	"github.com/vocweb/libscan-cli/src/internal/i18n"
	"github.com/vocweb/libscan-cli/src/internal/parser"
	composerparser "github.com/vocweb/libscan-cli/src/internal/parser/composer"
	npmparser "github.com/vocweb/libscan-cli/src/internal/parser/npm"
	pnpmparser "github.com/vocweb/libscan-cli/src/internal/parser/pnpm"
	yarnparser "github.com/vocweb/libscan-cli/src/internal/parser/yarn"
	"github.com/vocweb/libscan-cli/src/internal/report"
	_ "github.com/vocweb/libscan-cli/src/internal/report/docx"
	_ "github.com/vocweb/libscan-cli/src/internal/report/json"
	_ "github.com/vocweb/libscan-cli/src/internal/report/pdf"
	textreport "github.com/vocweb/libscan-cli/src/internal/report/text"
	"github.com/vocweb/libscan-cli/src/internal/source"
	endoflifesource "github.com/vocweb/libscan-cli/src/internal/source/endoflife"
	"github.com/vocweb/libscan-cli/src/internal/source/npmregistry"
	"github.com/vocweb/libscan-cli/src/internal/source/osv"
	"github.com/vocweb/libscan-cli/src/internal/source/packagist"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// Exit code constants. Defined as named integers so call sites read as
// intent rather than magic numbers.
const (
	exitOK      = 0
	exitUserErr = 2
	exitRuntime = 3
)

// userError marks an error as caller-supplied (bad flag, malformed
// config, missing scan path). Errors not wrapped in userError become
// runtime errors (exit 3).
type userError struct{ err error }

func (u *userError) Error() string { return u.err.Error() }
func (u *userError) Unwrap() error { return u.err }

func newUserError(err error) error {
	if err == nil {
		return nil
	}
	return &userError{err: err}
}

// policyExitError signals a successful scan whose verdict tripped the
// configured --fail-on policy (PRD §7). It carries the exit code that
// Execute should return; mapError treats it as non-fatal (no "error:"
// prefix on stderr) but still surfaces the chosen integer.
type policyExitError struct{ code int }

func (p *policyExitError) Error() string {
	return fmt.Sprintf("libscan: verdict policy exit %d", p.code)
}

// flagSet holds the values populated by cobra.PersistentFlags. Pointer
// fields are intentional: nil = "user did not pass this flag", which
// lets config.Load distinguish "default" from "explicit empty string".
type flagSet struct {
	configPath string
	scanPath   string
	format     string
	output     string
	workers    int
	timeout    int
	color      string
	lang       string
	noLow      bool
	showVer    bool

	// Actionability flags (T02).
	blockCVSS       float64
	warnCVSS        float64
	offlineSkipEPSS bool
	failOn          string
	epssEndpoint    string

	// changed mirrors cobra's Flag.Changed for each flag so we can
	// promote only user-touched flags into config.Flags.
	changedConfig          bool
	changedScanPath        bool
	changedFormat          bool
	changedOutput          bool
	changedWorkers         bool
	changedTimeout         bool
	changedColor           bool
	changedLang            bool
	changedNoLow           bool
	changedBlockCVSS       bool
	changedWarnCVSS        bool
	changedOfflineSkipEPSS bool
	changedFailOn          bool
	changedEPSSEndpoint    bool
}

// Execute is the testable entrypoint invoked by main and by the
// e2e suite. It parses args, executes the root command, and returns
// the resulting exit code.
//
// stdout / stderr are explicit so tests can capture them without
// re-pointing os.Stdout. A nil writer is treated as io.Discard.
func Execute(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}

	flags := &flagSet{}
	root := newRootCmd(flags, stdout, stderr)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	// Disable cobra's automatic error/usage printing — we render our
	// own messages so the exit-code mapping stays consistent.
	root.SilenceErrors = true
	root.SilenceUsage = true

	if err := root.Execute(); err != nil {
		return mapError(err, stderr)
	}
	return exitOK
}

// newRootCmd builds the `libscan` cobra command. Flag wiring lives
// here; the actual work happens in runRoot.
func newRootCmd(flags *flagSet, stdout, stderr io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "libscan",
		Short: "Scan PHP / Node.js projects for outdated and vulnerable dependencies",
		Long: "libscan scans a project tree for lock files (composer.lock, " +
			"package-lock.json, yarn.lock, pnpm-lock.yaml), enriches the " +
			"discovered packages with CVE / latest-version / EOL data " +
			"from public sources, and writes a report in text, JSON, " +
			"DOCX, or PDF format.",
		// Disable the implicit "help" subcommand & default completion
		// generators — the CLI surface is intentionally tiny in v1.
		SilenceErrors: true,
		SilenceUsage:  true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Capture per-flag Changed before runRoot since cobra
			// resets state on next Execute.
			flags.changedConfig = cmd.Flags().Changed("config")
			flags.changedScanPath = cmd.Flags().Changed("scan-path")
			flags.changedFormat = cmd.Flags().Changed("format")
			flags.changedOutput = cmd.Flags().Changed("output")
			flags.changedWorkers = cmd.Flags().Changed("workers")
			flags.changedTimeout = cmd.Flags().Changed("timeout")
			flags.changedColor = cmd.Flags().Changed("color")
			flags.changedLang = cmd.Flags().Changed("lang")
			flags.changedNoLow = cmd.Flags().Changed("no-low")
			flags.changedBlockCVSS = cmd.Flags().Changed("block-cvss")
			flags.changedWarnCVSS = cmd.Flags().Changed("warn-cvss")
			flags.changedOfflineSkipEPSS = cmd.Flags().Changed("offline-skip-epss")
			flags.changedFailOn = cmd.Flags().Changed("fail-on")
			flags.changedEPSSEndpoint = cmd.Flags().Changed("epss-endpoint")
			return runRoot(cmd.Context(), flags, stdout, stderr)
		},
	}

	cmd.Flags().StringVar(&flags.configPath, "config", "", "path to libscan.ini (auto-detected in CWD when omitted)")
	cmd.Flags().StringVar(&flags.scanPath, "scan-path", ".", "directory to scan recursively")
	cmd.Flags().StringVarP(&flags.format, "format", "f", "text", "report format: text | json | docx | pdf")
	cmd.Flags().StringVarP(&flags.output, "output", "o", "", "report output path (default: libscan-report-{ts}.{ext} in CWD)")
	cmd.Flags().IntVar(&flags.workers, "workers", 8, "concurrent worker pool size for registry lookups")
	cmd.Flags().IntVar(&flags.timeout, "timeout", 30, "per-request HTTP timeout in seconds")
	cmd.Flags().StringVar(&flags.color, "color", "auto", "color mode for text output: auto | always | never")
	cmd.Flags().StringVar(&flags.lang, "lang", "", "report language: en | ja | vi (default \"en\", case-insensitive)")
	cmd.Flags().BoolVar(&flags.noLow, "no-low", false, "omit LOW severity findings from the report")
	cmd.Flags().Float64Var(&flags.blockCVSS, "block-cvss", 9.0, "CVSS v3 threshold at or above which a finding is BLOCK")
	cmd.Flags().Float64Var(&flags.warnCVSS, "warn-cvss", 7.0, "CVSS v3 threshold at or above which a finding is REVIEW")
	cmd.Flags().BoolVar(&flags.offlineSkipEPSS, "offline-skip-epss", false, "skip best-effort EPSS / KEV enrichment (air-gapped CI)")
	cmd.Flags().StringVar(&flags.failOn, "fail-on", "", "exit non-zero when verdict reaches this severity: REVIEW | BLOCK")
	cmd.Flags().StringVar(&flags.epssEndpoint, "epss-endpoint", "", "override FIRST.org EPSS endpoint (https only)")
	cmd.Flags().BoolVarP(&flags.showVer, "version", "v", false, "print version information and exit")

	// Custom --version short-circuit so we render the same string we use
	// internally and don't print a default cobra banner.
	cmd.SetVersionTemplate(versionString() + "\n")
	cmd.Version = version

	return cmd
}

// runRoot is the executable body of the root command.
func runRoot(ctx context.Context, flags *flagSet, stdout, stderr io.Writer) error {
	if flags.showVer {
		fmt.Fprintln(stdout, versionString())
		return nil
	}

	cfg, err := loadConfig(flags)
	if err != nil {
		return newUserError(err)
	}

	if ctx == nil {
		ctx = context.Background()
	}
	// Cancel the pipeline cleanly on SIGINT / SIGTERM so an in-flight
	// HTTP fan-out doesn't keep running after the user hits Ctrl-C.
	ctx, cancel := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	return runWithConfig(ctx, cfg, stdout, stderr)
}

// runWithConfig is the test seam: tests build a Config in code (with
// httptest server URLs) and call this function directly, bypassing the
// .ini loader and the https-only endpoint validator.
//
// It returns nil on success, a *userError for caller-driven failures,
// and a plain error for runtime failures. Exit-code mapping is the
// caller's job (see mapError / Execute).
func runWithConfig(ctx context.Context, cfg *config.Config, stdout, stderr io.Writer) error {
	if cfg == nil {
		return newUserError(errors.New("libscan: nil config"))
	}

	// Build the HTTP client + sources from cfg.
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

	// Parser registry. Order is irrelevant — Match() is unambiguous.
	parsers := []parser.Parser{
		composerparser.New(),
		npmparser.New(),
		pnpmparser.New(),
		yarnparser.New(),
	}

	// Best-effort actionability enrichment: EPSS / KEV clients are wired
	// unless the operator opts out via --offline-skip-epss. Failures in
	// either are downgraded to warnings (BestEffort=true) so the scan
	// still completes with a CVSS-only verdict baseline (PRD AC-005).
	var epssSrc source.EPSSSource
	var kevSrc source.KEVSource
	if !cfg.Report.OfflineSkipEnrich {
		epssSrc = epss.New(epss.Options{
			Endpoint: cfg.Sources.EPSSEndpoint,
			HTTP:     client,
		})
		kevSrc = kev.New(kev.Options{
			Endpoint: cfg.Sources.KEVEndpoint,
			HTTP:     client,
		})
	}

	agg := aggregator.New(aggregator.Options{
		Parsers:      parsers,
		CVE:          cveSource,
		Versions:     versionSources,
		EOL:          eolSource,
		EOLLookup:    eolLookupFromConfig(cfg),
		Workers:      cfg.Network.WorkerPoolSize,
		EPSS:         epssSrc,
		KEV:          kevSrc,
		ManifestRead: manifest.NewReader(),
		Thresholds: verdict.Thresholds{
			BlockCVSS: cfg.Report.BlockCVSS,
			WarnCVSS:  cfg.Report.WarnCVSS,
			FailOn:    cfg.Report.FailOn,
		},
		BestEffort: true,
		Warnf: func(format string, args ...any) {
			fmt.Fprintf(stderr, "warning: "+format+"\n", args...)
		},
	})

	rep, err := agg.Run(ctx, cfg)
	if err != nil {
		return err
	}

	// AC-011: empty walk produces no report file; we just notify the
	// user on stderr and exit 0.
	if rep.Summary.TotalPackages == 0 && len(rep.Ecosystems) == 0 {
		fmt.Fprintf(stderr, "no lock files found in %s\n", cfg.Scan.Path)
		return nil
	}

	// Apply the [report] / --no-low filter before rendering.
	rep = applyReportFilter(rep, cfg.Report)

	renderer, err := pickRenderer(cfg.Output.Format, cfg.Output.Color, cfg.Output.Lang, cfg.Report.EOLWarnMonths)
	if err != nil {
		return newUserError(err)
	}

	outPath, err := resolveOutputPath(cfg.Output.Output, renderer.Ext(), rep.GeneratedAt)
	if err != nil {
		return newUserError(err)
	}

	if err := writeReport(renderer, rep, outPath); err != nil {
		return err
	}

	// Always print a one-line confirmation to stdout so users running
	// in non-tty contexts (CI) get a deterministic "where did it go"
	// signal independent of the chosen format.
	fmt.Fprintf(stdout, "Report saved to: %s\n", outPath)

	// For text format also print the human summary to stdout so the
	// scan output is visible without opening the file.
	if cfg.Output.Format == "text" {
		// Best-effort: render summary to stdout too. Render errors are
		// silently dropped because the file copy is the authoritative
		// artifact and we already told the user where it lives. The
		// summary uses the same lang as the file artifact so the two
		// outputs stay consistent.
		if t, terr := i18n.Load(cfg.Output.Lang); terr == nil {
			_ = textreport.NewWithWarnMonths(t, "never", cfg.Report.EOLWarnMonths).Render(stdout, rep)
		} else {
			_ = textreport.New("never").Render(stdout, rep)
		}
	}

	// Apply --fail-on policy (PRD §7). When the verdict trips the
	// selector we surface the desired exit code via policyExitError;
	// mapError unwraps it without prefixing stderr with "error:".
	if code := verdict.ExitCode(rep.Verdict.Decision, cfg.Report.FailOn); code != 0 {
		return &policyExitError{code: code}
	}
	return nil
}

// loadConfig converts the parsed flagSet into a config.Flags overlay
// and asks config.Load to do the rest of the merge / validation.
func loadConfig(flags *flagSet) (*config.Config, error) {
	cf := config.Flags{
		ConfigPath:     flags.configPath,
		ConfigExplicit: flags.changedConfig,
	}
	if flags.changedScanPath {
		v := flags.scanPath
		cf.ScanPath = &v
	}
	if flags.changedFormat {
		v := flags.format
		cf.Format = &v
	}
	if flags.changedOutput {
		v := flags.output
		cf.Output = &v
	}
	if flags.changedColor {
		v := flags.color
		cf.Color = &v
	}
	if flags.changedLang {
		v := flags.lang
		cf.Lang = &v
	}
	if flags.changedTimeout {
		v := flags.timeout
		cf.TimeoutSeconds = &v
	}
	if flags.changedWorkers {
		v := flags.workers
		cf.WorkerPoolSize = &v
	}
	if flags.changedNoLow {
		v := flags.noLow
		cf.NoLowSeverity = &v
	}
	if flags.changedBlockCVSS {
		v := flags.blockCVSS
		cf.BlockCVSS = &v
	}
	if flags.changedWarnCVSS {
		v := flags.warnCVSS
		cf.WarnCVSS = &v
	}
	if flags.changedOfflineSkipEPSS {
		v := flags.offlineSkipEPSS
		cf.OfflineSkipEnrich = &v
	}
	if flags.changedFailOn {
		v := flags.failOn
		cf.FailOn = &v
	}
	if flags.changedEPSSEndpoint {
		v := flags.epssEndpoint
		cf.EPSSEndpoint = &v
	}
	return config.Load("", cf)
}

// pickRenderer maps a validated format string to a concrete Renderer
// bound to the configured language. The color mode is forwarded only
// to the text renderer; other formats ignore it.
//
// json/docx/pdf go through report.PickRenderer (the factory registry
// each renderer self-registers in its init()) so the translator
// resolution path is identical to report.Render. text bypasses the
// registry because its factory cannot carry the color mode — we build
// the translator here and call NewWithTranslator directly.
func pickRenderer(format, color, lang string, warnMonths int) (report.Renderer, error) {
	t, err := i18n.Load(lang)
	if err != nil {
		return nil, fmt.Errorf("libscan: load translator: %w", err)
	}
	key := strings.ToLower(strings.TrimSpace(format))
	if key == "text" {
		return textreport.NewWithWarnMonths(t, color, warnMonths), nil
	}
	r, perr := report.PickRenderer(key, t)
	if perr != nil {
		return nil, fmt.Errorf("libscan: unknown report format %q", format)
	}
	return r, nil
}

// resolveOutputPath picks the on-disk destination for the report. An
// empty cfg.Output.Output triggers the timestamp-based default in CWD;
// a relative path resolves against CWD; an absolute path is honored
// as-is.
func resolveOutputPath(configured, ext string, generatedAt time.Time) (string, error) {
	if strings.TrimSpace(configured) != "" {
		// User-provided path: make absolute so the "Report saved to:"
		// message is unambiguous. filepath.Abs is allowed to fail when
		// CWD is no longer accessible (e.g. removed); we surface that
		// directly because we cannot proceed without a target.
		abs, err := filepath.Abs(configured)
		if err != nil {
			return "", fmt.Errorf("libscan: resolve output path %q: %w", configured, err)
		}
		return abs, nil
	}
	ts := generatedAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	name := fmt.Sprintf("libscan-report-%s.%s", ts.UTC().Format("20060102-150405"), ext)
	abs, err := filepath.Abs(name)
	if err != nil {
		return "", fmt.Errorf("libscan: resolve default output path: %w", err)
	}
	return abs, nil
}

// writeReport renders the report to path. It creates parent directories
// on demand so users can pass nested paths without a preflight mkdir.
func writeReport(r report.Renderer, rep types.ScanReport, path string) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("libscan: create output dir %q: %w", dir, err)
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("libscan: create %q: %w", path, err)
	}
	// We can't defer-close-and-return-err in one step without losing
	// the render error, so close explicitly and surface the first
	// failure.
	if rerr := r.Render(f, rep); rerr != nil {
		_ = f.Close()
		// Best-effort: drop the partial file so we don't leave a
		// corrupt artifact next to a non-zero exit.
		_ = os.Remove(path)
		return fmt.Errorf("libscan: render: %w", rerr)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("libscan: close %q: %w", path, err)
	}
	return nil
}

// applyReportFilter prunes EnrichedResults from rep according to the
// [report] config block. The pruning happens after enrichment so the
// summary counts visible in the rendered report match the user's
// filter intent — every result counted in Summary is also in
// Ecosystems.
func applyReportFilter(rep types.ScanReport, rc config.ReportConfig) types.ScanReport {
	if rc.IncludeLowSeverity && rc.IncludeNoCVE {
		return rep
	}
	filtered := types.ScanReport{
		GeneratedAt: rep.GeneratedAt,
		ScanPath:    rep.ScanPath,
		Ecosystems:  map[types.Ecosystem][]types.EnrichedResult{},
		Summary: types.Summary{
			BySeverity: map[types.Severity]int{},
		},
	}
	for eco, results := range rep.Ecosystems {
		kept := make([]types.EnrichedResult, 0, len(results))
		for _, r := range results {
			if !rc.IncludeLowSeverity && r.MaxSeverity == types.SeverityLow {
				continue
			}
			if !rc.IncludeNoCVE && len(r.Vulnerabilities) == 0 {
				continue
			}
			kept = append(kept, r)
		}
		if len(kept) > 0 {
			filtered.Ecosystems[eco] = kept
		}
	}
	eolProducts := map[string]struct{}{}
	for _, results := range filtered.Ecosystems {
		for _, r := range results {
			filtered.Summary.TotalPackages++
			filtered.Summary.TotalVulnerabilities += len(r.Vulnerabilities)
			filtered.Summary.BySeverity[r.MaxSeverity]++
			if r.UpgradeAvailable {
				filtered.Summary.UpgradesAvailable++
			}
			if r.EOL != nil && r.EOL.EOL {
				eolProducts[r.EOL.Product] = struct{}{}
			}
		}
	}
	filtered.Summary.EOLRuntimes = len(eolProducts)
	for _, s := range []types.Severity{
		types.SeverityCritical,
		types.SeverityHigh,
		types.SeverityMedium,
		types.SeverityLow,
		types.SeverityUnknown,
	} {
		if _, ok := filtered.Summary.BySeverity[s]; !ok {
			filtered.Summary.BySeverity[s] = 0
		}
	}
	return filtered
}

// eolLookupFromConfig returns an aggregator.EOLLookup closure backed
// by cfg.EOLMappings. The map is seeded with built-in defaults
// (config.DefaultEOLMappings) and may be extended or overridden via
// the [eol_mapping] INI section. Cycle is derived from the package
// version (MAJOR.MINOR).
func eolLookupFromConfig(cfg *config.Config) func(types.Package) (product, cycle string) {
	return func(pkg types.Package) (product, cycle string) {
		cycle = majorMinor(pkg.Version)
		if cycle == "" || cfg == nil {
			return "", ""
		}
		key := config.EOLKey(string(pkg.Ecosystem), pkg.Name)
		if key == "" {
			return "", ""
		}
		product, ok := cfg.EOLMappings[key]
		if !ok || product == "" {
			return "", ""
		}
		return product, cycle
	}
}

// defaultEOLLookup is kept for backwards compatibility with any
// callers that construct an Aggregator without going through
// runWithConfig (notably some tests). It mirrors the hard-coded
// built-in mapping that was the v1.0 behaviour.
//
// Mapping is intentionally narrow in v1: only the
// frameworks that endoflife.date publishes today, plus a best-effort
// runtime cycle extracted from the package version. Returning empty
// strings instructs the aggregator to skip the EOL lookup for that
// package (zero allocations, zero HTTP calls).
func defaultEOLLookup(pkg types.Package) (product, cycle string) {
	cycle = majorMinor(pkg.Version)
	if cycle == "" {
		return "", ""
	}
	switch pkg.Ecosystem {
	case types.EcosystemComposer:
		switch pkg.Name {
		case "laravel/framework":
			return "laravel", cycle
		case "yiisoft/yii2":
			return "yii", cycle
		case "codeigniter/framework":
			return "codeigniter", cycle
		}
	case types.EcosystemNPM:
		switch pkg.Name {
		case "next":
			return "nextjs", cycle
		case "nuxt":
			return "nuxt", cycle
		case "react":
			return "react", cycle
		}
	}
	return "", ""
}

// majorMinor returns the leading `MAJOR.MINOR` of a semver-ish version
// string, with any leading `v` stripped. Versions that don't have a
// numeric `MAJOR.MINOR` prefix yield an empty string (the caller skips
// the EOL lookup).
func majorMinor(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	if v == "" {
		return ""
	}
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return ""
	}
	if !allDigits(parts[0]) || !allDigits(parts[1]) {
		return ""
	}
	return parts[0] + "." + parts[1]
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// mapError translates a runRoot error into an exit code and writes a
// human-readable message to stderr. A nil error returns exitOK.
//
// policyExitError is a successful-scan signal (verdict tripped
// --fail-on): we return its embedded code without writing an "error:"
// prefix, since nothing actually failed.
func mapError(err error, stderr io.Writer) int {
	if err == nil {
		return exitOK
	}
	var pe *policyExitError
	if errors.As(err, &pe) {
		return pe.code
	}
	var ue *userError
	if errors.As(err, &ue) {
		fmt.Fprintf(stderr, "error: %s\n", ue.Error())
		return exitUserErr
	}
	fmt.Fprintf(stderr, "error: %s\n", err.Error())
	return exitRuntime
}
