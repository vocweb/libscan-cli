// Package config owns the runtime configuration for libscan-cli.
//
// Configuration flows from three places, in increasing precedence:
//
//  1. Built-in defaults (PRD §8, see defaults.go).
//  2. The user's `.ini` file — auto-detected at ./libscan.ini, or
//     supplied explicitly via `--config=PATH`.
//  3. CLI flags — flags always win (PRD §8, "flags win over .ini").
//
// Load() implements that merge plus validation. The .ini parser is a
// small hand-rolled bufio.Scanner so we stay stdlib-only and can
// report the exact source line number when the file is malformed
// (AC-014).
package config

import (
	"bufio"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Config is the fully-resolved configuration the rest of the binary
// consumes. Sections mirror the PRD §8 .ini schema 1-1.
type Config struct {
	Scan        ScanConfig
	Output      OutputConfig
	Network     NetworkConfig
	Sources     SourcesConfig
	Report      ReportConfig
	EOLMappings EOLMappings
}

// EOLMappings maps a `{ecosystem}:{package-name}` key to an
// endoflife.date product id. The cycle component (e.g. "8.1") is
// derived from the package version at lookup time. Built-in entries
// from DefaultEOLMappings are seeded by Defaults(); the user can add
// or override entries via the [eol_mapping] INI section.
//
// Key example: "composer:laravel/framework" → "laravel"
type EOLMappings map[string]string

// EOLKey builds the canonical lookup key for a (ecosystem, name)
// pair. Centralised so config writers and the CLI lookup agree on
// formatting (lowercase, colon-separated). Returns "" when either
// component is empty so the caller can short-circuit.
func EOLKey(ecosystem, name string) string {
	ecosystem = strings.TrimSpace(strings.ToLower(ecosystem))
	name = strings.TrimSpace(strings.ToLower(name))
	if ecosystem == "" || name == "" {
		return ""
	}
	return ecosystem + ":" + name
}

// ScanConfig — [scan] section.
type ScanConfig struct {
	Path           string
	Ignore         []string
	FollowSymlinks bool
}

// OutputConfig — [output] section.
type OutputConfig struct {
	Format string
	Output string
	Color  string
	// Lang selects the report locale ("en" | "ja" | "vi"). Empty or
	// unknown values fall back to DefaultLang with a stderr warning
	// (PRD §i18n AC-007). Normalised to lowercase on assign.
	Lang string
}

// NetworkConfig — [network] section.
type NetworkConfig struct {
	TimeoutSeconds      int
	RetryCount          int
	RetryBackoffSeconds int
	WorkerPoolSize      int
}

// SourcesConfig — [sources] section. All endpoints must be https
// (validated in Load; PRD §12 — Network exposure).
type SourcesConfig struct {
	OSVEndpoint       string
	PackagistEndpoint string
	NPMEndpoint       string
	EndoflifeEndpoint string
	// EPSSEndpoint — FIRST.org EPSS API base URL. Used by the
	// enrichment layer to fetch per-CVE exploit probability scores.
	EPSSEndpoint string
	// KEVEndpoint — CISA Known Exploited Vulnerabilities feed URL
	// (JSON). Cached to disk with a 24h TTL; stale-on-error fallback.
	KEVEndpoint string
}

// ReportConfig — [report] section.
type ReportConfig struct {
	IncludeLowSeverity bool
	IncludeNoCVE       bool
	// BlockCVSS is the CVSS v3 base score at or above which a finding
	// is classified BLOCK in the actionability verdict (PRD §x).
	// Must be in [0,10] and >= WarnCVSS.
	BlockCVSS float64
	// WarnCVSS is the CVSS v3 base score at or above which a finding
	// is classified REVIEW. Must be <= BlockCVSS.
	WarnCVSS float64
	// OfflineSkipEnrich, when true, instructs the pipeline to skip
	// best-effort EPSS / KEV enrichment (useful for air-gapped CI).
	OfflineSkipEnrich bool
	// FailOn, when set to "REVIEW" or "BLOCK", causes the binary to
	// exit non-zero when the overall verdict reaches that severity.
	// Empty string preserves the historical "scan completed → exit 0"
	// behaviour.
	FailOn string
	// EOLWarnMonths is the lookahead window (in months) used by the
	// aggregator to classify a runtime whose EOLDate falls within the
	// next N months as "warn" (vs. "supported"). 0 disables the warn
	// bucket entirely so every future EOLDate is treated as supported.
	// Must be >= 0.
	EOLWarnMonths int
}

// Flags carries the CLI flag overrides. Pointer fields distinguish
// "user did not pass this flag" (nil) from "user passed an empty
// string" (non-nil pointer to ""). Only flag values explicitly set
// override the .ini values.
type Flags struct {
	ConfigPath     string // empty = auto-detect; non-empty = explicit --config
	ConfigExplicit bool   // true when the user passed --config

	ScanPath       *string
	Format         *string
	Output         *string
	Color          *string
	Lang           *string
	TimeoutSeconds *int
	WorkerPoolSize *int
	NoLowSeverity  *bool // --no-low maps to IncludeLowSeverity=false when true

	// Actionability overrides (T02). Pointer-nil means "not set on
	// CLI"; the .ini value (or built-in default) wins in that case.
	BlockCVSS         *float64
	WarnCVSS          *float64
	OfflineSkipEnrich *bool
	FailOn            *string
	EPSSEndpoint      *string
}

// Load builds a Config by layering defaults, the .ini file (if any),
// and the CLI flags, in that order. It then validates the merged
// result.
//
// Path resolution:
//
//   - flags.ConfigExplicit && flags.ConfigPath != "":
//     read flags.ConfigPath; missing file → error (AC-014).
//   - otherwise: probe DefaultConfigPath in CWD; missing file is OK.
func Load(iniPath string, flags Flags) (*Config, error) {
	cfg := Defaults()

	path, explicit := resolveConfigPath(iniPath, flags)
	if path != "" {
		f, err := os.Open(path)
		switch {
		case err == nil:
			defer f.Close()
			if err := parseINI(f, cfg, path); err != nil {
				return nil, err
			}
		case errors.Is(err, os.ErrNotExist):
			if explicit {
				return nil, fmt.Errorf("config: file %q does not exist", path)
			}
			// implicit default path missing → fall through to defaults
		default:
			return nil, fmt.Errorf("config: open %q: %w", path, err)
		}
	}

	applyFlags(cfg, flags)

	if err := validate(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// resolveConfigPath picks the .ini path to read and whether the user
// explicitly demanded it (controls "missing file → error").
func resolveConfigPath(iniPath string, flags Flags) (path string, explicit bool) {
	switch {
	case flags.ConfigExplicit && flags.ConfigPath != "":
		return flags.ConfigPath, true
	case iniPath != "":
		// Caller-supplied path (test / library use). Treat as explicit
		// so a typo doesn't silently fall back to defaults.
		return iniPath, true
	default:
		return DefaultConfigPath, false
	}
}

// parseINI is a tiny, intentional re-implementation of an INI reader
// so we (a) stay stdlib-only and (b) report the precise line number
// on malformed input (AC-014). Comments start with `;` or `#`; values
// may be wrapped in double-quotes (which are stripped); whitespace
// around keys / values is trimmed.
func parseINI(r interface {
	Read(p []byte) (n int, err error)
}, cfg *Config, sourcePath string) error {
	scanner := bufio.NewScanner(r)
	// Lock files in target projects can be large; the .ini itself
	// is tiny, but raise the buffer ceiling so a stray long line
	// doesn't crash the parser.
	scanner.Buffer(make([]byte, 4096), 1024*1024)

	var section string
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		raw := scanner.Text()
		line := stripComment(strings.TrimSpace(raw))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") {
				return fmt.Errorf("config: %s:%d: malformed section header %q", sourcePath, lineNo, raw)
			}
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section == "" {
				return fmt.Errorf("config: %s:%d: empty section header", sourcePath, lineNo)
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return fmt.Errorf("config: %s:%d: expected key=value, got %q", sourcePath, lineNo, raw)
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])
		val = unquote(val)
		if key == "" {
			return fmt.Errorf("config: %s:%d: empty key", sourcePath, lineNo)
		}
		if section == "" {
			return fmt.Errorf("config: %s:%d: key %q outside any section", sourcePath, lineNo, key)
		}
		if err := assign(cfg, section, key, val, sourcePath, lineNo); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("config: read %s: %w", sourcePath, err)
	}
	return nil
}

// stripComment removes a trailing `;` or `#` comment from a line but
// preserves any `;`/`#` that appears inside a quoted value.
func stripComment(line string) string {
	inQuote := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && (c == ';' || c == '#') {
			return strings.TrimSpace(line[:i])
		}
	}
	return line
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// assign writes one (section, key, value) into cfg. Unknown sections
// or keys are silently ignored so the .ini schema can grow without
// breaking older binaries; type errors (bad int / bool) are loud.
func assign(cfg *Config, section, key, val, src string, line int) error {
	parseBool := func() (bool, error) {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return false, fmt.Errorf("config: %s:%d: %s.%s expects bool, got %q", src, line, section, key, val)
		}
		return b, nil
	}
	parseInt := func() (int, error) {
		n, err := strconv.Atoi(val)
		if err != nil {
			return 0, fmt.Errorf("config: %s:%d: %s.%s expects int, got %q", src, line, section, key, val)
		}
		return n, nil
	}
	parseFloat := func() (float64, error) {
		f, err := strconv.ParseFloat(val, 64)
		if err != nil {
			return 0, fmt.Errorf("config: %s:%d: %s.%s expects float, got %q", src, line, section, key, val)
		}
		return f, nil
	}

	switch section {
	case "scan":
		switch key {
		case "path":
			cfg.Scan.Path = val
		case "ignore":
			cfg.Scan.Ignore = splitCSV(val)
		case "follow_symlinks":
			b, err := parseBool()
			if err != nil {
				return err
			}
			cfg.Scan.FollowSymlinks = b
		}
	case "output":
		switch key {
		case "format":
			cfg.Output.Format = strings.ToLower(val)
		case "output":
			cfg.Output.Output = val
		case "color":
			cfg.Output.Color = strings.ToLower(val)
		case "lang":
			cfg.Output.Lang = strings.ToLower(strings.TrimSpace(val))
		}
	case "network":
		switch key {
		case "timeout_seconds":
			n, err := parseInt()
			if err != nil {
				return err
			}
			cfg.Network.TimeoutSeconds = n
		case "retry_count":
			n, err := parseInt()
			if err != nil {
				return err
			}
			cfg.Network.RetryCount = n
		case "retry_backoff_seconds":
			n, err := parseInt()
			if err != nil {
				return err
			}
			cfg.Network.RetryBackoffSeconds = n
		case "worker_pool_size":
			n, err := parseInt()
			if err != nil {
				return err
			}
			cfg.Network.WorkerPoolSize = n
		}
	case "sources":
		switch key {
		case "osv_endpoint":
			cfg.Sources.OSVEndpoint = val
		case "packagist_endpoint":
			cfg.Sources.PackagistEndpoint = val
		case "npm_endpoint":
			cfg.Sources.NPMEndpoint = val
		case "endoflife_endpoint":
			cfg.Sources.EndoflifeEndpoint = val
		case "epss_endpoint":
			cfg.Sources.EPSSEndpoint = val
		case "kev_endpoint":
			cfg.Sources.KEVEndpoint = val
		}
	case "report":
		switch key {
		case "include_low_severity":
			b, err := parseBool()
			if err != nil {
				return err
			}
			cfg.Report.IncludeLowSeverity = b
		case "include_no_cve":
			b, err := parseBool()
			if err != nil {
				return err
			}
			cfg.Report.IncludeNoCVE = b
		case "block_cvss":
			f, err := parseFloat()
			if err != nil {
				return err
			}
			cfg.Report.BlockCVSS = f
		case "warn_cvss":
			f, err := parseFloat()
			if err != nil {
				return err
			}
			cfg.Report.WarnCVSS = f
		case "offline_skip_enrich":
			b, err := parseBool()
			if err != nil {
				return err
			}
			cfg.Report.OfflineSkipEnrich = b
		case "fail_on":
			cfg.Report.FailOn = strings.ToUpper(strings.TrimSpace(val))
		case "eol_warn_months":
			n, err := parseInt()
			if err != nil {
				return err
			}
			cfg.Report.EOLWarnMonths = n
		}
	case "eol_mapping":
		// Key is `<ecosystem>:<package-name>`, val is the
		// endoflife.date product id. An empty val deletes a built-in
		// entry so users can opt out of a default mapping without
		// editing the binary.
		eco, name, ok := strings.Cut(key, ":")
		if !ok {
			return fmt.Errorf("config: %s:%d: eol_mapping key %q must be \"<ecosystem>:<package-name>\"", src, line, key)
		}
		canonKey := EOLKey(eco, name)
		if canonKey == "" {
			return fmt.Errorf("config: %s:%d: eol_mapping key %q has empty ecosystem or name", src, line, key)
		}
		if cfg.EOLMappings == nil {
			cfg.EOLMappings = EOLMappings{}
		}
		product := strings.TrimSpace(val)
		if product == "" {
			delete(cfg.EOLMappings, canonKey)
		} else {
			cfg.EOLMappings[canonKey] = product
		}
	}
	return nil
}

// splitCSV splits a comma-separated list and trims each element,
// dropping empty entries. Empty input yields an empty slice (not
// nil) so downstream code never has to nil-check.
func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return []string{}
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// applyFlags overlays any explicitly-set CLI flag onto cfg. Order
// inside applyFlags is irrelevant — each field is independent.
func applyFlags(cfg *Config, f Flags) {
	if f.ScanPath != nil {
		cfg.Scan.Path = *f.ScanPath
	}
	if f.Format != nil {
		cfg.Output.Format = strings.ToLower(*f.Format)
	}
	if f.Output != nil {
		cfg.Output.Output = *f.Output
	}
	if f.Color != nil {
		cfg.Output.Color = strings.ToLower(*f.Color)
	}
	if f.Lang != nil {
		cfg.Output.Lang = strings.ToLower(strings.TrimSpace(*f.Lang))
	}
	if f.TimeoutSeconds != nil {
		cfg.Network.TimeoutSeconds = *f.TimeoutSeconds
	}
	if f.WorkerPoolSize != nil {
		cfg.Network.WorkerPoolSize = *f.WorkerPoolSize
	}
	if f.NoLowSeverity != nil && *f.NoLowSeverity {
		cfg.Report.IncludeLowSeverity = false
	}
	if f.BlockCVSS != nil {
		cfg.Report.BlockCVSS = *f.BlockCVSS
	}
	if f.WarnCVSS != nil {
		cfg.Report.WarnCVSS = *f.WarnCVSS
	}
	if f.OfflineSkipEnrich != nil {
		cfg.Report.OfflineSkipEnrich = *f.OfflineSkipEnrich
	}
	if f.FailOn != nil {
		cfg.Report.FailOn = strings.ToUpper(strings.TrimSpace(*f.FailOn))
	}
	if f.EPSSEndpoint != nil {
		// Only override when user actually provided a non-empty value
		// (the CLI uses an empty default sentinel for "not set"; but
		// we still honour Flags.EPSSEndpoint=&"" for library users
		// who explicitly want to set empty, which will then fail
		// validation — preserving "loud failure" semantics).
		cfg.Sources.EPSSEndpoint = *f.EPSSEndpoint
	}
}

// validate enforces the cross-cutting invariants: format / color
// enums, https scheme on every endpoint (PRD §12), and sane numeric
// ranges.
func validate(cfg *Config) error {
	if _, ok := validFormats[cfg.Output.Format]; !ok {
		return fmt.Errorf("config: invalid output.format %q (want one of text|json|docx|pdf)", cfg.Output.Format)
	}
	if _, ok := validColors[cfg.Output.Color]; !ok {
		return fmt.Errorf("config: invalid output.color %q (want one of auto|always|never)", cfg.Output.Color)
	}
	// Lang: unknown / empty falls back to DefaultLang with a stderr
	// warning (PRD §i18n AC-007 — never hard-fail on locale; English
	// is always available). Empty string is also fed through this
	// branch so an explicit `lang =` in the INI ends up at "en".
	if _, ok := validLanguages[cfg.Output.Lang]; !ok {
		fmt.Fprintf(os.Stderr, "warning: unknown lang %q, falling back to %q (supported: en, ja, vi)\n", cfg.Output.Lang, DefaultLang)
		cfg.Output.Lang = DefaultLang
	}
	if cfg.Network.TimeoutSeconds <= 0 {
		return fmt.Errorf("config: network.timeout_seconds must be > 0 (got %d)", cfg.Network.TimeoutSeconds)
	}
	if cfg.Network.RetryCount < 0 {
		return fmt.Errorf("config: network.retry_count must be >= 0 (got %d)", cfg.Network.RetryCount)
	}
	if cfg.Network.RetryBackoffSeconds < 0 {
		return fmt.Errorf("config: network.retry_backoff_seconds must be >= 0 (got %d)", cfg.Network.RetryBackoffSeconds)
	}
	if cfg.Network.WorkerPoolSize <= 0 {
		return fmt.Errorf("config: network.worker_pool_size must be > 0 (got %d)", cfg.Network.WorkerPoolSize)
	}

	endpoints := []struct {
		name, val string
	}{
		{"sources.osv_endpoint", cfg.Sources.OSVEndpoint},
		{"sources.packagist_endpoint", cfg.Sources.PackagistEndpoint},
		{"sources.npm_endpoint", cfg.Sources.NPMEndpoint},
		{"sources.endoflife_endpoint", cfg.Sources.EndoflifeEndpoint},
		{"sources.epss_endpoint", cfg.Sources.EPSSEndpoint},
		{"sources.kev_endpoint", cfg.Sources.KEVEndpoint},
	}
	for _, e := range endpoints {
		if err := validateHTTPSURL(e.name, e.val); err != nil {
			return err
		}
	}

	if cfg.Report.BlockCVSS < 0 || cfg.Report.BlockCVSS > 10 {
		return fmt.Errorf("config: report.block_cvss must be in [0,10] (got %v)", cfg.Report.BlockCVSS)
	}
	if cfg.Report.WarnCVSS < 0 || cfg.Report.WarnCVSS > 10 {
		return fmt.Errorf("config: report.warn_cvss must be in [0,10] (got %v)", cfg.Report.WarnCVSS)
	}
	if cfg.Report.WarnCVSS > cfg.Report.BlockCVSS {
		return fmt.Errorf("config: report.warn_cvss (%v) must be <= report.block_cvss (%v)", cfg.Report.WarnCVSS, cfg.Report.BlockCVSS)
	}
	switch cfg.Report.FailOn {
	case "", "REVIEW", "BLOCK":
	default:
		return fmt.Errorf("config: report.fail_on must be one of \"\"|REVIEW|BLOCK (got %q)", cfg.Report.FailOn)
	}
	if cfg.Report.EOLWarnMonths < 0 {
		return fmt.Errorf("config: report.eol_warn_months must be >= 0 (got %d)", cfg.Report.EOLWarnMonths)
	}
	return nil
}

// validateHTTPSURL rejects anything that is not a syntactically valid
// `https://host[...]` URL. Required by PRD §12 so a hostile .ini
// cannot redirect the scanner to an http (eavesdroppable) mirror.
func validateHTTPSURL(name, raw string) error {
	if raw == "" {
		return fmt.Errorf("config: %s must not be empty", name)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("config: %s is not a valid URL: %w", name, err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("config: %s must use https scheme (got %q)", name, u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("config: %s must include a host", name)
	}
	return nil
}
