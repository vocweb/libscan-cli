// Package config defaults — single source of truth for "zero-config"
// behaviour described in PRD §8. These values are also the fallback
// when a key is missing from a user-supplied .ini file (per-key
// defaults, not whole-section defaults).
package config

// Default constants. Kept as exported package vars so tests can
// reference them without duplicating literals.
const (
	DefaultScanPath        = "."
	DefaultFollowSymlinks  = false
	DefaultFormat          = "text"
	DefaultOutput          = ""
	DefaultColor           = "auto"
	DefaultTimeoutSeconds  = 30
	DefaultRetryCount      = 3
	DefaultRetryBackoffSec = 2
	DefaultWorkerPoolSize  = 8
	DefaultOSVEndpoint     = "https://api.osv.dev"
	DefaultPackagistEP     = "https://repo.packagist.org"
	DefaultNPMEndpoint     = "https://registry.npmjs.org"
	DefaultEndoflifeEP     = "https://endoflife.date"
	DefaultEPSSEndpoint    = "https://api.first.org/data/v1/epss"
	DefaultKEVEndpoint     = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultIncludeLow      = true
	DefaultIncludeNoCVE    = true
	DefaultBlockCVSS       = 9.0
	DefaultWarnCVSS        = 7.0
	DefaultOfflineSkip     = false
	DefaultFailOn          = ""
	// DefaultEOLWarnMonths is the lookahead window (months) for the
	// aggregator's EOL "warn" bucket. A runtime whose EOLDate falls
	// within the next N months is classified "warn" (vs. "supported").
	// 0 disables the warn bucket entirely.
	DefaultEOLWarnMonths = 6
	// DefaultLang is the canonical fallback locale (PRD §i18n AC-007).
	// English is always shipped and always passes locale-load — so any
	// unknown / unset value falls back here with a stderr warning.
	DefaultLang = "en"

	// DefaultConfigPath is the path config.Load probes when the caller
	// did not pass an explicit --config flag. A missing file at this
	// path is NOT an error (zero-config UX); a missing file at an
	// explicit --config path IS an error (AC-014).
	DefaultConfigPath = "libscan.ini"
)

// DefaultIgnoreDirs are the directory names skipped during the scan
// walk by default. Kept as a slice (not a string) so callers don't
// have to re-parse the comma-separated form.
var DefaultIgnoreDirs = []string{"vendor", "node_modules", "dist"}

// DefaultEOLMappings are the built-in (ecosystem:name → endoflife.date
// product id) mappings. Users can extend or override these via the
// [eol_mapping] INI section. The cycle is always derived from the
// package version at lookup time (MAJOR.MINOR), so this map only
// names the product identifier.
//
// To opt out of a built-in mapping, set the key to an empty value
// in the user .ini (e.g. `npm:react =`).
var DefaultEOLMappings = map[string]string{
	"composer:laravel/framework":     "laravel",
	"composer:yiisoft/yii2":          "yii",
	"composer:codeigniter/framework": "codeigniter",
	"npm:next":                       "nextjs",
	"npm:nuxt":                       "nuxt",
	"npm:react":                      "react",
}

// validFormats enumerates the report formats accepted by --format /
// [output] format. Kept in this file so adding a new renderer is a
// one-line change.
var validFormats = map[string]struct{}{
	"text": {},
	"json": {},
	"docx": {},
	"pdf":  {},
}

// validColors enumerates accepted [output] color modes.
var validColors = map[string]struct{}{
	"auto":   {},
	"always": {},
	"never":  {},
}

// validLanguages enumerates UI / report locales. MUST stay in sync
// with src/internal/i18n/locales/*.json — adding a new locale here
// without shipping the JSON will fail i18n.Load at runtime. Unknown
// values do NOT hard-fail config validation; they fall back to
// DefaultLang with a stderr warning (PRD §i18n AC-007).
var validLanguages = map[string]struct{}{
	"en": {},
	"ja": {},
	"vi": {},
}

// Defaults returns a fully-populated Config with PRD §8 default
// values. Used as the starting point for Load so any key missing
// from the user's .ini transparently falls back to a sensible
// default.
func Defaults() *Config {
	ignore := make([]string, len(DefaultIgnoreDirs))
	copy(ignore, DefaultIgnoreDirs)
	return &Config{
		Scan: ScanConfig{
			Path:           DefaultScanPath,
			Ignore:         ignore,
			FollowSymlinks: DefaultFollowSymlinks,
		},
		Output: OutputConfig{
			Format: DefaultFormat,
			Output: DefaultOutput,
			Color:  DefaultColor,
			Lang:   DefaultLang,
		},
		Network: NetworkConfig{
			TimeoutSeconds:      DefaultTimeoutSeconds,
			RetryCount:          DefaultRetryCount,
			RetryBackoffSeconds: DefaultRetryBackoffSec,
			WorkerPoolSize:      DefaultWorkerPoolSize,
		},
		Sources: SourcesConfig{
			OSVEndpoint:       DefaultOSVEndpoint,
			PackagistEndpoint: DefaultPackagistEP,
			NPMEndpoint:       DefaultNPMEndpoint,
			EndoflifeEndpoint: DefaultEndoflifeEP,
			EPSSEndpoint:      DefaultEPSSEndpoint,
			KEVEndpoint:       DefaultKEVEndpoint,
		},
		Report: ReportConfig{
			IncludeLowSeverity: DefaultIncludeLow,
			IncludeNoCVE:       DefaultIncludeNoCVE,
			BlockCVSS:          DefaultBlockCVSS,
			WarnCVSS:           DefaultWarnCVSS,
			OfflineSkipEnrich:  DefaultOfflineSkip,
			FailOn:             DefaultFailOn,
			EOLWarnMonths:      DefaultEOLWarnMonths,
		},
		EOLMappings: cloneEOLMappings(DefaultEOLMappings),
	}
}

// cloneEOLMappings returns a deep copy of m so callers (and Defaults
// callers in particular) can mutate the result without leaking edits
// into the package-level DefaultEOLMappings.
func cloneEOLMappings(m map[string]string) EOLMappings {
	out := make(EOLMappings, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
