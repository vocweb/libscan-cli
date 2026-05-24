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
	DefaultIncludeLow      = true
	DefaultIncludeNoCVE    = true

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
		},
		Network: NetworkConfig{
			TimeoutSeconds:      DefaultTimeoutSeconds,
			RetryCount:          DefaultRetryCount,
			RetryBackoffSeconds: DefaultRetryBackoffSec,
			WorkerPoolSize:      DefaultWorkerPoolSize,
		},
		Sources: SourcesConfig{
			OSVEndpoint:        DefaultOSVEndpoint,
			PackagistEndpoint:  DefaultPackagistEP,
			NPMEndpoint:        DefaultNPMEndpoint,
			EndoflifeEndpoint:  DefaultEndoflifeEP,
		},
		Report: ReportConfig{
			IncludeLowSeverity: DefaultIncludeLow,
			IncludeNoCVE:       DefaultIncludeNoCVE,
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
