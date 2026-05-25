// Package i18n provides translation lookup for libscan-cli renderers.
//
// Locale files are embedded at build time from locales/*.json. The Translator
// is immutable after Load and safe for concurrent reads.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

//go:embed locales/*.json
var localesFS embed.FS

// Translator holds resolved primary + fallback locale maps.
// It is immutable after Load and safe for concurrent reads.
type Translator struct {
	lang     string
	primary  map[string]string
	fallback map[string]string
}

// Load parses the embedded locale file for lang. Unknown lang returns a
// Translator that uses en as both primary and fallback, and writes a single
// warning line to stderr. The returned *Translator is never nil unless error
// is non-nil. Error is returned only when en.json itself is corrupt or
// missing from the embedded FS (a build-time invariant).
func Load(lang string) (*Translator, error) {
	fallback, err := readLocale("en")
	if err != nil {
		return nil, fmt.Errorf("i18n: load fallback en.json: %w", err)
	}

	lang = strings.ToLower(strings.TrimSpace(lang))
	if lang == "" {
		lang = "en"
	}

	if lang == "en" {
		return &Translator{lang: "en", primary: fallback, fallback: fallback}, nil
	}

	primary, err := readLocale(lang)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: unknown lang %q, falling back to \"en\" (supported: en, ja, vi)\n", lang)
		return &Translator{lang: "en", primary: fallback, fallback: fallback}, nil
	}

	return &Translator{lang: lang, primary: primary, fallback: fallback}, nil
}

// readLocale reads and parses a single embedded locale JSON file.
func readLocale(lang string) (map[string]string, error) {
	path := "locales/" + lang + ".json"
	data, err := fs.ReadFile(localesFS, path)
	if err != nil {
		return nil, err
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("i18n: parse %s: %w", path, err)
	}
	if len(m) == 0 {
		return nil, fmt.Errorf("i18n: %s contains no keys", path)
	}
	return m, nil
}

// T returns the translated string for key with optional sprintf-style args.
// Lookup order: primary → fallback (en) → key literal. An empty string is
// treated as missing so we fall through to the next layer. The key literal
// is returned as a debug-friendly last resort so callers never see "".
func (t *Translator) T(key string, args ...any) string {
	v, ok := t.primary[key]
	if !ok || v == "" {
		v, ok = t.fallback[key]
	}
	if !ok || v == "" {
		v = key
	}
	if len(args) > 0 {
		return fmt.Sprintf(v, args...)
	}
	return v
}

// Lang returns the resolved active language code (post-fallback). Use this
// for JSON metadata.lang emission so consumers see what was actually used.
func (t *Translator) Lang() string {
	return t.lang
}
