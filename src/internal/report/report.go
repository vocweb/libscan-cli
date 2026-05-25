// Package report defines the Renderer interface implemented by every
// output format (text, json, docx, pdf).
//
// A Renderer is stateless and writes a fully-rendered ScanReport to an
// io.Writer chosen by the caller (stdout, file, both via io.MultiWriter).
// Callers decide where bytes go; renderers decide only how they look.
package report

import (
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/vocweb/libscan-cli/src/internal/config"
	"github.com/vocweb/libscan-cli/src/internal/i18n"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// Factory builds a Renderer bound to a translator. Each output-format
// package registers one Factory at package-init time so the orchestrator
// can dispatch by config.Output.Format without importing the renderer
// packages directly (avoids an import cycle: text/json/docx/pdf already
// import this package for the Renderer interface).
//
// Renderers that pre-date i18n may ignore the translator argument; once
// they are converted (T006/T007/T008/T011) they pass it into their
// internal renderer struct so all label/heading lookups go through
// i18n.Translator.T.
type Factory func(t *i18n.Translator) Renderer

var factories = map[string]Factory{}

// RegisterFactory wires a format name (e.g. "text", "json", "docx",
// "pdf") to its Factory. Intended to be called from each renderer
// package's init(); calling twice with the same name overwrites
// (the most-recently-registered wins, which is what tests want when
// they install a fake renderer for an output-format integration check).
func RegisterFactory(format string, f Factory) {
	if f == nil {
		return
	}
	factories[strings.ToLower(strings.TrimSpace(format))] = f
}

// Render is the orchestrator entry-point used by main / e2e. It loads
// the i18n.Translator for cfg.Output.Lang, picks the renderer for
// cfg.Output.Format from the factory registry, and writes the report
// to w. Unknown format returns an error before any bytes are written.
//
// i18n.Load itself never returns a non-nil error for unknown language —
// it falls back to English with a stderr warning — so the only
// translator-related error path here is a corrupt embedded en.json,
// which is a build-time invariant.
func Render(w io.Writer, rep types.ScanReport, cfg config.Config) error {
	t, err := i18n.Load(cfg.Output.Lang)
	if err != nil {
		return fmt.Errorf("report: load translator: %w", err)
	}
	r, err := PickRenderer(cfg.Output.Format, t)
	if err != nil {
		return err
	}
	return r.Render(w, rep)
}

// PickRenderer resolves a format name to a Renderer bound to t. It is
// exported so callers that already own a Translator (e.g. tests, the
// CLI's interactive summary path) can skip the i18n.Load step.
func PickRenderer(format string, t *i18n.Translator) (Renderer, error) {
	key := strings.ToLower(strings.TrimSpace(format))
	f, ok := factories[key]
	if !ok {
		return nil, fmt.Errorf("report: unknown output format %q (registered: %s)", format, registeredFormats())
	}
	return f(t), nil
}

// registeredFormats returns a sorted, comma-joined list of currently
// registered format names. Used only for error messages.
func registeredFormats() string {
	keys := make([]string, 0, len(factories))
	for k := range factories {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

// SeverityLabel returns the translated label for sev using the
// "severity.<lowercase>" key family in the locale files. Unknown or
// empty severities fall through to "severity.unknown" so the column
// never shows a raw enum value.
func SeverityLabel(t *i18n.Translator, sev types.Severity) string {
	key := "severity." + strings.ToLower(strings.TrimSpace(string(sev)))
	if strings.TrimSpace(string(sev)) == "" {
		key = "severity.unknown"
	}
	return t.T(key)
}

// VerdictLabel returns the translated label for a verdict Decision
// string ("BLOCK" / "REVIEW" / "SAFE"). Case-insensitive. Empty or
// unrecognized decisions fall through to the raw key so debugging is
// possible (consistent with i18n.Translator.T's last-resort fallback).
func VerdictLabel(t *i18n.Translator, decision string) string {
	d := strings.ToLower(strings.TrimSpace(decision))
	if d == "" {
		d = "unknown"
	}
	return t.T("verdict." + d)
}

// Renderer turns a ScanReport into a serialized representation.
//
// Implementations must be safe for concurrent use only when the
// underlying io.Writer is — the renderer itself holds no mutable state.
type Renderer interface {
	// Ext returns the file extension used when writing this format to
	// disk, without the leading dot (e.g. "txt", "json").
	Ext() string
	// Render serializes report to w. Implementations must produce
	// deterministic output for a given (report, renderer config) pair
	// so that golden-file tests are stable.
	Render(w io.Writer, report types.ScanReport) error
}

// UnknownSourceLabel is the section label used when a result has no
// associated lock file path. In practice the parser always sets it; the
// label exists so callers do not silently drop such rows.
const UnknownSourceLabel = "(unknown source)"

// FileGroup is one render section: all EnrichedResults that share a
// single source lock file. Label is the human-facing section title
// (a lock file basename, a relative path under the scan root, or
// UnknownSourceLabel).
type FileGroup struct {
	Label   string
	Results []types.EnrichedResult
}

// GroupByLockFile flattens rep.Ecosystems into per-lockfile groups so
// renderers can show one section per source file instead of one per
// ecosystem.
//
// Label resolution:
//   - LockFile == ""                              → UnknownSourceLabel
//   - LockFile absolute and lies under ScanPath   → forward-slash relative path
//   - otherwise                                   → filepath.Base(LockFile)
//
// When two distinct LockFile paths would collide on the same Label,
// both are promoted to their relative-under-ScanPath form (or the full
// path if no relative form exists) so each section remains addressable
// in monorepos with repeated basenames.
//
// Groups are returned sorted by Label ascending, with the UnknownSourceLabel
// group (if present) pinned to the end. Results within each group are
// returned in iteration order; callers that need a stable intra-group
// order must sort the slice themselves.
func GroupByLockFile(rep types.ScanReport) []FileGroup {
	buckets := make(map[string][]types.EnrichedResult)
	for _, eco := range rep.Ecosystems {
		for _, r := range eco {
			lf := r.Package.LockFile
			buckets[lf] = append(buckets[lf], r)
		}
	}
	if len(buckets) == 0 {
		return nil
	}

	labels := make(map[string]string, len(buckets))
	for p := range buckets {
		labels[p] = labelForLockFile(p, rep.ScanPath, false)
	}
	// Dedup: when distinct paths collide on the same basename label,
	// promote every colliding path to its relative-or-full-path form.
	byLabel := make(map[string][]string)
	for p, l := range labels {
		byLabel[l] = append(byLabel[l], p)
	}
	for l, paths := range byLabel {
		if l == UnknownSourceLabel || len(paths) <= 1 {
			continue
		}
		for _, p := range paths {
			labels[p] = labelForLockFile(p, rep.ScanPath, true)
		}
	}

	out := make([]FileGroup, 0, len(buckets))
	for p, results := range buckets {
		out = append(out, FileGroup{Label: labels[p], Results: results})
	}
	sort.Slice(out, func(i, j int) bool {
		li, lj := out[i].Label, out[j].Label
		if li == UnknownSourceLabel {
			return false
		}
		if lj == UnknownSourceLabel {
			return true
		}
		return li < lj
	})
	return out
}

// labelForLockFile computes the display label for a lock file path.
// When promote is true, basename collisions have already been detected
// and the caller wants the longest-available distinguishing label
// (relative path under ScanPath, or the full forward-slash path).
func labelForLockFile(lockFile, scanPath string, promote bool) string {
	if lockFile == "" {
		return UnknownSourceLabel
	}
	if scanPath != "" && filepath.IsAbs(lockFile) && filepath.IsAbs(scanPath) {
		if rel, err := filepath.Rel(scanPath, lockFile); err == nil {
			relSlash := filepath.ToSlash(rel)
			if !strings.HasPrefix(relSlash, "../") && relSlash != ".." {
				return relSlash
			}
		}
	}
	if promote {
		return filepath.ToSlash(lockFile)
	}
	return filepath.Base(lockFile)
}
