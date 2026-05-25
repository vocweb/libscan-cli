// Package manifest reads dependency-manifest files (composer.json, package.json)
// sibling to a lockfile to determine which installed packages are direct
// dependencies (declared by the project) vs transitive (pulled in by others).
//
// Behavior contract (see task T06 / blueprint §9, §16):
//   - Missing sibling manifest (orphan lockfile) returns (nil, nil) — NOT an error.
//   - Unknown lockfile basename returns (nil, nil) — graceful no-op.
//   - Malformed JSON returns (nil, err).
//   - Both runtime and dev sections are merged into the DirectDeps set
//     (require + require-dev for composer; dependencies + devDependencies for npm).
//
// Only the Go standard library is used.
package manifest

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// DirectDeps maps a package name (as declared in the manifest) to true.
// Membership in the map means "the project directly declares this package".
type DirectDeps map[string]bool

// Reader reads a sibling manifest given a lockfile path and returns the set
// of directly-declared package names.
type Reader interface {
	Read(lockFilePath string) (DirectDeps, error)
}

// NewReader returns a composite Reader that dispatches on the lockfile
// basename. Unknown lockfile types resolve to a no-op (nil, nil).
func NewReader() Reader {
	return &compositeReader{}
}

type compositeReader struct{}

// manifestSpec describes how to locate and parse a sibling manifest for a
// given lockfile.
type manifestSpec struct {
	manifestName string   // sibling file name (e.g. "composer.json")
	jsonKeys     []string // top-level JSON keys to merge as direct deps
}

// lockfileTable is the resolution table from task spec §1.
var lockfileTable = map[string]manifestSpec{
	"composer.lock":     {manifestName: "composer.json", jsonKeys: []string{"require", "require-dev"}},
	"package-lock.json": {manifestName: "package.json", jsonKeys: []string{"dependencies", "devDependencies"}},
	"yarn.lock":         {manifestName: "package.json", jsonKeys: []string{"dependencies", "devDependencies"}},
	"pnpm-lock.yaml":    {manifestName: "package.json", jsonKeys: []string{"dependencies", "devDependencies"}},
}

func (c *compositeReader) Read(lockFilePath string) (DirectDeps, error) {
	if lockFilePath == "" {
		return nil, nil
	}

	base := filepath.Base(lockFilePath)
	spec, ok := lockfileTable[base]
	if !ok {
		// Unknown lockfile basename — graceful no-op (AC: unknown → nil, nil).
		return nil, nil
	}

	// Path traversal safety: anchor sibling manifest in the same directory as
	// the lockfile. filepath.Dir + filepath.Base guarantees the resolved
	// manifest cannot escape the lockfile's directory regardless of what
	// `..` segments appear in lockFilePath.
	dir := filepath.Dir(lockFilePath)
	manifestPath := filepath.Join(dir, spec.manifestName)

	data, err := os.ReadFile(manifestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Orphan lockfile — sibling manifest missing. AC-011: (nil, nil).
			return nil, nil
		}
		return nil, fmt.Errorf("manifest: read %s: %w", manifestPath, err)
	}

	// Tolerant parse — extra fields ignored by map[string]interface{}.
	var root map[string]interface{}
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("manifest: parse %s: %w", manifestPath, err)
	}

	deps := DirectDeps{}
	for _, key := range spec.jsonKeys {
		raw, ok := root[key]
		if !ok || raw == nil {
			continue
		}
		section, ok := raw.(map[string]interface{})
		if !ok {
			// Section present but wrong shape (e.g. an array or string) —
			// skip silently rather than fail the whole read; other sections
			// may still be valid.
			continue
		}
		for name := range section {
			if name == "" {
				continue
			}
			deps[name] = true
		}
	}

	if len(deps) == 0 {
		// Manifest existed but declared no dependencies — return an empty
		// (non-nil) map so callers can distinguish "no manifest" (nil) from
		// "manifest exists but empty" (len 0).
		return deps, nil
	}
	return deps, nil
}
