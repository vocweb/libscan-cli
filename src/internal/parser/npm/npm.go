// Package npm parses package-lock.json files (npm ecosystem).
//
// npm produces three on-disk schemas controlled by the top-level
// "lockfileVersion" integer:
//
//   - v1 (npm 5/6): nested "dependencies" tree, keyed by package name.
//   - v2 (npm 7):   both legacy "dependencies" and the flat "packages"
//     map are emitted; we prefer "packages" when present.
//   - v3 (npm 7+):  only the flat "packages" map. Keys are the package
//     install path beginning with "node_modules/"; the root project is
//     the empty key "".
//
// The parser deduplicates (name, version) pairs across the tree and
// returns one types.Package per unique pair. Dev-only entries are
// skipped to mirror the composer parser's "production only" policy
// (blueprint §6). The parser is stateless and safe for concurrent use.
package npm

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/vocweb/libscan-cli/src/internal/parser"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

const lockFileName = "package-lock.json"

// npmParser implements parser.Parser for package-lock.json.
type npmParser struct{}

// New returns a Parser that handles package-lock.json files.
func New() parser.Parser { return npmParser{} }

// Match returns true only for the literal basename "package-lock.json".
// "npm-shrinkwrap.json" shares the same schema but is intentionally
// excluded here; the scanner can register a separate matcher if needed.
func (npmParser) Match(filename string) bool {
	return filepath.Base(filename) == lockFileName
}

// Ecosystem returns types.EcosystemNPM.
func (npmParser) Ecosystem() types.Ecosystem { return types.EcosystemNPM }

// lockFile is the union of fields we care about across v1/v2/v3. All
// fields are optional; the active schema is chosen at runtime from
// LockfileVersion plus presence of Packages.
type lockFile struct {
	LockfileVersion int                    `json:"lockfileVersion"`
	Packages        map[string]lockPackage `json:"packages"`
	Dependencies    map[string]lockDep     `json:"dependencies"`
}

// lockPackage describes a v2/v3 "packages" entry. The empty key (root)
// is identified by Name being empty and is skipped.
type lockPackage struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Dev      bool   `json:"dev"`
	DevOpt   bool   `json:"devOptional"`
	Optional bool   `json:"optional"`
	Link     bool   `json:"link"`
	// Peer entries describe peer relationships only; they have no
	// resolved version of their own when standalone.
	Peer bool `json:"peer"`
}

// lockDep is a v1 "dependencies" entry. The schema is recursive:
// transitive dependencies live under Dependencies.
type lockDep struct {
	Version      string             `json:"version"`
	Dev          bool               `json:"dev"`
	Optional     bool               `json:"optional"`
	Dependencies map[string]lockDep `json:"dependencies"`
}

// Parse reads the lock file at path and returns the production
// packages it declares. Returned packages are deduplicated by
// (name, version). Errors from I/O, oversize files, or malformed JSON
// are wrapped with the file path.
func (npmParser) Parse(path string) ([]types.Package, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("npm: open %q: %w", path, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("npm: stat %q: %w", path, err)
	}
	if fi.Size() > parser.MaxLockFileSize {
		return nil, fmt.Errorf("npm: %q exceeds %d bytes", path, parser.MaxLockFileSize)
	}
	if fi.Size() == 0 {
		return nil, fmt.Errorf("npm: %q is empty", path)
	}

	lr := io.LimitReader(f, parser.MaxLockFileSize+1)
	dec := json.NewDecoder(lr)

	var lf lockFile
	if err := dec.Decode(&lf); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("npm: %q: empty or truncated JSON", path)
		}
		return nil, fmt.Errorf("npm: decode %q: %w", path, err)
	}

	// Dedup keyed on "name@version" to collapse duplicates that
	// appear at multiple node_modules paths (very common in v1).
	seen := make(map[string]struct{})
	out := make([]types.Package, 0)

	add := func(name, version string) {
		name = strings.TrimSpace(name)
		version = normalizeVersion(version)
		if name == "" || version == "" {
			return
		}
		key := name + "@" + version
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, types.Package{
			Name:      name,
			Version:   version,
			Ecosystem: types.EcosystemNPM,
			LockFile:  path,
		})
	}

	// Prefer the flat "packages" map when present (v2 + v3). v2 also
	// carries the legacy "dependencies" tree; ignoring it here is
	// correct because the flat map is the source of truth in v2.
	switch {
	case len(lf.Packages) > 0:
		for key, pkg := range lf.Packages {
			// Skip the root project entry (empty key) and any
			// dev/optional/peer/link-only nodes.
			if key == "" || pkg.Link {
				continue
			}
			if pkg.Dev || pkg.DevOpt || pkg.Optional || pkg.Peer {
				continue
			}
			name := pkg.Name
			if name == "" {
				name = nameFromPackagesKey(key)
			}
			add(name, pkg.Version)
		}
	case len(lf.Dependencies) > 0:
		walkV1(lf.Dependencies, add)
	default:
		// Empty lock files are valid (project with no deps).
	}

	return out, nil
}

// walkV1 recursively visits the v1 "dependencies" tree, invoking add
// for each non-dev, non-optional entry.
func walkV1(deps map[string]lockDep, add func(name, version string)) {
	for name, dep := range deps {
		if !dep.Dev && !dep.Optional {
			add(name, dep.Version)
		}
		// Always recurse: a transitive prod dependency of a dev
		// entry is still a dev dependency, but a transitive dep
		// of a prod entry may itself be prod even if the npm
		// writer omitted the flag at the inner level. Filtering
		// per node (above) keeps the result correct.
		if len(dep.Dependencies) > 0 {
			if dep.Dev || dep.Optional {
				// Children of a dev/optional root are always
				// dev/optional themselves per npm semantics;
				// skip the whole subtree.
				continue
			}
			walkV1(dep.Dependencies, add)
		}
	}
}

// nameFromPackagesKey extracts the package name from a v2/v3 "packages"
// key. Keys look like "node_modules/foo" or
// "node_modules/@scope/name" or, for nested resolutions,
// "node_modules/foo/node_modules/@scope/bar". The name is the segment
// (or scoped pair) following the LAST "node_modules/" boundary.
func nameFromPackagesKey(key string) string {
	const marker = "node_modules/"
	idx := strings.LastIndex(key, marker)
	if idx < 0 {
		return ""
	}
	rest := key[idx+len(marker):]
	if rest == "" {
		return ""
	}
	if strings.HasPrefix(rest, "@") {
		// Scoped: "@scope/name[/...]"
		slash := strings.Index(rest, "/")
		if slash < 0 {
			// Malformed scoped key (no name after scope).
			return ""
		}
		// Take "@scope/" + first segment of remainder.
		tail := rest[slash+1:]
		if next := strings.Index(tail, "/"); next >= 0 {
			tail = tail[:next]
		}
		if tail == "" {
			return ""
		}
		return rest[:slash] + "/" + tail
	}
	if slash := strings.Index(rest, "/"); slash >= 0 {
		rest = rest[:slash]
	}
	return rest
}

// normalizeVersion strips a leading "v" / "V" prefix and surrounding
// whitespace. Some publishers tag with "v1.2.3" even though npm itself
// records bare semver.
func normalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if v[0] == 'v' || v[0] == 'V' {
		v = v[1:]
	}
	return strings.TrimSpace(v)
}
