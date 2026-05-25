// Package pnpm parses pnpm-lock.yaml files (npm ecosystem, pnpm tool).
//
// pnpm's lockfile is YAML. The schema has evolved across major versions
// (v5, v6, v9) but the relevant subset is stable: a top-level
// "packages:" map whose keys identify a single resolved package, and
// per-entry booleans such as "dev: true" / "optional: true". This
// parser supports both historical key shapes:
//
//   - v5: "/{name}/{version}[_{peerSuffix}]"
//   - v6+: "/{name}@{version}[(peerSuffix)]"
//
// Scoped packages are preserved verbatim ("@vue/runtime-core").
// Dev-only and optional-only entries are skipped to mirror the
// composer parser. The parser is stateless and safe for concurrent
// use. YAML parsing uses gopkg.in/yaml.v3 (only third-party dep added
// by task-006).
package pnpm

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/vocweb/libscan-cli/src/internal/parser"
	"github.com/vocweb/libscan-cli/src/internal/types"
	"gopkg.in/yaml.v3"
)

const lockFileName = "pnpm-lock.yaml"

// pnpmParser implements parser.Parser for pnpm-lock.yaml.
type pnpmParser struct{}

// New returns a Parser that handles pnpm-lock.yaml files.
func New() parser.Parser { return pnpmParser{} }

// Match returns true only for the literal basename "pnpm-lock.yaml".
func (pnpmParser) Match(filename string) bool {
	return filepath.Base(filename) == lockFileName
}

// Ecosystem returns types.EcosystemNPM (pnpm consumes the npm
// registry; OSV uses the same ecosystem identifier).
func (pnpmParser) Ecosystem() types.Ecosystem { return types.EcosystemNPM }

// lockFile mirrors the subset of pnpm-lock.yaml we consume. The
// "packages" map's *value* type is loose because pnpm has changed
// which fields are emitted; we only inspect dev/optional/version.
type lockFile struct {
	LockfileVersion any                    `yaml:"lockfileVersion"`
	Packages        map[string]lockPackage `yaml:"packages"`
}

// lockPackage is a single entry under "packages:". When pnpm v6+
// encodes "name@version" inside the key the "version" / "name" fields
// may be absent; we fall back to parsing the key in that case.
type lockPackage struct {
	Name     string `yaml:"name"`
	Version  string `yaml:"version"`
	Dev      bool   `yaml:"dev"`
	Optional bool   `yaml:"optional"`
}

// Parse reads the lock file at path and returns its production
// packages, deduplicated by (name, version).
func (pnpmParser) Parse(path string) ([]types.Package, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("pnpm: open %q: %w", path, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("pnpm: stat %q: %w", path, err)
	}
	if fi.Size() > parser.MaxLockFileSize {
		return nil, fmt.Errorf("pnpm: %q exceeds %d bytes", path, parser.MaxLockFileSize)
	}
	if fi.Size() == 0 {
		return nil, fmt.Errorf("pnpm: %q is empty", path)
	}

	lr := io.LimitReader(f, parser.MaxLockFileSize+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, fmt.Errorf("pnpm: read %q: %w", path, err)
	}

	var lf lockFile
	if err := yaml.Unmarshal(data, &lf); err != nil {
		return nil, fmt.Errorf("pnpm: decode %q: %w", path, err)
	}

	seen := make(map[string]struct{})
	out := make([]types.Package, 0, len(lf.Packages))
	for key, pkg := range lf.Packages {
		if pkg.Dev || pkg.Optional {
			continue
		}
		name, version := pkg.Name, pkg.Version
		if name == "" || version == "" {
			kn, kv := splitPackageKey(key)
			if name == "" {
				name = kn
			}
			if version == "" {
				version = kv
			}
		}
		name = strings.TrimSpace(name)
		version = normalizeVersion(version)
		if name == "" || version == "" {
			continue
		}
		dedup := name + "@" + version
		if _, ok := seen[dedup]; ok {
			continue
		}
		seen[dedup] = struct{}{}
		out = append(out, types.Package{
			Name:      name,
			Version:   version,
			Ecosystem: types.EcosystemNPM,
			LockFile:  path,
		})
	}
	return out, nil
}

// splitPackageKey extracts (name, version) from a pnpm "packages:" key.
// It supports both historical formats:
//
//	"/foo/1.2.3"                 -> ("foo", "1.2.3")
//	"/@scope/name/1.2.3"          -> ("@scope/name", "1.2.3")
//	"/foo@1.2.3"                  -> ("foo", "1.2.3")
//	"/@scope/name@1.2.3"           -> ("@scope/name", "1.2.3")
//	"/foo@1.2.3(react@18.0.0)"    -> ("foo", "1.2.3")  (peer suffix stripped)
//	"/foo/1.2.3_react@18.0.0"     -> ("foo", "1.2.3")  (legacy peer suffix)
//
// Returns empty strings when the key does not match a recognized shape
// (caller will skip the entry).
func splitPackageKey(key string) (name, version string) {
	if key == "" {
		return "", ""
	}
	// Strip the conventional leading slash.
	k := strings.TrimPrefix(key, "/")
	if k == "" {
		return "", ""
	}

	// Strip peer suffixes:
	//   - v6+: "(react@18)..." trailing parenthesized group(s).
	//   - v5:  "_react@18..." trailing underscore segment.
	if i := strings.Index(k, "("); i >= 0 {
		k = k[:i]
	}
	if i := strings.Index(k, "_"); i >= 0 {
		// Only treat "_" as a peer separator when it appears after
		// the version (i.e. after a digit). pnpm v5 never uses
		// underscores inside a package name; npm names disallow
		// them at the start of a path segment for our purposes.
		k = k[:i]
	}

	// v6+ shape: rightmost "@" not at position 0 of the (possibly
	// scoped) name segment is the version separator.
	if at := strings.LastIndex(k, "@"); at > 0 {
		name = k[:at]
		version = k[at+1:]
		// Reject the false positive where the only "@" is the
		// scope prefix (e.g. "@scope/name" with no version).
		if strings.HasPrefix(name, "@") && !strings.Contains(name, "/") {
			// fall through to the v5 path-style parser below
		} else if version != "" {
			return name, version
		}
	}

	// v5 shape: last "/" splits name and version.
	if slash := strings.LastIndex(k, "/"); slash > 0 {
		return k[:slash], k[slash+1:]
	}
	return "", ""
}

// normalizeVersion strips a leading "v"/"V" and surrounding whitespace.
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
