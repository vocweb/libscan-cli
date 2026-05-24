// Package composer parses composer.lock files (PHP / Packagist
// ecosystem).
//
// composer.lock is a JSON document produced by Composer. Only the
// top-level "packages" array (production dependencies) is consumed in
// v1; "packages-dev" is intentionally skipped per blueprint §6 and
// task-005. The parser is stateless and safe for concurrent use.
package composer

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

// lockFileName is the only basename this parser claims.
const lockFileName = "composer.lock"

// composerParser implements parser.Parser for composer.lock files.
type composerParser struct{}

// New returns a Parser that handles composer.lock files.
func New() parser.Parser { return composerParser{} }

// Match returns true only for the literal basename "composer.lock".
// Composer does not produce variants of this filename, so an exact
// match is correct and avoids accidentally consuming look-alikes
// (e.g. "composer.lock.bak").
func (composerParser) Match(filename string) bool {
	return filepath.Base(filename) == lockFileName
}

// Ecosystem returns types.EcosystemComposer.
func (composerParser) Ecosystem() types.Ecosystem { return types.EcosystemComposer }

// lockFile mirrors the subset of composer.lock fields we consume.
// Unknown fields are tolerated (forward-compat with future Composer
// versions). "packages-dev" is deliberately unparsed.
type lockFile struct {
	Packages []lockPackage `json:"packages"`
}

// lockPackage is a single entry inside the "packages" array. Only the
// minimal fields needed for vulnerability lookup are extracted.
type lockPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Parse reads the composer.lock file at path and returns the
// production packages it declares. Errors from I/O, oversize files,
// or malformed JSON are wrapped with the file path so the caller can
// surface a useful message (AC-012).
func (composerParser) Parse(path string) ([]types.Package, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("composer: open %q: %w", path, err)
	}
	defer f.Close()

	// Stat for an early size sanity check; the scanner already
	// enforces this but parsers must not trust the caller.
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("composer: stat %q: %w", path, err)
	}
	if fi.Size() > parser.MaxLockFileSize {
		return nil, fmt.Errorf("composer: %q exceeds %d bytes", path, parser.MaxLockFileSize)
	}
	if fi.Size() == 0 {
		return nil, fmt.Errorf("composer: %q is empty", path)
	}

	// Cap the reader as defense in depth in case Stat lied (e.g.
	// streaming filesystem). io.LimitReader returns io.EOF at the
	// cap, which the JSON decoder will surface as a parse error.
	lr := io.LimitReader(f, parser.MaxLockFileSize+1)

	dec := json.NewDecoder(lr)
	var lf lockFile
	if err := dec.Decode(&lf); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("composer: %q: empty or truncated JSON", path)
		}
		return nil, fmt.Errorf("composer: decode %q: %w", path, err)
	}

	// lf.Packages may be nil (missing key) — treat as empty, not an
	// error. composer.lock is allowed to declare zero production
	// dependencies.
	out := make([]types.Package, 0, len(lf.Packages))
	for _, p := range lf.Packages {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			// Skip entries with no name; a name-less package
			// is unusable downstream and likely a corrupted
			// lock file rather than a fatal scan error.
			continue
		}
		version := normalizeVersion(p.Version)
		if version == "" {
			// Same rationale: skip rather than abort. The
			// aggregator stage cannot query OSV without a
			// version string.
			continue
		}
		out = append(out, types.Package{
			Name:      name,
			Version:   version,
			Ecosystem: types.EcosystemComposer,
			LockFile:  path,
		})
	}
	return out, nil
}

// normalizeVersion strips a leading "v" / "V" prefix and surrounding
// whitespace. Composer occasionally records versions as "v1.2.3"; the
// downstream semver comparator expects bare numerics. Returns the
// empty string for inputs that are blank after trimming.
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
