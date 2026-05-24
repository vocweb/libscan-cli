// Package yarn parses Yarn lockfiles (yarn.lock) for the npm
// ecosystem.
//
// Two on-disk formats exist:
//
//   - Yarn Classic (v1): a custom, INI-ish text format introduced by
//     yarnpkg/yarn. Header line is "# yarn lockfile v1".
//   - Yarn Berry (v2+, v3, v4): a constrained YAML 1.2 subset. The
//     tell-tale marker is a top-level "__metadata:" block.
//
// This package detects the format by scanning a short prefix and
// dispatches to a format-specific parser. Both parsers emit
// types.Package values with Ecosystem == EcosystemNPM.
//
// The parser is stateless and safe for concurrent use.
package yarn

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/vocweb/libscan-cli/src/internal/parser"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// lockFileName is the only basename this parser claims.
const lockFileName = "yarn.lock"

// yarnParser implements parser.Parser for yarn.lock files of either
// format generation.
type yarnParser struct{}

// New returns a Parser that handles yarn.lock files (v1 and Berry).
func New() parser.Parser { return yarnParser{} }

// Match returns true only for the literal basename "yarn.lock".
func (yarnParser) Match(filename string) bool {
	return filepath.Base(filename) == lockFileName
}

// Ecosystem returns types.EcosystemNPM.
func (yarnParser) Ecosystem() types.Ecosystem { return types.EcosystemNPM }

// Parse reads the yarn.lock at path, detects whether it's v1 or Berry,
// and dispatches to the appropriate parser. Errors are wrapped with
// the file path and detected format so callers can surface a useful
// message (AC-012).
func (yarnParser) Parse(path string) ([]types.Package, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("yarn: open %q: %w", path, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("yarn: stat %q: %w", path, err)
	}
	if fi.Size() > parser.MaxLockFileSize {
		return nil, fmt.Errorf("yarn: %q exceeds %d bytes", path, parser.MaxLockFileSize)
	}
	if fi.Size() == 0 {
		return nil, fmt.Errorf("yarn: %q is empty", path)
	}

	// Cap defensively; the scanner cap is the source of truth but
	// parsers must not trust the caller.
	lr := io.LimitReader(f, parser.MaxLockFileSize+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, fmt.Errorf("yarn: read %q: %w", path, err)
	}

	switch detectFormat(data) {
	case formatV1:
		pkgs, err := parseV1(data)
		if err != nil {
			return nil, fmt.Errorf("yarn: parse v1 %q: %w", path, err)
		}
		return finalize(pkgs, path), nil
	case formatBerry:
		pkgs, err := parseBerry(data)
		if err != nil {
			return nil, fmt.Errorf("yarn: parse berry %q: %w", path, err)
		}
		return finalize(pkgs, path), nil
	default:
		return nil, fmt.Errorf("yarn: %q: unable to determine lockfile format (missing v1 header and __metadata marker)", path)
	}
}

// format enumerates the recognised yarn.lock generations.
type format int

const (
	formatUnknown format = iota
	formatV1
	formatBerry
)

// detectFormat scans the first ~8 KiB of the lockfile for the
// canonical v1 header comment or the Berry "__metadata:" key. Both
// markers are stable across all known yarn releases.
func detectFormat(data []byte) format {
	// Limit detection window: a real yarn.lock places these markers
	// in the first few hundred bytes; scanning the whole file would
	// be wasteful for a malformed input.
	const window = 8 * 1024
	head := data
	if len(head) > window {
		head = head[:window]
	}
	if bytes.Contains(head, []byte("# yarn lockfile v1")) {
		return formatV1
	}
	// Berry's __metadata block is mandatory and always at the top
	// level. Match it at the start of a line to avoid false hits
	// inside quoted strings.
	if bytes.HasPrefix(head, []byte("__metadata:")) ||
		bytes.Contains(head, []byte("\n__metadata:")) {
		return formatBerry
	}
	return formatUnknown
}

// rawEntry is the intermediate representation emitted by the v1 / Berry
// parsers before final normalization. Keys is the comma-separated list
// of "name@range" descriptors that share a single resolved version.
type rawEntry struct {
	Keys    []string
	Version string
}

// finalize converts rawEntry values into types.Package values, applying
// dedup by (name, resolved version) and tagging each with the source
// lock file path.
func finalize(entries []rawEntry, path string) []types.Package {
	out := make([]types.Package, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		version := strings.TrimSpace(e.Version)
		if version == "" {
			continue
		}
		// Each entry may share a resolved version across multiple
		// descriptor keys (e.g. "foo@^1.0.0, foo@^1.2.0:"). The
		// package name is identical across those keys, so we read
		// it from the first descriptor.
		for _, k := range e.Keys {
			name := descriptorName(k)
			if name == "" {
				continue
			}
			dedupKey := name + "@" + version
			if _, ok := seen[dedupKey]; ok {
				continue
			}
			seen[dedupKey] = struct{}{}
			out = append(out, types.Package{
				Name:      name,
				Version:   version,
				Ecosystem: types.EcosystemNPM,
				LockFile:  path,
			})
			// One Package per resolved (name, version); the
			// remaining descriptors in this entry are aliases
			// for the same package, so break after the first.
			break
		}
	}
	return out
}

// descriptorName extracts the package name from a yarn descriptor
// such as `foo@^1.0.0`, `@scope/foo@npm:1.2.3`, or `foo@workspace:.`.
// It handles scoped packages (leading "@") and Berry's protocol
// prefix in the range portion. Returns the empty string for inputs
// that don't look like a descriptor.
func descriptorName(desc string) string {
	desc = strings.TrimSpace(desc)
	// Strip surrounding quotes (v1 quotes keys with special chars).
	desc = strings.Trim(desc, `"`)
	desc = strings.TrimSpace(desc)
	if desc == "" {
		return ""
	}
	// Scoped packages start with "@" and contain a second "@"
	// separating name from range. Bare packages have exactly one
	// "@" (the range separator).
	if strings.HasPrefix(desc, "@") {
		// Find the second "@".
		idx := strings.Index(desc[1:], "@")
		if idx < 0 {
			// No range separator — treat the whole thing as a
			// name (defensive; real lockfiles always carry a
			// range).
			return desc
		}
		return desc[:idx+1]
	}
	if idx := strings.Index(desc, "@"); idx > 0 {
		return desc[:idx]
	}
	return desc
}
