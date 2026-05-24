// Package scanner walks a project tree and emits the lock files it
// finds, one LockFile per supported manifest. It is the first
// pipeline stage after config and feeds the parser stage.
//
// Design notes:
//
//   - filepath.WalkDir is used (not Walk) so we can prune ignored
//     directories with fs.SkipDir without paying the lstat cost on
//     every child.
//   - Symlinks are NOT followed by default (PRD AC-015). When the
//     walker hands us a symlink entry, we inspect it with os.Lstat
//     and skip it entirely unless ScanConfig.FollowSymlinks is true.
//     Even when following is on, we only follow links that point at
//     regular files (never directories) to keep loop-detection
//     trivial.
//   - Files larger than MaxLockFileSize (50 MB, PRD §12) are skipped
//     with a warning on stderr — a hostile or runaway lock file must
//     not OOM the scanner.
//   - Permission errors on individual entries are logged and skipped
//     so a single unreadable subtree never aborts the whole scan.
package scanner

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/vocweb/libscan-cli/src/internal/config"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// MaxLockFileSize caps the size of a lock file we are willing to
// process (PRD §12, 50 MB). Larger files are skipped with a warning.
const MaxLockFileSize int64 = 50 * 1024 * 1024

// LockFile is a single lock file discovered by Walk.
type LockFile struct {
	// Path is the absolute (or as-supplied) path to the file.
	Path string
	// Basename is the file name (e.g. "composer.lock").
	Basename string
	// Ecosystem is the package ecosystem implied by Basename. Yarn
	// and pnpm both belong to types.EcosystemNPM in v1.
	Ecosystem types.Ecosystem
}

// supportedLockFiles maps a basename to its ecosystem. Centralising
// the table keeps detection and ecosystem-mapping consistent.
var supportedLockFiles = map[string]types.Ecosystem{
	"composer.lock":     types.EcosystemComposer,
	"package-lock.json": types.EcosystemNPM,
	"yarn.lock":         types.EcosystemNPM,
	"pnpm-lock.yaml":    types.EcosystemNPM,
}

// EcosystemFor reports the ecosystem of a lock file basename and
// whether the basename is supported. It is exported so the CLI /
// parser dispatcher can re-use the same mapping.
func EcosystemFor(basename string) (types.Ecosystem, bool) {
	eco, ok := supportedLockFiles[basename]
	return eco, ok
}

// warnf is the stderr sink for non-fatal warnings. A package-level
// variable so tests can capture output.
var warnf = func(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "scanner: "+format+"\n", args...)
}

// Walk walks cfg.Scan.Path and returns every supported lock file
// found beneath it. The returned slice is never nil; an empty path
// or an empty tree yields []LockFile{}, nil (AC-011 is handled at
// the CLI layer; here we simply return empty).
//
// Errors from the walker are returned only when the root itself is
// unreadable; per-entry errors are logged via warnf and skipped.
func Walk(cfg *config.Config) ([]LockFile, error) {
	out := []LockFile{}
	if cfg == nil {
		return out, errors.New("scanner: nil config")
	}
	root := cfg.Scan.Path
	if root == "" {
		return out, nil
	}

	// Validate that the root exists and is a directory before
	// walking. filepath.WalkDir would surface this on the first
	// call to the walk func, but doing it up-front gives us a
	// clearer error message.
	rootInfo, err := os.Lstat(root)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return out, fmt.Errorf("scanner: scan path %q does not exist", root)
		}
		return out, fmt.Errorf("scanner: stat %q: %w", root, err)
	}
	if !rootInfo.IsDir() {
		return out, fmt.Errorf("scanner: scan path %q is not a directory", root)
	}

	ignore := ignoreSet(cfg.Scan.Ignore)
	followSymlinks := cfg.Scan.FollowSymlinks

	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// Permission errors on a directory are reported and
			// pruned; on a file they are reported and skipped.
			if errors.Is(err, fs.ErrPermission) {
				warnf("permission denied: %s", path)
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			// Other transient errors: warn and try to continue
			// rather than aborting the whole scan.
			warnf("walk %s: %v", path, err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		// The root itself: keep walking, never skip.
		if path == root {
			return nil
		}

		name := d.Name()

		if d.IsDir() {
			if _, skip := ignore[name]; skip {
				return fs.SkipDir
			}
			return nil
		}

		// Non-directory entry. Symlinks reach us as a DirEntry
		// whose Type() has ModeSymlink set; WalkDir does NOT
		// follow them. Decide based on cfg.
		if d.Type()&fs.ModeSymlink != 0 {
			if !followSymlinks {
				return nil
			}
			// Following enabled: only accept symlinks that
			// resolve to a regular file. Skip dangling links
			// and links pointing at directories (to avoid the
			// loop-detection burden in v1).
			target, statErr := os.Stat(path)
			if statErr != nil {
				warnf("dangling symlink %s: %v", path, statErr)
				return nil
			}
			if !target.Mode().IsRegular() {
				return nil
			}
			if lf, ok := classify(path, name, target.Size()); ok {
				out = append(out, lf)
			}
			return nil
		}

		if !d.Type().IsRegular() {
			return nil
		}

		eco, supported := supportedLockFiles[name]
		if !supported {
			return nil
		}

		info, infoErr := d.Info()
		if infoErr != nil {
			warnf("stat %s: %v", path, infoErr)
			return nil
		}
		if info.Size() > MaxLockFileSize {
			warnf("skipping %s: size %d bytes exceeds cap of %d", path, info.Size(), MaxLockFileSize)
			return nil
		}

		out = append(out, LockFile{
			Path:      path,
			Basename:  name,
			Ecosystem: eco,
		})
		_ = eco
		return nil
	})
	if walkErr != nil {
		return out, fmt.Errorf("scanner: walk %q: %w", root, walkErr)
	}
	return out, nil
}

// classify is the symlink-follow companion of the main detection
// block: given a path, basename, and resolved size, it returns a
// LockFile when basename is supported and size is within the cap.
func classify(path, name string, size int64) (LockFile, bool) {
	eco, ok := supportedLockFiles[name]
	if !ok {
		return LockFile{}, false
	}
	if size > MaxLockFileSize {
		warnf("skipping %s: size %d bytes exceeds cap of %d", path, size, MaxLockFileSize)
		return LockFile{}, false
	}
	return LockFile{Path: path, Basename: name, Ecosystem: eco}, true
}

// ignoreSet normalises the configured ignore list into a lookup
// map. Entries are matched against the directory basename so the
// user writes `node_modules` (not a path).
func ignoreSet(list []string) map[string]struct{} {
	set := make(map[string]struct{}, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		set[s] = struct{}{}
	}
	return set
}

// Compile-time assertion that io.Discard satisfies io.Writer; kept
// so future refactors that route warnf through an io.Writer don't
// need an extra import.
var _ io.Writer = io.Discard
