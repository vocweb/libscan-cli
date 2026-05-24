package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/vocweb/libscan-cli/src/internal/config"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// captureWarn swaps the package-level warnf sink for a buffered
// recorder so tests can assert on warnings without polluting test
// output. It returns a cleanup closure plus a getter for collected
// lines.
func captureWarn(t *testing.T) (get func() []string, cleanup func()) {
	t.Helper()
	var mu sync.Mutex
	var lines []string
	orig := warnf
	warnf = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	return func() []string {
			mu.Lock()
			defer mu.Unlock()
			cp := make([]string, len(lines))
			copy(cp, lines)
			return cp
		}, func() {
			warnf = orig
		}
}

// newCfg builds a minimal config rooted at path with the standard
// ignore list. Tests can mutate the returned struct further.
func newCfg(path string, ignore []string, followSymlinks bool) *config.Config {
	return &config.Config{
		Scan: config.ScanConfig{
			Path:           path,
			Ignore:         ignore,
			FollowSymlinks: followSymlinks,
		},
	}
}

// sortedPaths returns just the relative paths of out, sorted, so
// assertions are stable across filesystems.
func sortedPaths(t *testing.T, root string, out []LockFile) []string {
	t.Helper()
	rel := make([]string, 0, len(out))
	for _, lf := range out {
		r, err := filepath.Rel(root, lf.Path)
		if err != nil {
			t.Fatalf("rel: %v", err)
		}
		rel = append(rel, filepath.ToSlash(r))
	}
	sort.Strings(rel)
	return rel
}

func writeFile(t *testing.T, path string, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestWalk_FindsSupportedLockFiles(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "composer.lock"), "{}")
	writeFile(t, filepath.Join(root, "frontend", "package-lock.json"), "{}")
	writeFile(t, filepath.Join(root, "frontend", "yarn.lock"), "")
	writeFile(t, filepath.Join(root, "services", "api", "pnpm-lock.yaml"), "")
	writeFile(t, filepath.Join(root, "README.md"), "hi")
	writeFile(t, filepath.Join(root, "frontend", "package.json"), "{}")

	cfg := newCfg(root, []string{"node_modules", "vendor", "dist", ".git"}, false)
	out, err := Walk(cfg)
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	got := sortedPaths(t, root, out)
	want := []string{
		"composer.lock",
		"frontend/package-lock.json",
		"frontend/yarn.lock",
		"services/api/pnpm-lock.yaml",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("paths mismatch:\n got %v\nwant %v", got, want)
	}

	// Spot-check ecosystem mapping.
	for _, lf := range out {
		switch lf.Basename {
		case "composer.lock":
			if lf.Ecosystem != types.EcosystemComposer {
				t.Errorf("composer.lock ecosystem = %q", lf.Ecosystem)
			}
		case "package-lock.json", "yarn.lock", "pnpm-lock.yaml":
			if lf.Ecosystem != types.EcosystemNPM {
				t.Errorf("%s ecosystem = %q", lf.Basename, lf.Ecosystem)
			}
		}
	}
}

func TestWalk_IgnoresConfiguredDirectories(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "package-lock.json"), "{}")
	// These should be pruned.
	writeFile(t, filepath.Join(root, "node_modules", "lodash", "package-lock.json"), "{}")
	writeFile(t, filepath.Join(root, "vendor", "composer.lock"), "{}")
	writeFile(t, filepath.Join(root, "dist", "yarn.lock"), "")
	writeFile(t, filepath.Join(root, ".git", "package-lock.json"), "{}")

	cfg := newCfg(root, []string{"node_modules", "vendor", "dist", ".git"}, false)
	out, err := Walk(cfg)
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	got := sortedPaths(t, root, out)
	want := []string{"package-lock.json"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("paths mismatch:\n got %v\nwant %v", got, want)
	}
}

func TestWalk_SymlinkNotFollowedByDefault(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on windows; CI matrix covers it elsewhere")
	}
	root := t.TempDir()
	outside := t.TempDir()
	// A real lock file inside root + one outside, with a symlink
	// from inside root pointing at the outside dir AND a symlink
	// to an outside file. Neither should be reported when
	// follow_symlinks=false.
	writeFile(t, filepath.Join(root, "composer.lock"), "{}")
	writeFile(t, filepath.Join(outside, "package-lock.json"), "{}")
	writeFile(t, filepath.Join(outside, "evil", "yarn.lock"), "")

	if err := os.Symlink(filepath.Join(outside, "evil"), filepath.Join(root, "linked_dir")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "package-lock.json"), filepath.Join(root, "linked_lockfile")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}

	cfg := newCfg(root, nil, false)
	out, err := Walk(cfg)
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	got := sortedPaths(t, root, out)
	want := []string{"composer.lock"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("symlinks were followed:\n got %v\nwant %v", got, want)
	}
}

func TestWalk_SymlinkFollowedWhenEnabled(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on windows")
	}
	root := t.TempDir()
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "package-lock.json"), "{}")
	if err := os.Symlink(filepath.Join(outside, "package-lock.json"), filepath.Join(root, "package-lock.json")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	cfg := newCfg(root, nil, true)
	out, err := Walk(cfg)
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if len(out) != 1 || out[0].Basename != "package-lock.json" {
		t.Fatalf("expected one followed lockfile, got %+v", out)
	}
}

func TestWalk_SymlinkLoopNotInfinite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on windows")
	}
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "composer.lock"), "{}")
	// Self-loop: root/loop -> root. With follow_symlinks=true,
	// the walker must not recurse into it (we only follow file
	// symlinks, not directory symlinks).
	if err := os.Symlink(root, filepath.Join(root, "loop")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	cfg := newCfg(root, nil, true)
	out, err := Walk(cfg)
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if len(out) != 1 || out[0].Basename != "composer.lock" {
		t.Fatalf("expected one lockfile, got %+v", out)
	}
}

func TestWalk_SizeCapSkipsLargeFiles(t *testing.T) {
	root := t.TempDir()
	small := filepath.Join(root, "package-lock.json")
	writeFile(t, small, "{}")
	big := filepath.Join(root, "huge", "composer.lock")
	if err := os.MkdirAll(filepath.Dir(big), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	f, err := os.Create(big)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	// Use Truncate to create a sparse file just over the cap;
	// avoids actually writing 50 MB on disk.
	if err := f.Truncate(MaxLockFileSize + 1); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	f.Close()

	get, cleanup := captureWarn(t)
	defer cleanup()

	cfg := newCfg(root, nil, false)
	out, err := Walk(cfg)
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	got := sortedPaths(t, root, out)
	want := []string{"package-lock.json"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("size cap not applied:\n got %v\nwant %v", got, want)
	}
	warnings := get()
	found := false
	for _, w := range warnings {
		if strings.Contains(w, "exceeds cap") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected size-cap warning, got %v", warnings)
	}
}

func TestWalk_EmptyPathReturnsEmpty(t *testing.T) {
	out, err := Walk(newCfg("", nil, false))
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if out == nil {
		t.Fatal("expected non-nil empty slice")
	}
	if len(out) != 0 {
		t.Fatalf("expected empty result, got %+v", out)
	}
}

func TestWalk_NilConfig(t *testing.T) {
	out, err := Walk(nil)
	if err == nil {
		t.Fatal("expected error on nil config")
	}
	if out == nil {
		t.Fatal("expected non-nil empty slice even on error")
	}
}

func TestWalk_MissingRoot(t *testing.T) {
	out, err := Walk(newCfg(filepath.Join(t.TempDir(), "does-not-exist"), nil, false))
	if err == nil {
		t.Fatal("expected error on missing root")
	}
	if len(out) != 0 {
		t.Fatalf("expected empty result, got %+v", out)
	}
}

func TestWalk_RootIsFile(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "composer.lock")
	writeFile(t, file, "{}")
	out, err := Walk(newCfg(file, nil, false))
	if err == nil {
		t.Fatal("expected error when scan path is a file")
	}
	if len(out) != 0 {
		t.Fatalf("expected empty result, got %+v", out)
	}
}

func TestWalk_NestedAndDeepTree(t *testing.T) {
	root := t.TempDir()
	// 10 levels deep should walk fine.
	deep := root
	for i := 0; i < 10; i++ {
		deep = filepath.Join(deep, fmt.Sprintf("d%d", i))
	}
	writeFile(t, filepath.Join(deep, "pnpm-lock.yaml"), "")
	out, err := Walk(newCfg(root, nil, false))
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if len(out) != 1 {
		t.Fatalf("expected 1 lockfile, got %d (%+v)", len(out), out)
	}
}

func TestWalk_IgnoresNonRegularFiles(t *testing.T) {
	root := t.TempDir()
	// Named pipe (FIFO) named like a lock file should be ignored.
	if runtime.GOOS != "windows" {
		fifo := filepath.Join(root, "composer.lock")
		// Best-effort: skip if we can't make a FIFO (e.g. on
		// filesystems that don't support it).
		err := mkfifo(fifo, 0o644)
		if err != nil {
			t.Skipf("mkfifo unsupported: %v", err)
		}
	} else {
		t.Skip("FIFO not applicable on windows")
	}
	out, err := Walk(newCfg(root, nil, false))
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if len(out) != 0 {
		t.Fatalf("FIFO should not be reported, got %+v", out)
	}
}

func TestEcosystemFor(t *testing.T) {
	cases := []struct {
		name string
		want types.Ecosystem
		ok   bool
	}{
		{"composer.lock", types.EcosystemComposer, true},
		{"package-lock.json", types.EcosystemNPM, true},
		{"yarn.lock", types.EcosystemNPM, true},
		{"pnpm-lock.yaml", types.EcosystemNPM, true},
		{"Gemfile.lock", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := EcosystemFor(c.name)
		if got != c.want || ok != c.ok {
			t.Errorf("EcosystemFor(%q) = (%q,%v), want (%q,%v)", c.name, got, ok, c.want, c.ok)
		}
	}
}
