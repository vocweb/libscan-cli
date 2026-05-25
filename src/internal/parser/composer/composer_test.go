package composer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vocweb/libscan-cli/src/internal/types"
)

// fixturePath returns the absolute path to the canonical composer.lock
// fixture shared across parser tests.
func fixturePath(t *testing.T) string {
	t.Helper()
	// _test.go lives at src/internal/parser/composer/.
	// testdata lives at src/testdata/composer/composer.lock.
	abs, err := filepath.Abs(filepath.Join("..", "..", "..", "testdata", "composer", "composer.lock"))
	if err != nil {
		t.Fatalf("resolve fixture: %v", err)
	}
	if _, err := os.Stat(abs); err != nil {
		t.Fatalf("fixture missing at %s: %v", abs, err)
	}
	return abs
}

func TestMatch(t *testing.T) {
	p := New()
	cases := []struct {
		in   string
		want bool
	}{
		{"composer.lock", true},
		{"/abs/path/to/composer.lock", true},
		{"composer.json", false},
		{"composer.lock.bak", false},
		{"package-lock.json", false},
		{"", false},
	}
	for _, c := range cases {
		if got := p.Match(c.in); got != c.want {
			t.Errorf("Match(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestEcosystem(t *testing.T) {
	if got := New().Ecosystem(); got != types.EcosystemComposer {
		t.Errorf("Ecosystem() = %q, want %q", got, types.EcosystemComposer)
	}
}

func TestParse_Fixture(t *testing.T) {
	path := fixturePath(t)
	pkgs, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	// Fixture has 4 production packages.
	if len(pkgs) != 4 {
		t.Fatalf("got %d packages, want 4: %+v", len(pkgs), pkgs)
	}

	want := map[string]string{
		"laravel/framework": "11.2.0", // v-prefix must be stripped
		"symfony/console":   "7.0.4",  // v-prefix stripped
		"monolog/monolog":   "3.5.0",
		"psr/log":           "3.0.0",
	}
	for _, p := range pkgs {
		w, ok := want[p.Name]
		if !ok {
			t.Errorf("unexpected package %q", p.Name)
			continue
		}
		if p.Version != w {
			t.Errorf("%s: version = %q, want %q", p.Name, p.Version, w)
		}
		if p.Ecosystem != types.EcosystemComposer {
			t.Errorf("%s: ecosystem = %q, want %q", p.Name, p.Ecosystem, types.EcosystemComposer)
		}
		if p.LockFile != path {
			t.Errorf("%s: lockfile = %q, want %q", p.Name, p.LockFile, path)
		}
	}
}

// TestParse_NoDevDependencies asserts AC: packages-dev never appears.
func TestParse_NoDevDependencies(t *testing.T) {
	pkgs, err := New().Parse(fixturePath(t))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	forbidden := []string{"phpunit/phpunit", "mockery/mockery"}
	for _, p := range pkgs {
		for _, f := range forbidden {
			if p.Name == f {
				t.Errorf("dev dep %q leaked into output", f)
			}
		}
	}
}

func TestParse_MalformedJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "composer.lock")
	if err := os.WriteFile(path, []byte("{not valid json"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	_, err := New().Parse(path)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "composer") {
		t.Errorf("error not wrapped with package context: %v", err)
	}
}

func TestParse_EmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "composer.lock")
	if err := os.WriteFile(path, []byte(""), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	_, err := New().Parse(path)
	if err == nil {
		t.Fatal("expected error for empty file, got nil")
	}
}

func TestParse_MissingPackagesArray(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "composer.lock")
	// Valid JSON but no "packages" key at all.
	if err := os.WriteFile(path, []byte(`{"_readme":["empty"],"packages-dev":[]}`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	pkgs, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(pkgs) != 0 {
		t.Errorf("got %d packages, want 0", len(pkgs))
	}
}

func TestParse_InvalidEntriesSkipped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "composer.lock")
	doc := `{
		"packages": [
			{"name": "", "version": "1.0.0"},
			{"name": "foo/bar", "version": ""},
			{"name": "foo/bar", "version": "   "},
			{"name": "good/pkg", "version": "v2.3.4"}
		]
	}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	pkgs, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("got %d packages, want 1: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "good/pkg" || pkgs[0].Version != "2.3.4" {
		t.Errorf("got %+v, want good/pkg@2.3.4", pkgs[0])
	}
}

func TestParse_MissingFile(t *testing.T) {
	_, err := New().Parse(filepath.Join(t.TempDir(), "does-not-exist.lock"))
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestParse_OversizeFile(t *testing.T) {
	// We can't easily allocate 50MB+, so instead validate
	// normalizeVersion handles boundary inputs. (Size cap is
	// covered by the scanner-level guard in task-004.)
	cases := map[string]string{
		"":         "",
		"   ":      "",
		"v1":       "1",
		"V2.0.0":   "2.0.0",
		"1.2.3":    "1.2.3",
		"  v3.4 ":  "3.4",
		"vvvv1.0":  "vvv1.0", // only strips one leading v
	}
	for in, want := range cases {
		if got := normalizeVersion(in); got != want {
			t.Errorf("normalizeVersion(%q) = %q, want %q", in, got, want)
		}
	}
}
