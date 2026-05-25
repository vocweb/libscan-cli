package manifest

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestRead_ComposerLockWithSibling_MergesRequireAndRequireDev(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "composer.lock")
	writeFile(t, lock, "{}")
	writeFile(t, filepath.Join(dir, "composer.json"), `{
		"name": "vendor/app",
		"require": {
			"php": ">=8.1",
			"monolog/monolog": "^3.0"
		},
		"require-dev": {
			"phpunit/phpunit": "^10.0"
		}
	}`)

	deps, err := NewReader().Read(lock)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	want := []string{"php", "monolog/monolog", "phpunit/phpunit"}
	for _, name := range want {
		if !deps[name] {
			t.Errorf("expected %q in DirectDeps, got %v", name, deps)
		}
	}
	if len(deps) != 3 {
		t.Errorf("expected 3 direct deps, got %d (%v)", len(deps), deps)
	}
}

func TestRead_PackageLockJsonWithSibling_MergesDepsAndDevDeps(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "package-lock.json")
	writeFile(t, lock, "{}")
	writeFile(t, filepath.Join(dir, "package.json"), `{
		"name": "app",
		"dependencies": {
			"react": "^18.0.0",
			"lodash": "^4.17.0"
		},
		"devDependencies": {
			"typescript": "^5.0.0"
		}
	}`)

	deps, err := NewReader().Read(lock)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	for _, name := range []string{"react", "lodash", "typescript"} {
		if !deps[name] {
			t.Errorf("expected %q in DirectDeps, got %v", name, deps)
		}
	}
}

func TestRead_YarnLockWithSibling_UsesPackageJson(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "yarn.lock")
	writeFile(t, lock, "# yarn lockfile v1\n")
	writeFile(t, filepath.Join(dir, "package.json"), `{
		"dependencies": {"vue": "^3.0.0"},
		"devDependencies": {"vitest": "^1.0.0"}
	}`)

	deps, err := NewReader().Read(lock)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !deps["vue"] || !deps["vitest"] {
		t.Errorf("expected vue + vitest; got %v", deps)
	}
}

func TestRead_PnpmLockWithSibling_UsesPackageJson(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "pnpm-lock.yaml")
	writeFile(t, lock, "lockfileVersion: 6.0\n")
	writeFile(t, filepath.Join(dir, "package.json"), `{
		"dependencies": {"next": "^14.0.0"}
	}`)

	deps, err := NewReader().Read(lock)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !deps["next"] {
		t.Errorf("expected next; got %v", deps)
	}
}

func TestRead_OrphanLockfile_NoSibling_ReturnsNilNil(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "yarn.lock")
	writeFile(t, lock, "# yarn lockfile v1\n")
	// NO sibling package.json.

	deps, err := NewReader().Read(lock)
	if err != nil {
		t.Fatalf("orphan should not error: %v", err)
	}
	if deps != nil {
		t.Errorf("orphan should return nil DirectDeps, got %v", deps)
	}
}

func TestRead_MalformedJson_ReturnsError(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "composer.lock")
	writeFile(t, lock, "{}")
	writeFile(t, filepath.Join(dir, "composer.json"), `{ this is not valid json `)

	deps, err := NewReader().Read(lock)
	if err == nil {
		t.Fatalf("expected error for malformed JSON, got deps=%v", deps)
	}
	if deps != nil {
		t.Errorf("expected nil deps on error, got %v", deps)
	}
}

func TestRead_UnknownLockfileBasename_ReturnsNilNil(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "Gemfile.lock") // not in table
	writeFile(t, lock, "")
	writeFile(t, filepath.Join(dir, "Gemfile"), "source 'https://rubygems.org'")

	deps, err := NewReader().Read(lock)
	if err != nil {
		t.Fatalf("unknown lockfile should not error: %v", err)
	}
	if deps != nil {
		t.Errorf("unknown lockfile should return nil, got %v", deps)
	}
}

func TestRead_EmptyPath_ReturnsNilNil(t *testing.T) {
	deps, err := NewReader().Read("")
	if err != nil {
		t.Fatalf("empty path should not error: %v", err)
	}
	if deps != nil {
		t.Errorf("empty path should return nil, got %v", deps)
	}
}

func TestRead_PathTraversalSafety_ResolvesWithinLockfileDir(t *testing.T) {
	// Construct a path like "<tmp>/sub/../composer.lock". filepath.Dir of that
	// is "<tmp>/sub/.." which after Join with "composer.json" becomes
	// "<tmp>/sub/../composer.json" → the manifest must resolve to the SAME
	// directory as the lockfile (i.e. <tmp>), not to some parent escape.
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	// Place composer.json in root (where the cleaned path resolves to).
	writeFile(t, filepath.Join(root, "composer.json"), `{"require":{"a/b":"^1"}}`)
	// Also write the lockfile in root.
	writeFile(t, filepath.Join(root, "composer.lock"), "{}")

	tricky := filepath.Join(sub, "..", "composer.lock")
	deps, err := NewReader().Read(tricky)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !deps["a/b"] {
		t.Errorf("expected sibling resolution to land in lockfile's directory; got %v", deps)
	}
}

func TestRead_MultiEcosystem_Monorepo_BothManifestsResolvedIndependently(t *testing.T) {
	// Simulate a monorepo with PHP service + JS service, each with its own
	// lockfile + sibling manifest in separate subdirectories.
	root := t.TempDir()
	php := filepath.Join(root, "services", "api")
	js := filepath.Join(root, "apps", "web")
	if err := os.MkdirAll(php, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(js, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(php, "composer.lock"), "{}")
	writeFile(t, filepath.Join(php, "composer.json"), `{"require":{"guzzlehttp/guzzle":"^7"}}`)
	writeFile(t, filepath.Join(js, "package-lock.json"), "{}")
	writeFile(t, filepath.Join(js, "package.json"), `{"dependencies":{"axios":"^1"}}`)

	r := NewReader()
	phpDeps, err := r.Read(filepath.Join(php, "composer.lock"))
	if err != nil || !phpDeps["guzzlehttp/guzzle"] {
		t.Errorf("php: err=%v deps=%v", err, phpDeps)
	}
	jsDeps, err := r.Read(filepath.Join(js, "package-lock.json"))
	if err != nil || !jsDeps["axios"] {
		t.Errorf("js: err=%v deps=%v", err, jsDeps)
	}
	// Cross-check: no leakage between services.
	if phpDeps["axios"] || jsDeps["guzzlehttp/guzzle"] {
		t.Errorf("cross-leak: phpDeps=%v jsDeps=%v", phpDeps, jsDeps)
	}
}

func TestRead_ManifestWithoutAnyDepsSection_ReturnsEmptyMap(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "package-lock.json")
	writeFile(t, lock, "{}")
	writeFile(t, filepath.Join(dir, "package.json"), `{"name":"app","version":"1.0.0"}`)

	deps, err := NewReader().Read(lock)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if deps == nil {
		t.Fatalf("expected non-nil empty map when manifest exists but has no deps sections")
	}
	if len(deps) != 0 {
		t.Errorf("expected empty deps, got %v", deps)
	}
}

func TestRead_DepsSectionWrongShape_IgnoredGracefully(t *testing.T) {
	// "dependencies" as an array (invalid per npm spec but malformed inputs
	// happen in the wild) — must not crash; other valid sections still parse.
	dir := t.TempDir()
	lock := filepath.Join(dir, "package-lock.json")
	writeFile(t, lock, "{}")
	writeFile(t, filepath.Join(dir, "package.json"), `{
		"dependencies": ["bogus-array-shape"],
		"devDependencies": {"jest": "^29"}
	}`)

	deps, err := NewReader().Read(lock)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !deps["jest"] {
		t.Errorf("expected jest from valid section; got %v", deps)
	}
	if deps["bogus-array-shape"] {
		t.Errorf("array-shape section should be ignored")
	}
}
