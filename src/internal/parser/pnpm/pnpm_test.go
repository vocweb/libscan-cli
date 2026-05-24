package pnpm

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/vocweb/libscan-cli/src/internal/types"
)

func TestMatch(t *testing.T) {
	p := New()
	cases := []struct {
		in   string
		want bool
	}{
		{"pnpm-lock.yaml", true},
		{"/repo/pnpm-lock.yaml", true},
		{"pnpm-lock.yml", false},
		{"pnpm-lock.yaml.bak", false},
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
	if got := New().Ecosystem(); got != types.EcosystemNPM {
		t.Errorf("Ecosystem() = %q, want %q", got, types.EcosystemNPM)
	}
}

func writeLock(t *testing.T, doc string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "pnpm-lock.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path
}

func names(pkgs []types.Package) []string {
	out := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		out = append(out, p.Name+"@"+p.Version)
	}
	sort.Strings(out)
	return out
}

// TestParse_V6_ScopedAndDevSkipped covers the v6+ "/name@version" key
// shape, scoped packages, dev-only skip, and dedup across two entries
// at the same (name, version) but different peer suffixes.
func TestParse_V6_ScopedAndDevSkipped(t *testing.T) {
	doc := `lockfileVersion: '6.0'

packages:

  /lodash@4.17.21:
    resolution: {integrity: sha512-xyz}

  /@vue/runtime-core@3.4.0:
    resolution: {integrity: sha512-xyz}
    dependencies:
      '@vue/reactivity': 3.4.0

  /react@18.2.0(peer@1.0.0):
    resolution: {integrity: sha512-xyz}

  /react@18.2.0(other@2.0.0):
    resolution: {integrity: sha512-xyz}

  /jest@29.0.0:
    resolution: {integrity: sha512-xyz}
    dev: true

  /fsevents@2.3.2:
    resolution: {integrity: sha512-xyz}
    optional: true
`
	pkgs, err := New().Parse(writeLock(t, doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got := names(pkgs)
	want := []string{
		"@vue/runtime-core@3.4.0",
		"lodash@4.17.21",
		"react@18.2.0",
	}
	if !equalStrings(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, p := range pkgs {
		if p.Ecosystem != types.EcosystemNPM {
			t.Errorf("%s: ecosystem = %q", p.Name, p.Ecosystem)
		}
	}
}

// TestParse_V5_PathStyleKeys exercises the legacy "/name/version" key
// shape, including scoped names and the "_peer" suffix.
func TestParse_V5_PathStyleKeys(t *testing.T) {
	doc := `lockfileVersion: 5.4

packages:

  /lodash/4.17.21:
    resolution: {integrity: sha512-xyz}

  /@vue/runtime-core/3.4.0:
    resolution: {integrity: sha512-xyz}

  /react/18.2.0_react@18.2.0:
    resolution: {integrity: sha512-xyz}

  /jest/29.0.0:
    dev: true
    resolution: {integrity: sha512-xyz}
`
	pkgs, err := New().Parse(writeLock(t, doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got := names(pkgs)
	want := []string{
		"@vue/runtime-core@3.4.0",
		"lodash@4.17.21",
		"react@18.2.0",
	}
	if !equalStrings(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParse_ExplicitNameVersionFieldsWin(t *testing.T) {
	// When pnpm writes explicit name/version fields they win over
	// whatever the key encodes (alias / tarball install).
	doc := `lockfileVersion: '6.0'

packages:

  /local-tarball@0.0.0:
    name: real-pkg
    version: 1.2.3
    resolution: {tarball: file:./foo.tgz}
`
	pkgs, err := New().Parse(writeLock(t, doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "real-pkg" || pkgs[0].Version != "1.2.3" {
		t.Fatalf("got %+v, want real-pkg@1.2.3", pkgs)
	}
}

func TestParse_EmptyPackagesBlock(t *testing.T) {
	doc := `lockfileVersion: '6.0'

packages: {}
`
	pkgs, err := New().Parse(writeLock(t, doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(pkgs) != 0 {
		t.Errorf("got %d packages, want 0", len(pkgs))
	}
}

func TestParse_MissingPackagesKey(t *testing.T) {
	doc := `lockfileVersion: '6.0'
importers:
  .:
    dependencies:
      lodash: 4.17.21
`
	pkgs, err := New().Parse(writeLock(t, doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(pkgs) != 0 {
		t.Errorf("got %d packages, want 0", len(pkgs))
	}
}

func TestParse_MalformedYAML(t *testing.T) {
	path := writeLock(t, "packages:\n  - this is: not: valid\n   indentation\n")
	_, err := New().Parse(path)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "pnpm") {
		t.Errorf("error not wrapped: %v", err)
	}
}

func TestParse_EmptyFile(t *testing.T) {
	path := writeLock(t, "")
	_, err := New().Parse(path)
	if err == nil {
		t.Fatal("expected error for empty file")
	}
}

func TestParse_MissingFile(t *testing.T) {
	_, err := New().Parse(filepath.Join(t.TempDir(), "nope.yaml"))
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestSplitPackageKey(t *testing.T) {
	cases := []struct {
		key, name, version string
	}{
		{"/foo@1.2.3", "foo", "1.2.3"},
		{"/foo/1.2.3", "foo", "1.2.3"},
		{"/@scope/name@1.2.3", "@scope/name", "1.2.3"},
		{"/@scope/name/1.2.3", "@scope/name", "1.2.3"},
		{"/foo@1.2.3(react@18.0.0)", "foo", "1.2.3"},
		{"/foo/1.2.3_react@18.0.0", "foo", "1.2.3"},
		{"/@scope/name@1.2.3(peer@2.0.0)", "@scope/name", "1.2.3"},
		{"", "", ""},
		{"/", "", ""},
		{"garbage", "", ""},
	}
	for _, c := range cases {
		n, v := splitPackageKey(c.key)
		if n != c.name || v != c.version {
			t.Errorf("splitPackageKey(%q) = (%q,%q), want (%q,%q)",
				c.key, n, v, c.name, c.version)
		}
	}
}

func TestNormalizeVersion(t *testing.T) {
	cases := map[string]string{
		"":       "",
		"   ":    "",
		"v1":     "1",
		"V2.0.0": "2.0.0",
		"1.2.3":  "1.2.3",
	}
	for in, want := range cases {
		if got := normalizeVersion(in); got != want {
			t.Errorf("normalizeVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
