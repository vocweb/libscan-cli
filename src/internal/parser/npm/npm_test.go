package npm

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
		{"package-lock.json", true},
		{"/abs/path/to/package-lock.json", true},
		{"npm-shrinkwrap.json", false},
		{"package.json", false},
		{"package-lock.json.bak", false},
		{"composer.lock", false},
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

// writeLock writes the given JSON document to a temp package-lock.json.
func writeLock(t *testing.T, doc string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "package-lock.json")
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

func TestParse_V1_NestedDedupAndDevSkipped(t *testing.T) {
	// v1 lock: nested dependencies; "left-pad" appears at two nesting
	// levels at the same version (must dedupe). "jest" is dev-only
	// and must not leak.
	doc := `{
	  "name": "demo",
	  "lockfileVersion": 1,
	  "dependencies": {
	    "left-pad": {
	      "version": "1.3.0",
	      "dependencies": {
	        "left-pad": {"version": "1.3.0"}
	      }
	    },
	    "lodash": {"version": "v4.17.21"},
	    "jest": {
	      "version": "29.0.0",
	      "dev": true,
	      "dependencies": {
	        "jest-core": {"version": "29.0.0", "dev": true}
	      }
	    },
	    "fsevents": {"version": "2.3.2", "optional": true}
	  }
	}`
	pkgs, err := New().Parse(writeLock(t, doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got := names(pkgs)
	want := []string{"left-pad@1.3.0", "lodash@4.17.21"}
	if !equalStrings(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, p := range pkgs {
		if p.Ecosystem != types.EcosystemNPM {
			t.Errorf("%s: ecosystem = %q", p.Name, p.Ecosystem)
		}
	}
}

func TestParse_V3_PackagesMapAndScoped(t *testing.T) {
	// v3 lock: flat "packages" map. Empty key = root, must be skipped.
	// "@vue/runtime-core" scoped name must come through verbatim.
	// Nested install path "node_modules/a/node_modules/b" must
	// resolve to "b", not "a/node_modules/b".
	doc := `{
	  "name": "demo",
	  "lockfileVersion": 3,
	  "requires": true,
	  "packages": {
	    "": {"name": "demo", "version": "0.0.0"},
	    "node_modules/@vue/runtime-core": {"version": "3.4.0"},
	    "node_modules/lodash": {"version": "4.17.21"},
	    "node_modules/jest": {"version": "29.0.0", "dev": true},
	    "node_modules/optional-only": {"version": "1.0.0", "optional": true},
	    "node_modules/peer-only": {"version": "1.0.0", "peer": true},
	    "node_modules/devopt": {"version": "1.0.0", "devOptional": true},
	    "node_modules/a/node_modules/b": {"version": "2.0.0"},
	    "node_modules/linked": {"link": true, "resolved": "../local"}
	  }
	}`
	pkgs, err := New().Parse(writeLock(t, doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got := names(pkgs)
	want := []string{
		"@vue/runtime-core@3.4.0",
		"b@2.0.0",
		"lodash@4.17.21",
	}
	if !equalStrings(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParse_V2_PrefersPackagesOverDependencies(t *testing.T) {
	// v2 emits both keys. The flat map wins; the legacy tree is
	// ignored to avoid double-counting.
	doc := `{
	  "name": "demo",
	  "lockfileVersion": 2,
	  "packages": {
	    "": {"name": "demo", "version": "0.0.0"},
	    "node_modules/react": {"version": "18.2.0"}
	  },
	  "dependencies": {
	    "react": {"version": "18.2.0"},
	    "should-be-ignored": {"version": "9.9.9"}
	  }
	}`
	pkgs, err := New().Parse(writeLock(t, doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got := names(pkgs)
	want := []string{"react@18.2.0"}
	if !equalStrings(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestParse_ExplicitNameOverridesPathKey(t *testing.T) {
	// When npm aliases a package, the "name" field inside the entry
	// is authoritative (the install path uses the alias).
	doc := `{
	  "lockfileVersion": 3,
	  "packages": {
	    "": {"name": "demo", "version": "0.0.0"},
	    "node_modules/my-alias": {"name": "real-package", "version": "1.2.3"}
	  }
	}`
	pkgs, err := New().Parse(writeLock(t, doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "real-package" || pkgs[0].Version != "1.2.3" {
		t.Fatalf("got %+v, want real-package@1.2.3", pkgs)
	}
}

func TestParse_EmptyLockfile(t *testing.T) {
	// Valid but empty: no packages, no dependencies.
	doc := `{"name":"demo","lockfileVersion":3,"packages":{"":{"name":"demo","version":"0.0.0"}}}`
	pkgs, err := New().Parse(writeLock(t, doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(pkgs) != 0 {
		t.Errorf("got %d packages, want 0: %+v", len(pkgs), pkgs)
	}
}

func TestParse_MalformedJSON(t *testing.T) {
	path := writeLock(t, "{not json")
	_, err := New().Parse(path)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "npm") {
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
	_, err := New().Parse(filepath.Join(t.TempDir(), "nope.json"))
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestNameFromPackagesKey(t *testing.T) {
	cases := map[string]string{
		"node_modules/foo":                              "foo",
		"node_modules/@scope/name":                      "@scope/name",
		"node_modules/a/node_modules/b":                 "b",
		"node_modules/a/node_modules/@scope/b":          "@scope/b",
		"node_modules/a/node_modules/@scope/b/extra":    "@scope/b",
		"node_modules/@scope":                           "", // malformed
		"node_modules/":                                 "",
		"":                                              "",
		"weird-path-without-marker":                     "",
	}
	for in, want := range cases {
		if got := nameFromPackagesKey(in); got != want {
			t.Errorf("nameFromPackagesKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeVersion(t *testing.T) {
	cases := map[string]string{
		"":        "",
		"   ":     "",
		"v1":      "1",
		"V2.0.0":  "2.0.0",
		"1.2.3":   "1.2.3",
		" v3.4 ":  "3.4",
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
