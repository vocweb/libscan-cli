package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeTempINI(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "libscan.ini")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("write temp ini: %v", err)
	}
	return path
}

func TestDefaults(t *testing.T) {
	t.Parallel()
	d := Defaults()
	if d.Scan.Path != "." {
		t.Errorf("Scan.Path = %q, want %q", d.Scan.Path, ".")
	}
	if !reflect.DeepEqual(d.Scan.Ignore, []string{"vendor", "node_modules", "dist"}) {
		t.Errorf("Scan.Ignore = %v", d.Scan.Ignore)
	}
	if d.Output.Format != "text" {
		t.Errorf("Output.Format = %q", d.Output.Format)
	}
	if d.Network.WorkerPoolSize != 8 {
		t.Errorf("Network.WorkerPoolSize = %d", d.Network.WorkerPoolSize)
	}
	if d.Sources.OSVEndpoint != "https://api.osv.dev" {
		t.Errorf("OSV endpoint default wrong: %q", d.Sources.OSVEndpoint)
	}
	if !d.Report.IncludeLowSeverity {
		t.Errorf("IncludeLowSeverity should default true")
	}
}

func TestLoad_ExampleINI_MatchesExpected(t *testing.T) {
	t.Parallel()
	// Mirror libscan.example.ini in-test so the test is hermetic.
	body := `
[scan]
path = .
ignore = vendor,node_modules,dist
follow_symlinks = false

[output]
format = text
output = ""
color = auto

[network]
timeout_seconds = 30
retry_count = 3
retry_backoff_seconds = 2
worker_pool_size = 8

[sources]
osv_endpoint = https://api.osv.dev
packagist_endpoint = https://repo.packagist.org
npm_endpoint = https://registry.npmjs.org
endoflife_endpoint = https://endoflife.date

[report]
include_low_severity = true
include_no_cve = true
`
	path := writeTempINI(t, body)
	cfg, err := Load(path, Flags{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := Defaults()
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("Load(example.ini) != Defaults()\n got %+v\nwant %+v", cfg, want)
	}
}

func TestLoad_DefaultPath_Missing_UsesDefaults(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	wd, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(wd) })
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	cfg, err := Load("", Flags{}) // implicit default path; file absent
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual(cfg, Defaults()) {
		t.Errorf("missing default ini should yield Defaults()")
	}
}

func TestLoad_ExplicitMissing_Errors(t *testing.T) {
	t.Parallel()
	_, err := Load("", Flags{ConfigPath: "/nonexistent/libscan.ini", ConfigExplicit: true})
	if err == nil {
		t.Fatal("expected error for explicit missing path")
	}
	if !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("error should mention missing file: %v", err)
	}
}

func TestLoad_FlagOverridesINI(t *testing.T) {
	t.Parallel()
	body := `
[output]
format = text
[network]
timeout_seconds = 30
worker_pool_size = 8
[report]
include_low_severity = true
`
	path := writeTempINI(t, body)
	fmt := "json"
	to := 60
	noLow := true
	cfg, err := Load(path, Flags{
		Format:         &fmt,
		TimeoutSeconds: &to,
		NoLowSeverity:  &noLow,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Output.Format != "json" {
		t.Errorf("flag override format failed: %q", cfg.Output.Format)
	}
	if cfg.Network.TimeoutSeconds != 60 {
		t.Errorf("flag override timeout failed: %d", cfg.Network.TimeoutSeconds)
	}
	if cfg.Report.IncludeLowSeverity {
		t.Errorf("--no-low should have flipped IncludeLowSeverity to false")
	}
}

func TestLoad_InvalidFormatRejected(t *testing.T) {
	t.Parallel()
	body := "[output]\nformat = xml\n"
	path := writeTempINI(t, body)
	_, err := Load(path, Flags{})
	if err == nil || !strings.Contains(err.Error(), "format") {
		t.Fatalf("expected format error, got %v", err)
	}
}

func TestLoad_InvalidColorRejected(t *testing.T) {
	t.Parallel()
	body := "[output]\ncolor = rainbow\n"
	path := writeTempINI(t, body)
	_, err := Load(path, Flags{})
	if err == nil || !strings.Contains(err.Error(), "color") {
		t.Fatalf("expected color error, got %v", err)
	}
}

func TestLoad_NonHTTPSEndpointRejected(t *testing.T) {
	t.Parallel()
	body := "[sources]\nosv_endpoint = http://api.osv.dev\n"
	path := writeTempINI(t, body)
	_, err := Load(path, Flags{})
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected https error, got %v", err)
	}
}

func TestLoad_EmptyEndpointRejected(t *testing.T) {
	t.Parallel()
	body := "[sources]\nosv_endpoint = \n"
	path := writeTempINI(t, body)
	_, err := Load(path, Flags{})
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty error, got %v", err)
	}
}

func TestLoad_BadINI_ReportsLine(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		body string
		want string // substring that must appear in the error
	}{
		{"unterminated section", "[scan\npath = .\n", ":1:"},
		{"key outside section", "key=value\n", ":1:"},
		{"missing equals", "[scan]\npathvalue\n", ":2:"},
		{"empty key", "[scan]\n=value\n", ":2:"},
		{"bad bool", "[scan]\nfollow_symlinks = maybe\n", ":2:"},
		{"bad int", "[network]\ntimeout_seconds = soon\n", ":2:"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := writeTempINI(t, tc.body)
			_, err := Load(path, Flags{})
			if err == nil {
				t.Fatalf("expected error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q should contain line marker %q", err.Error(), tc.want)
			}
		})
	}
}

func TestLoad_CommentsAndBlankLines(t *testing.T) {
	t.Parallel()
	body := `
; top-level comment
# hash comment too

[scan]
  path = /opt/app   ; trailing comment after value
  ignore = a, b , , c   # spaces and empties tolerated
  follow_symlinks = true
`
	path := writeTempINI(t, body)
	cfg, err := Load(path, Flags{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Scan.Path != "/opt/app" {
		t.Errorf("path = %q", cfg.Scan.Path)
	}
	if !reflect.DeepEqual(cfg.Scan.Ignore, []string{"a", "b", "c"}) {
		t.Errorf("ignore = %v", cfg.Scan.Ignore)
	}
	if !cfg.Scan.FollowSymlinks {
		t.Errorf("FollowSymlinks should be true")
	}
}

func TestLoad_UnknownKeysIgnored(t *testing.T) {
	t.Parallel()
	body := `
[scan]
path = .
mystery_key = whatever

[unknown_section]
foo = bar
`
	path := writeTempINI(t, body)
	cfg, err := Load(path, Flags{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Scan.Path != "." {
		t.Errorf("path lost: %q", cfg.Scan.Path)
	}
}

func TestLoad_QuotedValueStripped(t *testing.T) {
	t.Parallel()
	body := `
[output]
output = "report.txt"
`
	path := writeTempINI(t, body)
	cfg, err := Load(path, Flags{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Output.Output != "report.txt" {
		t.Errorf("Output.Output = %q", cfg.Output.Output)
	}
}

func TestLoad_PartialINI_FillsDefaults(t *testing.T) {
	t.Parallel()
	body := "[output]\nformat = json\n"
	path := writeTempINI(t, body)
	cfg, err := Load(path, Flags{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Output.Format != "json" {
		t.Errorf("format = %q", cfg.Output.Format)
	}
	// All other sections should retain defaults.
	if cfg.Network.WorkerPoolSize != DefaultWorkerPoolSize {
		t.Errorf("worker pool default lost: %d", cfg.Network.WorkerPoolSize)
	}
	if cfg.Sources.OSVEndpoint != DefaultOSVEndpoint {
		t.Errorf("osv endpoint default lost: %q", cfg.Sources.OSVEndpoint)
	}
}

func TestLoad_NegativeWorkerPoolRejected(t *testing.T) {
	t.Parallel()
	body := "[network]\nworker_pool_size = 0\n"
	path := writeTempINI(t, body)
	_, err := Load(path, Flags{})
	if err == nil || !strings.Contains(err.Error(), "worker_pool_size") {
		t.Fatalf("expected worker pool error, got %v", err)
	}
}

func TestLoad_NegativeTimeoutRejected(t *testing.T) {
	t.Parallel()
	body := "[network]\ntimeout_seconds = -1\n"
	path := writeTempINI(t, body)
	_, err := Load(path, Flags{})
	if err == nil || !strings.Contains(err.Error(), "timeout_seconds") {
		t.Fatalf("expected timeout error, got %v", err)
	}
}

func TestEOLKey(t *testing.T) {
	t.Parallel()
	cases := []struct {
		eco, name, want string
	}{
		{"composer", "laravel/framework", "composer:laravel/framework"},
		{"NPM", "Next", "npm:next"},
		{" composer ", "  yiisoft/yii2 ", "composer:yiisoft/yii2"},
		{"", "react", ""},
		{"npm", "", ""},
		{"   ", "   ", ""},
	}
	for _, tc := range cases {
		got := EOLKey(tc.eco, tc.name)
		if got != tc.want {
			t.Errorf("EOLKey(%q,%q) = %q, want %q", tc.eco, tc.name, got, tc.want)
		}
	}
}

func TestDefaults_SeedsEOLMappings(t *testing.T) {
	t.Parallel()
	d := Defaults()
	if len(d.EOLMappings) != len(DefaultEOLMappings) {
		t.Fatalf("EOLMappings size = %d, want %d", len(d.EOLMappings), len(DefaultEOLMappings))
	}
	for k, v := range DefaultEOLMappings {
		if d.EOLMappings[k] != v {
			t.Errorf("EOLMappings[%q] = %q, want %q", k, d.EOLMappings[k], v)
		}
	}
	// Mutating Defaults() must not leak into the package var.
	d.EOLMappings["composer:laravel/framework"] = "mutated"
	if DefaultEOLMappings["composer:laravel/framework"] == "mutated" {
		t.Fatal("Defaults() returned a shallow alias of DefaultEOLMappings")
	}
}

func TestLoad_EOLMapping_AddOverrideDelete(t *testing.T) {
	t.Parallel()
	body := `
[eol_mapping]
composer:symfony/symfony = symfony
npm:vue                  = vue
npm:next                 = nextjs-custom
npm:react                =
`
	path := writeTempINI(t, body)
	cfg, err := Load(path, Flags{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.EOLMappings["composer:symfony/symfony"]; got != "symfony" {
		t.Errorf("add: composer:symfony/symfony = %q, want symfony", got)
	}
	if got := cfg.EOLMappings["npm:vue"]; got != "vue" {
		t.Errorf("add: npm:vue = %q, want vue", got)
	}
	if got := cfg.EOLMappings["npm:next"]; got != "nextjs-custom" {
		t.Errorf("override: npm:next = %q, want nextjs-custom", got)
	}
	if _, present := cfg.EOLMappings["npm:react"]; present {
		t.Errorf("delete: npm:react should be absent, got %q", cfg.EOLMappings["npm:react"])
	}
	// Untouched built-ins remain.
	if got := cfg.EOLMappings["npm:nuxt"]; got != "nuxt" {
		t.Errorf("preserved built-in: npm:nuxt = %q, want nuxt", got)
	}
}

func TestLoad_EOLMapping_MalformedKey(t *testing.T) {
	t.Parallel()
	body := "[eol_mapping]\nlaravel-no-colon = laravel\n"
	path := writeTempINI(t, body)
	_, err := Load(path, Flags{})
	if err == nil || !strings.Contains(err.Error(), "eol_mapping key") {
		t.Fatalf("expected eol_mapping key error, got %v", err)
	}
}

func TestLoad_EOLMapping_EmptyEcosystemOrName(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		"[eol_mapping]\n:react = react\n",
		"[eol_mapping]\nnpm: = react\n",
	} {
		_, err := Load(writeTempINI(t, body), Flags{})
		if err == nil || !strings.Contains(err.Error(), "empty ecosystem or name") {
			t.Errorf("body %q: expected empty-component error, got %v", body, err)
		}
	}
}
