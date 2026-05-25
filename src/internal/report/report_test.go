package report

import (
	"bytes"
	"io"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/vocweb/libscan-cli/src/internal/config"
	"github.com/vocweb/libscan-cli/src/internal/i18n"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// --- Test renderer double ----------------------------------------------------

// capturingRenderer is a Renderer used by orchestrator tests. It records
// the Translator handed to its factory so the test can assert that the
// orchestrator propagated cfg.Output.Lang correctly.
type capturingRenderer struct {
	t *i18n.Translator
}

func (capturingRenderer) Ext() string { return "fake" }

func (c capturingRenderer) Render(w io.Writer, _ types.ScanReport) error {
	// Emit a translated string so an end-to-end test can verify that the
	// translator threaded all the way through to the renderer (not just
	// stored as a struct field). report.title is guaranteed to exist in
	// every locale.
	_, err := io.WriteString(w, c.t.T("report.title"))
	return err
}

// registryMu guards the global factories map during parallel tests so
// one test installing a "fake" factory cannot race with another test
// looking up the same key. The orchestrator itself doesn't need a mutex
// because production code calls RegisterFactory only from init().
var registryMu sync.Mutex

func withFactory(t *testing.T, format string, f Factory) {
	t.Helper()
	registryMu.Lock()
	prev, had := factories[format]
	RegisterFactory(format, f)
	t.Cleanup(func() {
		if had {
			factories[format] = prev
		} else {
			delete(factories, format)
		}
		registryMu.Unlock()
	})
}

// baseCfg returns a Config wired with the minimum fields Render reads.
// Other validation-bearing fields are left at their zero values because
// the orchestrator does not re-validate cfg — Load already did.
func baseCfg(format, lang string) config.Config {
	return config.Config{
		Output: config.OutputConfig{Format: format, Lang: lang},
	}
}

func mkResult(name, lockFile string, eco types.Ecosystem) types.EnrichedResult {
	return types.EnrichedResult{
		Package: types.Package{
			Name:      name,
			Version:   "1.0.0",
			Ecosystem: eco,
			LockFile:  lockFile,
		},
		LatestVersion: "1.0.0",
		MaxSeverity:   types.SeverityUnknown,
	}
}

// abs is a small platform-aware helper so test paths look "absolute"
// on every host the suite runs on.
func abs(parts ...string) string {
	if runtime.GOOS == "windows" {
		return filepath.Join(append([]string{`C:\`}, parts...)...)
	}
	return "/" + filepath.Join(parts...)
}

// TestGroupByLockFile_SingleFile: every result shares one lock file →
// exactly one group with that basename.
func TestGroupByLockFile_SingleFile(t *testing.T) {
	scan := abs("repo")
	lf := abs("repo", "composer.lock")
	rep := types.ScanReport{
		ScanPath: scan,
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemComposer: {
				mkResult("a/x", lf, types.EcosystemComposer),
				mkResult("a/y", lf, types.EcosystemComposer),
			},
		},
	}
	got := GroupByLockFile(rep)
	if len(got) != 1 {
		t.Fatalf("want 1 group, got %d", len(got))
	}
	if got[0].Label != "composer.lock" {
		t.Errorf("label = %q, want composer.lock", got[0].Label)
	}
	if len(got[0].Results) != 2 {
		t.Errorf("group should hold 2 results, got %d", len(got[0].Results))
	}
}

// TestGroupByLockFile_MultiEcosystem: one lock file per ecosystem →
// two groups, sorted ascending by label.
func TestGroupByLockFile_MultiEcosystem(t *testing.T) {
	scan := abs("repo")
	rep := types.ScanReport{
		ScanPath: scan,
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemComposer: {mkResult("a/x", abs("repo", "composer.lock"), types.EcosystemComposer)},
			types.EcosystemNPM:      {mkResult("b", abs("repo", "package-lock.json"), types.EcosystemNPM)},
		},
	}
	got := GroupByLockFile(rep)
	if len(got) != 2 {
		t.Fatalf("want 2 groups, got %d", len(got))
	}
	if got[0].Label != "composer.lock" || got[1].Label != "package-lock.json" {
		t.Errorf("labels = [%q %q], want [composer.lock package-lock.json]",
			got[0].Label, got[1].Label)
	}
}

// TestGroupByLockFile_MonorepoCollision: two distinct lock-file paths
// share the same basename → both labels must promote to the
// distinguishing relative path so each section is unique.
func TestGroupByLockFile_MonorepoCollision(t *testing.T) {
	scan := abs("repo")
	webLF := abs("repo", "apps", "web", "package-lock.json")
	adminLF := abs("repo", "apps", "admin", "package-lock.json")
	rep := types.ScanReport{
		ScanPath: scan,
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemNPM: {
				mkResult("web-pkg", webLF, types.EcosystemNPM),
				mkResult("admin-pkg", adminLF, types.EcosystemNPM),
			},
		},
	}
	got := GroupByLockFile(rep)
	if len(got) != 2 {
		t.Fatalf("want 2 groups, got %d", len(got))
	}
	want := map[string]bool{
		"apps/admin/package-lock.json": true,
		"apps/web/package-lock.json":   true,
	}
	for _, g := range got {
		if !want[g.Label] {
			t.Errorf("unexpected label %q; want one of relative paths", g.Label)
		}
	}
	// Sorted ascending → admin before web.
	if got[0].Label > got[1].Label {
		t.Errorf("groups not sorted by label: %q, %q", got[0].Label, got[1].Label)
	}
}

// TestGroupByLockFile_Empty: empty report → nil slice (no allocations).
func TestGroupByLockFile_Empty(t *testing.T) {
	rep := types.ScanReport{
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{},
	}
	if got := GroupByLockFile(rep); got != nil {
		t.Fatalf("want nil, got %v", got)
	}
}

// TestGroupByLockFile_UnknownPinnedLast: a result with empty LockFile
// lands in the UnknownSourceLabel bucket, which must be sorted to the
// very end regardless of alphabetical comparison with other labels.
func TestGroupByLockFile_UnknownPinnedLast(t *testing.T) {
	scan := abs("repo")
	rep := types.ScanReport{
		ScanPath: scan,
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemNPM: {
				mkResult("known", abs("repo", "package-lock.json"), types.EcosystemNPM),
				mkResult("orphan", "", types.EcosystemNPM),
			},
		},
	}
	got := GroupByLockFile(rep)
	if len(got) != 2 {
		t.Fatalf("want 2 groups, got %d", len(got))
	}
	if got[len(got)-1].Label != UnknownSourceLabel {
		t.Errorf("unknown group not last: labels = [%q, %q]", got[0].Label, got[1].Label)
	}
}

// TestGroupByLockFile_RelativeScanPath: when ScanPath is not absolute,
// we cannot compute a meaningful relative form → fall back to basename.
func TestGroupByLockFile_RelativeScanPath(t *testing.T) {
	rep := types.ScanReport{
		ScanPath: "relative/repo",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemComposer: {mkResult("x", abs("elsewhere", "composer.lock"), types.EcosystemComposer)},
		},
	}
	got := GroupByLockFile(rep)
	if len(got) != 1 || got[0].Label != "composer.lock" {
		t.Fatalf("want basename fallback composer.lock, got %+v", got)
	}
}

// TestRender_RoutesToRegisteredFactory: orchestrator must look up the
// renderer by cfg.Output.Format and invoke it. We install a capturing
// fake under a unique format name so the test is independent of which
// production renderers have been migrated to the factory pattern yet.
func TestRender_RoutesToRegisteredFactory(t *testing.T) {
	var got *i18n.Translator
	withFactory(t, "fake-route", func(tr *i18n.Translator) Renderer {
		got = tr
		return capturingRenderer{t: tr}
	})

	var buf bytes.Buffer
	if err := Render(&buf, types.ScanReport{}, baseCfg("fake-route", "en")); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if got == nil {
		t.Fatal("factory was not invoked")
	}
	if buf.Len() == 0 {
		t.Error("renderer produced no output")
	}
}

// TestRender_UsesTranslator_BasedOnCfgLang: cfg.Output.Lang must flow
// into the translator handed to the renderer. With lang=ja the
// translated "report.title" must contain the Japanese rendering
// ("レポート"), proving end-to-end propagation through the factory.
func TestRender_UsesTranslator_BasedOnCfgLang(t *testing.T) {
	withFactory(t, "fake-lang", func(tr *i18n.Translator) Renderer {
		return capturingRenderer{t: tr}
	})

	var buf bytes.Buffer
	if err := Render(&buf, types.ScanReport{}, baseCfg("fake-lang", "ja")); err != nil {
		t.Fatalf("Render: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "レポート") {
		t.Errorf("ja render output missing Japanese title; got %q", out)
	}
}

// TestRender_UnknownFormat_Errors: orchestrator must surface an error
// (not panic, not silently write nothing) when no factory is registered
// for the configured format.
func TestRender_UnknownFormat_Errors(t *testing.T) {
	var buf bytes.Buffer
	err := Render(&buf, types.ScanReport{}, baseCfg("does-not-exist", "en"))
	if err == nil {
		t.Fatal("expected error for unknown format, got nil")
	}
	if buf.Len() != 0 {
		t.Errorf("unknown format wrote bytes before erroring: %q", buf.String())
	}
	if !strings.Contains(err.Error(), "does-not-exist") {
		t.Errorf("error should name the bad format; got %v", err)
	}
}

// TestRender_UnknownLangFallsBackToEnglish: i18n.Load tolerates unknown
// languages by falling back to en and warning on stderr. The orchestrator
// must inherit that behaviour — render still succeeds, output reads as
// English.
func TestRender_UnknownLangFallsBackToEnglish(t *testing.T) {
	withFactory(t, "fake-lang-fb", func(tr *i18n.Translator) Renderer {
		return capturingRenderer{t: tr}
	})

	var buf bytes.Buffer
	if err := Render(&buf, types.ScanReport{}, baseCfg("fake-lang-fb", "xx")); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !strings.Contains(buf.String(), "libscan report") {
		t.Errorf("unknown lang should fall back to en; got %q", buf.String())
	}
}

// TestSeverityLabel: every Severity enum value resolves through the
// "severity.<lc>" key family. Verified against the en locale because
// it ships every key by construction (i18n key-coverage test).
func TestSeverityLabel(t *testing.T) {
	tr, err := i18n.Load("en")
	if err != nil {
		t.Fatalf("i18n.Load: %v", err)
	}
	cases := []struct {
		in   types.Severity
		want string
	}{
		{types.SeverityCritical, "CRITICAL"},
		{types.SeverityHigh, "HIGH"},
		{types.SeverityMedium, "MEDIUM"},
		{types.SeverityLow, "LOW"},
		{types.SeverityUnknown, "UNKNOWN"},
		{types.Severity(""), "UNKNOWN"}, // empty → unknown
	}
	for _, c := range cases {
		got := SeverityLabel(tr, c.in)
		if got != c.want {
			t.Errorf("SeverityLabel(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestSeverityLabel_JaLocale: spot-check that severity labels translate.
// "緊急" is the Japanese rendering of CRITICAL per ja.json.
func TestSeverityLabel_JaLocale(t *testing.T) {
	tr, err := i18n.Load("ja")
	if err != nil {
		t.Fatalf("i18n.Load: %v", err)
	}
	if got := SeverityLabel(tr, types.SeverityCritical); got != "緊急" {
		t.Errorf("SeverityLabel(critical, ja) = %q, want 緊急", got)
	}
}

// TestVerdictLabel: every supported decision resolves; case-insensitive.
// Empty / unknown decisions resolve through the "verdict.unknown" key
// (which falls back to the literal key when missing — that's the
// translator's contract, not a bug).
func TestVerdictLabel(t *testing.T) {
	tr, err := i18n.Load("en")
	if err != nil {
		t.Fatalf("i18n.Load: %v", err)
	}
	cases := []struct {
		in   string
		want string
	}{
		{"BLOCK", tr.T("verdict.block")},
		{"block", tr.T("verdict.block")},
		{"  Review ", tr.T("verdict.review")},
		{"SAFE", tr.T("verdict.safe")},
	}
	for _, c := range cases {
		if got := VerdictLabel(tr, c.in); got != c.want {
			t.Errorf("VerdictLabel(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// Empty decision routes to verdict.unknown; we don't assert the
	// translation text (the key may legitimately fall back to itself
	// if a locale omits it) but the result must not be an empty string.
	if got := VerdictLabel(tr, ""); got == "" {
		t.Error("VerdictLabel(\"\") must not return an empty string")
	}
}

// TestVerdictLabel_JaLocale: spot-check that verdict labels translate.
// "ブロック" is the Japanese rendering of BLOCK per ja.json.
func TestVerdictLabel_JaLocale(t *testing.T) {
	tr, err := i18n.Load("ja")
	if err != nil {
		t.Fatalf("i18n.Load: %v", err)
	}
	if got := VerdictLabel(tr, "BLOCK"); got != "ブロック" {
		t.Errorf("VerdictLabel(BLOCK, ja) = %q, want ブロック", got)
	}
}

// TestRegisterFactory_NilIsNoOp: registering a nil factory must not
// nuke an existing entry — guards against an init-order bug where a
// renderer package conditionally returns nil.
func TestRegisterFactory_NilIsNoOp(t *testing.T) {
	withFactory(t, "fake-nil", func(tr *i18n.Translator) Renderer {
		return capturingRenderer{t: tr}
	})
	RegisterFactory("fake-nil", nil)
	if _, ok := factories["fake-nil"]; !ok {
		t.Fatal("nil RegisterFactory wiped the existing entry")
	}
}

// TestGroupByLockFile_LockFileOutsideScanRoot: an absolute lock file
// that lives outside ScanPath should not show as "../..": fall back to
// basename so the label stays readable.
func TestGroupByLockFile_LockFileOutsideScanRoot(t *testing.T) {
	scan := abs("repo")
	outside := abs("other", "composer.lock")
	rep := types.ScanReport{
		ScanPath: scan,
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemComposer: {mkResult("x", outside, types.EcosystemComposer)},
		},
	}
	got := GroupByLockFile(rep)
	if len(got) != 1 || got[0].Label != "composer.lock" {
		t.Fatalf("want basename fallback composer.lock, got %+v", got)
	}
}
