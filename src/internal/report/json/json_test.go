package json

import (
	"bytes"
	encjson "encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vocweb/libscan-cli/src/internal/i18n"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// sampleReport builds a deterministic report used by every test case.
func sampleReport() types.ScanReport {
	return types.ScanReport{
		GeneratedAt: time.Date(2026, 5, 24, 10, 0, 0, 0, time.UTC),
		ScanPath:    "/tmp/repo",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemNPM: {{
				Package:          types.Package{Name: "next", Version: "14.0.0", Ecosystem: types.EcosystemNPM, LockFile: "/tmp/repo/package-lock.json"},
				LatestVersion:    "14.2.0",
				UpgradeAvailable: true,
				Vulnerabilities: []types.Vulnerability{{
					ID: "GHSA-aaaa", Summary: "RCE", Severity: types.SeverityHigh, CVSSScore: 8.1, FixedIn: "14.1.0", Reference: "https://example.test/a",
				}},
				MaxSeverity:  types.SeverityHigh,
				SuggestedFix: "14.1.0",
			}},
			types.EcosystemComposer: {{
				Package:          types.Package{Name: "laravel/framework", Version: "11.2.0", Ecosystem: types.EcosystemComposer, LockFile: "/tmp/repo/composer.lock"},
				LatestVersion:    "11.3.0",
				UpgradeAvailable: true,
				Vulnerabilities: []types.Vulnerability{{
					ID: "CVE-2024-1", Summary: "SQLi", Severity: types.SeverityCritical, CVSSScore: 9.8, FixedIn: "11.3.0", Reference: "https://example.test/c",
				}},
				MaxSeverity:  types.SeverityCritical,
				SuggestedFix: "11.3.0",
			}},
		},
		Summary: types.Summary{
			TotalPackages:        2,
			TotalVulnerabilities: 2,
			BySeverity: map[types.Severity]int{
				types.SeverityCritical: 1,
				types.SeverityHigh:     1,
			},
			UpgradesAvailable: 2,
			EOLRuntimes:       0,
		},
	}
}

// TestRender_Deterministic verifies that two consecutive renders of
// the same report produce byte-identical output despite map randomization.
func TestRender_Deterministic(t *testing.T) {
	r := New(nil)
	rep := sampleReport()

	var a, b bytes.Buffer
	if err := r.Render(&a, rep); err != nil {
		t.Fatalf("first render: %v", err)
	}
	if err := r.Render(&b, rep); err != nil {
		t.Fatalf("second render: %v", err)
	}
	if a.String() != b.String() {
		t.Fatalf("non-deterministic output:\n--a--\n%s\n--b--\n%s", a.String(), b.String())
	}
}

// TestRender_Golden checks a stable substring ordering: composer
// ecosystem sorts before npm alphabetically.
func TestRender_Golden(t *testing.T) {
	var buf bytes.Buffer
	if err := New(nil).Render(&buf, sampleReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	cIdx := strings.Index(out, `"ecosystem": "composer"`)
	nIdx := strings.Index(out, `"ecosystem": "npm"`)
	if cIdx < 0 || nIdx < 0 {
		t.Fatalf("ecosystem keys missing in output:\n%s", out)
	}
	if cIdx > nIdx {
		t.Fatalf("composer should appear before npm; got composer@%d npm@%d", cIdx, nIdx)
	}
	if !strings.Contains(out, `"generatedAt": "2026-05-24T10:00:00Z"`) {
		t.Fatalf("generatedAt missing or wrong format: %s", out)
	}
	// BySeverity emits CRITICAL first.
	if !strings.Contains(out, `"severity": "CRITICAL"`) {
		t.Fatalf("expected CRITICAL severity entry in summary")
	}
	critIdx := strings.Index(out, `"severity": "CRITICAL"`)
	highIdx := strings.Index(out, `"severity": "HIGH"`)
	if critIdx < 0 || highIdx < 0 || critIdx > highIdx {
		t.Fatalf("severity ordering wrong: crit=%d high=%d", critIdx, highIdx)
	}
}

// TestRender_RoundTrip ensures the emitted JSON is well-formed and
// parses back into a generic map without error.
func TestRender_RoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := New(nil).Render(&buf, sampleReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	var v map[string]any
	if err := encjson.Unmarshal(buf.Bytes(), &v); err != nil {
		t.Fatalf("round-trip unmarshal: %v\nbytes:\n%s", err, buf.String())
	}
	if v["scanPath"] != "/tmp/repo" {
		t.Fatalf("scanPath mismatch: %v", v["scanPath"])
	}
}

// TestExt verifies the file-extension contract.
func TestExt(t *testing.T) {
	if got := New(nil).Ext(); got != "json" {
		t.Fatalf("Ext() = %q, want %q", got, "json")
	}
}

// TestRender_BackwardCompat verifies PRD AC-015: a JSON consumer
// written against the pre-v0.2 schema (no EPSSScore / KEVListed /
// UpgradeRiskClass / DepKind / RiskScore / Verdict / Warnings) can
// still decode every legacy field correctly. New fields are additive;
// they may be present on the wire but the legacy struct must ignore
// them silently.
func TestRender_BackwardCompat(t *testing.T) {
	type legacyVuln struct {
		ID        string  `json:"id"`
		Summary   string  `json:"summary"`
		Severity  string  `json:"severity"`
		CVSSScore float64 `json:"cvssScore"`
		FixedIn   string  `json:"fixedIn"`
		Reference string  `json:"reference"`
	}
	type legacyPackage struct {
		Name      string `json:"name"`
		Version   string `json:"version"`
		Ecosystem string `json:"ecosystem"`
		LockFile  string `json:"lockFile"`
	}
	type legacyResult struct {
		Package          legacyPackage `json:"package"`
		LatestVersion    string        `json:"latestVersion"`
		UpgradeAvailable bool          `json:"upgradeAvailable"`
		Vulnerabilities  []legacyVuln  `json:"vulnerabilities"`
		MaxSeverity      string        `json:"maxSeverity"`
		SuggestedFix     string        `json:"suggestedFix"`
	}
	type legacyBucket struct {
		Ecosystem string         `json:"ecosystem"`
		Results   []legacyResult `json:"results"`
	}
	type legacySeverityPair struct {
		Severity string `json:"severity"`
		Count    int    `json:"count"`
	}
	type legacySummary struct {
		TotalPackages        int                  `json:"totalPackages"`
		TotalVulnerabilities int                  `json:"totalVulnerabilities"`
		BySeverity           []legacySeverityPair `json:"bySeverity"`
		UpgradesAvailable    int                  `json:"upgradesAvailable"`
		EOLRuntimes          int                  `json:"eolRuntimes"`
	}
	type legacyReport struct {
		GeneratedAt string         `json:"generatedAt"`
		ScanPath    string         `json:"scanPath"`
		Ecosystems  []legacyBucket `json:"ecosystems"`
		Summary     legacySummary  `json:"summary"`
	}

	var buf bytes.Buffer
	if err := New(nil).Render(&buf, sampleReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	var legacy legacyReport
	if err := encjson.Unmarshal(buf.Bytes(), &legacy); err != nil {
		t.Fatalf("legacy decode: %v\nbytes:\n%s", err, buf.String())
	}
	if legacy.ScanPath != "/tmp/repo" {
		t.Errorf("legacy ScanPath = %q, want /tmp/repo", legacy.ScanPath)
	}
	if legacy.GeneratedAt != "2026-05-24T10:00:00Z" {
		t.Errorf("legacy GeneratedAt = %q", legacy.GeneratedAt)
	}
	if legacy.Summary.TotalPackages != 2 || legacy.Summary.TotalVulnerabilities != 2 {
		t.Errorf("legacy summary mismatch: %+v", legacy.Summary)
	}
	if len(legacy.Ecosystems) != 2 {
		t.Fatalf("legacy ecosystems = %d, want 2", len(legacy.Ecosystems))
	}
	// composer sorts first.
	if legacy.Ecosystems[0].Ecosystem != "composer" || legacy.Ecosystems[1].Ecosystem != "npm" {
		t.Errorf("legacy ecosystem order: %q, %q", legacy.Ecosystems[0].Ecosystem, legacy.Ecosystems[1].Ecosystem)
	}
	gotNPM := legacy.Ecosystems[1].Results[0]
	if gotNPM.Package.Name != "next" || gotNPM.LatestVersion != "14.2.0" || !gotNPM.UpgradeAvailable {
		t.Errorf("legacy npm result mismatch: %+v", gotNPM)
	}
	if len(gotNPM.Vulnerabilities) != 1 || gotNPM.Vulnerabilities[0].ID != "GHSA-aaaa" {
		t.Errorf("legacy npm vuln mismatch: %+v", gotNPM.Vulnerabilities)
	}
	// New fields MUST be absent from default sample (sample has no
	// verdict / warnings populated).
	if strings.Contains(buf.String(), `"verdict"`) {
		t.Errorf("sample report has empty verdict; key should be omitted, got:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), `"warnings"`) {
		t.Errorf("sample report has no warnings; key should be omitted, got:\n%s", buf.String())
	}
}

// TestRender_VerdictEmitted verifies that a populated Verdict.Decision
// surfaces in the JSON output, and that omitempty kicks in only for the
// zero-value case.
func TestRender_VerdictEmitted(t *testing.T) {
	rep := sampleReport()
	rep.Verdict = types.Verdict{
		Decision:    "BLOCK",
		Reason:      "1 BLOCK finding",
		BlockCount:  1,
		ReviewCount: 0,
		SafeCount:   1,
		BlockCVSS:   9.0,
		WarnCVSS:    7.0,
	}
	var buf bytes.Buffer
	if err := New(nil).Render(&buf, rep); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, `"decision": "BLOCK"`) {
		t.Errorf("expected decision BLOCK in output:\n%s", out)
	}
	if !strings.Contains(out, `"blockCount": 1`) {
		t.Errorf("expected blockCount=1 in output:\n%s", out)
	}
}

// TestRender_WarningsOmitEmpty verifies that empty Warnings collapses
// the JSON key entirely (preserves pre-v0.2 byte shape) and a populated
// slice surfaces verbatim.
func TestRender_WarningsOmitEmpty(t *testing.T) {
	rep := sampleReport()

	var buf bytes.Buffer
	if err := New(nil).Render(&buf, rep); err != nil {
		t.Fatalf("render empty warnings: %v", err)
	}
	if strings.Contains(buf.String(), `"warnings"`) {
		t.Errorf("empty warnings should be omitted:\n%s", buf.String())
	}

	rep.Warnings = []string{"epss unreachable", "kev stale"}
	buf.Reset()
	if err := New(nil).Render(&buf, rep); err != nil {
		t.Fatalf("render with warnings: %v", err)
	}
	if !strings.Contains(buf.String(), `"epss unreachable"`) ||
		!strings.Contains(buf.String(), `"kev stale"`) {
		t.Errorf("warnings missing from output:\n%s", buf.String())
	}
}

// TestRenderer_JSON_MetadataLang verifies that metadata.lang reflects
// the configured language for every supported code (en/ja/vi) and that
// a nil translator defaults to "en". The JSON is parsed via
// encoding/json instead of substring-matching to avoid false positives.
func TestRenderer_JSON_MetadataLang(t *testing.T) {
	cases := []struct {
		lang string
		want string
	}{
		{"en", "en"},
		{"ja", "ja"},
		{"vi", "vi"},
	}
	for _, tc := range cases {
		t.Run(tc.lang, func(t *testing.T) {
			tr, err := i18n.Load(tc.lang)
			if err != nil {
				t.Fatalf("i18n.Load(%q): %v", tc.lang, err)
			}
			var buf bytes.Buffer
			if err := New(tr).Render(&buf, sampleReport()); err != nil {
				t.Fatalf("render: %v", err)
			}
			var got struct {
				Metadata struct {
					Lang string `json:"lang"`
				} `json:"metadata"`
			}
			if err := encjson.Unmarshal(buf.Bytes(), &got); err != nil {
				t.Fatalf("unmarshal: %v\nbytes:\n%s", err, buf.String())
			}
			if got.Metadata.Lang != tc.want {
				t.Errorf("metadata.lang = %q, want %q", got.Metadata.Lang, tc.want)
			}
		})
	}

	// Nil translator → "en" (legacy callers that pre-date i18n).
	var buf bytes.Buffer
	if err := New(nil).Render(&buf, sampleReport()); err != nil {
		t.Fatalf("nil-translator render: %v", err)
	}
	var got struct {
		Metadata struct {
			Lang string `json:"lang"`
		} `json:"metadata"`
	}
	if err := encjson.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("nil-translator unmarshal: %v", err)
	}
	if got.Metadata.Lang != "en" {
		t.Errorf("nil translator metadata.lang = %q, want \"en\"", got.Metadata.Lang)
	}
}

// TestRenderer_JSON_EnumStable verifies that severity and verdict
// enum strings remain in their canonical ENGLISH form regardless of
// the configured language. JSON is a machine-consumable wire format —
// translating enum values would silently break every downstream
// consumer (jq filters, CI gates, dashboards). lang=ja is the worst
// case because Japanese locale has the widest character delta.
func TestRenderer_JSON_EnumStable(t *testing.T) {
	tr, err := i18n.Load("ja")
	if err != nil {
		t.Fatalf("i18n.Load(ja): %v", err)
	}
	rep := sampleReport()
	rep.Verdict = types.Verdict{
		Decision:    "BLOCK",
		Reason:      "1 BLOCK finding",
		BlockCount:  1,
		ReviewCount: 0,
		SafeCount:   1,
		BlockCVSS:   9.0,
		WarnCVSS:    7.0,
	}

	var buf bytes.Buffer
	if err := New(tr).Render(&buf, rep); err != nil {
		t.Fatalf("render: %v", err)
	}

	// Decode just enough to inspect every severity site + verdict.
	type vuln struct {
		Severity string `json:"severity"`
	}
	type result struct {
		MaxSeverity     string `json:"maxSeverity"`
		Vulnerabilities []vuln `json:"vulnerabilities"`
	}
	type bucket struct {
		Ecosystem string   `json:"ecosystem"`
		Results   []result `json:"results"`
	}
	type sevPair struct {
		Severity string `json:"severity"`
	}
	type summary struct {
		BySeverity []sevPair `json:"bySeverity"`
	}
	type verdict struct {
		Decision string `json:"decision"`
	}
	var got struct {
		Ecosystems []bucket `json:"ecosystems"`
		Summary    summary  `json:"summary"`
		Verdict    verdict  `json:"verdict"`
	}
	if err := encjson.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v\nbytes:\n%s", err, buf.String())
	}

	validSeverity := map[string]bool{
		"CRITICAL": true, "HIGH": true, "MEDIUM": true, "LOW": true, "UNKNOWN": true,
	}
	for _, b := range got.Ecosystems {
		for _, r := range b.Results {
			if !validSeverity[r.MaxSeverity] {
				t.Errorf("ecosystem %s: maxSeverity = %q is not a canonical enum",
					b.Ecosystem, r.MaxSeverity)
			}
			for _, v := range r.Vulnerabilities {
				if !validSeverity[v.Severity] {
					t.Errorf("ecosystem %s: vuln severity = %q is not a canonical enum",
						b.Ecosystem, v.Severity)
				}
			}
		}
	}
	for _, p := range got.Summary.BySeverity {
		if !validSeverity[p.Severity] {
			t.Errorf("summary.bySeverity entry %q is not a canonical enum", p.Severity)
		}
	}

	validVerdict := map[string]bool{"BLOCK": true, "REVIEW": true, "SAFE": true}
	if !validVerdict[got.Verdict.Decision] {
		t.Errorf("verdict.decision = %q is not a canonical enum", got.Verdict.Decision)
	}

	// Also sanity-check the raw bytes: no Japanese characters should
	// appear in severity / decision values (translator only stamps
	// metadata.lang; payload stays English).
	raw := buf.String()
	for _, jp := range []string{"重大", "高", "中", "低", "ブロック", "確認", "安全"} {
		if strings.Contains(raw, jp) {
			t.Errorf("translated enum %q leaked into JSON payload:\n%s", jp, raw)
		}
	}
}

// TestRenderer_JSON_BackwardCompat snapshots a known fixture's output
// and asserts every pre-existing top-level key + nested key from the
// v0.1.1 schema is still present with the same name and JSON type.
// The newly-added metadata block is additive; consumers that ignore
// unknown fields (which is the encoding/json default) remain unbroken.
func TestRenderer_JSON_BackwardCompat(t *testing.T) {
	tr, err := i18n.Load("en")
	if err != nil {
		t.Fatalf("i18n.Load(en): %v", err)
	}
	var buf bytes.Buffer
	if err := New(tr).Render(&buf, sampleReport()); err != nil {
		t.Fatalf("render: %v", err)
	}

	var top map[string]any
	if err := encjson.Unmarshal(buf.Bytes(), &top); err != nil {
		t.Fatalf("unmarshal top: %v\nbytes:\n%s", err, buf.String())
	}

	// Every key listed here existed in v0.1.1 and MUST still be present.
	wantTopKeys := []string{"generatedAt", "scanPath", "ecosystems", "summary"}
	for _, k := range wantTopKeys {
		if _, ok := top[k]; !ok {
			t.Errorf("v0.1.1 top-level key %q missing", k)
		}
	}

	// Type checks for the load-bearing top-level shapes.
	if _, ok := top["generatedAt"].(string); !ok {
		t.Errorf("generatedAt: expected string, got %T", top["generatedAt"])
	}
	if _, ok := top["scanPath"].(string); !ok {
		t.Errorf("scanPath: expected string, got %T", top["scanPath"])
	}
	ecos, ok := top["ecosystems"].([]any)
	if !ok {
		t.Fatalf("ecosystems: expected array, got %T", top["ecosystems"])
	}
	if len(ecos) != 2 {
		t.Fatalf("ecosystems length = %d, want 2", len(ecos))
	}

	// Per-ecosystem keys.
	wantEcoKeys := []string{"ecosystem", "results"}
	for i, e := range ecos {
		m, ok := e.(map[string]any)
		if !ok {
			t.Fatalf("ecosystems[%d]: expected object, got %T", i, e)
		}
		for _, k := range wantEcoKeys {
			if _, ok := m[k]; !ok {
				t.Errorf("ecosystems[%d]: legacy key %q missing", i, k)
			}
		}
	}

	// Per-result keys (drill into first bucket's first result).
	firstBucket := ecos[0].(map[string]any)
	results := firstBucket["results"].([]any)
	if len(results) == 0 {
		t.Fatal("first bucket has no results")
	}
	resMap := results[0].(map[string]any)
	wantResKeys := []string{"package", "latestVersion", "upgradeAvailable",
		"vulnerabilities", "maxSeverity", "suggestedFix"}
	for _, k := range wantResKeys {
		if _, ok := resMap[k]; !ok {
			t.Errorf("results[0]: legacy key %q missing", k)
		}
	}
	pkgMap := resMap["package"].(map[string]any)
	wantPkgKeys := []string{"name", "version", "ecosystem", "lockFile"}
	for _, k := range wantPkgKeys {
		if _, ok := pkgMap[k]; !ok {
			t.Errorf("results[0].package: legacy key %q missing", k)
		}
	}
	vulns := resMap["vulnerabilities"].([]any)
	if len(vulns) == 0 {
		t.Fatal("first result has no vulnerabilities")
	}
	vMap := vulns[0].(map[string]any)
	wantVulnKeys := []string{"id", "summary", "severity", "cvssScore", "fixedIn", "reference"}
	for _, k := range wantVulnKeys {
		if _, ok := vMap[k]; !ok {
			t.Errorf("vulnerabilities[0]: legacy key %q missing", k)
		}
	}

	// Summary keys.
	sumMap, ok := top["summary"].(map[string]any)
	if !ok {
		t.Fatalf("summary: expected object, got %T", top["summary"])
	}
	wantSumKeys := []string{"totalPackages", "totalVulnerabilities", "bySeverity",
		"upgradesAvailable", "eolRuntimes"}
	for _, k := range wantSumKeys {
		if _, ok := sumMap[k]; !ok {
			t.Errorf("summary: legacy key %q missing", k)
		}
	}

	// Additive: metadata.lang must be present (this is the only new
	// always-emitted top-level key from T007).
	mdMap, ok := top["metadata"].(map[string]any)
	if !ok {
		t.Fatalf("metadata: expected object, got %T", top["metadata"])
	}
	if mdMap["lang"] != "en" {
		t.Errorf("metadata.lang = %v, want \"en\"", mdMap["lang"])
	}
}

// urgencyReport builds a single-ecosystem report whose four results
// span the four UrgencyRank buckets in deliberately-scrambled input
// order so a renderer that forgets to sort fails loudly. Names are
// alpha-distinct so the stable-sort tie-breaker is observable.
func urgencyReport() types.ScanReport {
	mk := func(name string, urgency int) types.EnrichedResult {
		return types.EnrichedResult{
			Package:         types.Package{Name: name, Version: "1.0.0", Ecosystem: types.EcosystemNPM, LockFile: "/tmp/repo/package-lock.json"},
			LatestVersion:   "1.0.0",
			Vulnerabilities: []types.Vulnerability{},
			MaxSeverity:     types.SeverityUnknown,
			UrgencyRank:     urgency,
		}
	}
	return types.ScanReport{
		GeneratedAt: time.Date(2026, 5, 25, 0, 0, 0, 0, time.UTC),
		ScanPath:    "/tmp/repo",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemNPM: {
				mk("bb-supported", 1),
				mk("aa-expired", 3),
				mk("dd-unknown", 0),
				mk("cc-warn", 2),
			},
		},
		Summary: types.Summary{
			TotalPackages:        4,
			TotalVulnerabilities: 0,
			BySeverity:           map[types.Severity]int{types.SeverityUnknown: 4},
			EOLExpired:           1,
			EOLWarnSoon:          1,
			EOLSupported:         1,
			EOLUnknown:           1,
			EOLRuntimes:          1,
		},
	}
}

// TestJSON_RuntimesSortedByUrgency asserts the JSON renderer emits
// EnrichedResults sorted by UrgencyRank desc within each ecosystem
// bucket (BREAKING change from pre-T008 risk-only ordering).
func TestJSON_RuntimesSortedByUrgency(t *testing.T) {
	var buf bytes.Buffer
	if err := New(nil).Render(&buf, urgencyReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	type result struct {
		Package     struct{ Name string } `json:"package"`
		UrgencyRank int                   `json:"urgencyRank"`
	}
	type bucket struct {
		Ecosystem string   `json:"ecosystem"`
		Results   []result `json:"results"`
	}
	var got struct {
		Ecosystems []bucket `json:"ecosystems"`
	}
	if err := encjson.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v\nbytes:\n%s", err, buf.String())
	}
	if len(got.Ecosystems) != 1 {
		t.Fatalf("ecosystems len = %d, want 1", len(got.Ecosystems))
	}
	results := got.Ecosystems[0].Results
	if len(results) != 4 {
		t.Fatalf("results len = %d, want 4", len(results))
	}
	wantOrder := []int{3, 2, 1, 0}
	for i, w := range wantOrder {
		if results[i].UrgencyRank != w {
			t.Errorf("results[%d].urgencyRank = %d, want %d (full order: %+v)",
				i, results[i].UrgencyRank, w, results)
		}
	}
	// Also confirm desc order (AC: first >= last).
	if results[0].UrgencyRank < results[len(results)-1].UrgencyRank {
		t.Errorf("not sorted desc: first=%d last=%d",
			results[0].UrgencyRank, results[len(results)-1].UrgencyRank)
	}
}

// TestJSONSummary_HasEOLBreakdownFields asserts all four bucket fields
// are present in the summary with the values the aggregator stamped.
func TestJSONSummary_HasEOLBreakdownFields(t *testing.T) {
	var buf bytes.Buffer
	if err := New(nil).Render(&buf, urgencyReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	var top struct {
		Summary map[string]any `json:"summary"`
	}
	if err := encjson.Unmarshal(buf.Bytes(), &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, k := range []string{"eolExpired", "eolWarnSoon", "eolSupported", "eolUnknown"} {
		v, ok := top.Summary[k]
		if !ok {
			t.Errorf("summary.%s missing", k)
			continue
		}
		// Each bucket should be 1 in the fixture.
		if f, _ := v.(float64); f != 1 {
			t.Errorf("summary.%s = %v, want 1", k, v)
		}
	}
}

// TestJSON_UrgencyRankPerRuntime asserts each emitted result carries
// the per-runtime urgencyRank int (0-3).
func TestJSON_UrgencyRankPerRuntime(t *testing.T) {
	var buf bytes.Buffer
	if err := New(nil).Render(&buf, urgencyReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	var top struct {
		Ecosystems []struct {
			Results []map[string]any `json:"results"`
		} `json:"ecosystems"`
	}
	if err := encjson.Unmarshal(buf.Bytes(), &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	seen := map[int]bool{}
	for _, b := range top.Ecosystems {
		for _, r := range b.Results {
			raw, ok := r["urgencyRank"]
			if !ok {
				t.Errorf("result missing urgencyRank: %+v", r)
				continue
			}
			f, ok := raw.(float64)
			if !ok {
				t.Errorf("urgencyRank not numeric: %T %v", raw, raw)
				continue
			}
			seen[int(f)] = true
		}
	}
	for _, want := range []int{0, 1, 2, 3} {
		if !seen[want] {
			t.Errorf("urgencyRank %d not observed; seen=%v", want, seen)
		}
	}
}

// TestJSON_NoWarn_StillSorts asserts that even when no Warn bucket
// exists (warnMonths=0 scenario), the renderer still sorts
// expired → supported → unknown desc by UrgencyRank.
func TestJSON_NoWarn_StillSorts(t *testing.T) {
	mk := func(name string, urgency int) types.EnrichedResult {
		return types.EnrichedResult{
			Package:         types.Package{Name: name, Version: "1.0.0", Ecosystem: types.EcosystemNPM, LockFile: "/tmp/repo/package-lock.json"},
			LatestVersion:   "1.0.0",
			Vulnerabilities: []types.Vulnerability{},
			MaxSeverity:     types.SeverityUnknown,
			UrgencyRank:     urgency,
		}
	}
	rep := types.ScanReport{
		GeneratedAt: time.Date(2026, 5, 25, 0, 0, 0, 0, time.UTC),
		ScanPath:    "/tmp/repo",
		Ecosystems: map[types.Ecosystem][]types.EnrichedResult{
			types.EcosystemNPM: {
				mk("dd-unknown", 0),
				mk("bb-supported", 1),
				mk("aa-expired", 3),
			},
		},
		Summary: types.Summary{
			TotalPackages: 3,
			BySeverity:    map[types.Severity]int{types.SeverityUnknown: 3},
			EOLExpired:    1,
			EOLSupported:  1,
			EOLUnknown:    1,
		},
	}
	var buf bytes.Buffer
	if err := New(nil).Render(&buf, rep); err != nil {
		t.Fatalf("render: %v", err)
	}
	var top struct {
		Ecosystems []struct {
			Results []struct {
				UrgencyRank int `json:"urgencyRank"`
			} `json:"results"`
		} `json:"ecosystems"`
	}
	if err := encjson.Unmarshal(buf.Bytes(), &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	results := top.Ecosystems[0].Results
	wantOrder := []int{3, 1, 0}
	if len(results) != len(wantOrder) {
		t.Fatalf("results len = %d, want %d", len(results), len(wantOrder))
	}
	for i, w := range wantOrder {
		if results[i].UrgencyRank != w {
			t.Errorf("results[%d].urgencyRank = %d, want %d", i, results[i].UrgencyRank, w)
		}
	}
}

// TestJSON_BackcompatEOLRuntimes asserts the legacy summary.eolRuntimes
// field is still emitted alongside the new bucket counts.
func TestJSON_BackcompatEOLRuntimes(t *testing.T) {
	var buf bytes.Buffer
	if err := New(nil).Render(&buf, urgencyReport()); err != nil {
		t.Fatalf("render: %v", err)
	}
	var top struct {
		Summary map[string]any `json:"summary"`
	}
	if err := encjson.Unmarshal(buf.Bytes(), &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	v, ok := top.Summary["eolRuntimes"]
	if !ok {
		t.Fatalf("summary.eolRuntimes missing (legacy field MUST remain)")
	}
	if f, _ := v.(float64); f != 1 {
		t.Errorf("summary.eolRuntimes = %v, want 1", v)
	}
}

// TestEmptyReport renders a zero-value-ish report without panicking
// and still emits valid JSON.
func TestEmptyReport(t *testing.T) {
	rep := types.ScanReport{
		GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		ScanPath:    "/empty",
		Ecosystems:  map[types.Ecosystem][]types.EnrichedResult{},
		Summary:     types.Summary{BySeverity: map[types.Severity]int{}},
	}
	var buf bytes.Buffer
	if err := New(nil).Render(&buf, rep); err != nil {
		t.Fatalf("render empty: %v", err)
	}
	var v map[string]any
	if err := encjson.Unmarshal(buf.Bytes(), &v); err != nil {
		t.Fatalf("empty round-trip: %v", err)
	}
}
