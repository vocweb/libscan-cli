// Package json renders a ScanReport as indented, deterministic JSON.
//
// Determinism: map iteration order is randomized in Go, so the
// Ecosystems map and the BySeverity map are materialized into ordered
// structures before encoding. The result is byte-for-byte stable for a
// given input report.
//
// i18n policy (T007): JSON is a machine-consumable wire format. All
// existing field names, enum string values (severity, verdict.decision),
// and structural shape remain in ENGLISH regardless of --lang to keep
// downstream consumers stable. The translator is used only to record
// the configured language as an additive informational field at
// `metadata.lang` (purely advisory; consumers may ignore it).
package json

import (
	encjson "encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/vocweb/libscan-cli/src/internal/i18n"
	"github.com/vocweb/libscan-cli/src/internal/report"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// renderer is the concrete implementation; exported only via New.
//
// The translator is held only to surface its Lang() code in
// metadata.lang. JSON payload values (keys, enum strings) are NEVER
// run through t.T — that is a deliberate backward-compat decision.
type renderer struct {
	t *i18n.Translator
}

// New returns a Renderer that emits indent=2 JSON. The translator may
// be nil (legacy callers that pre-date i18n); in that case the emitted
// metadata.lang defaults to "en".
func New(t *i18n.Translator) report.Renderer { return &renderer{t: t} }

// init registers the JSON factory with the report orchestrator so the
// CLI / orchestrator can dispatch on `--format json` without importing
// this package directly (avoids an import cycle).
func init() {
	report.RegisterFactory("json", func(t *i18n.Translator) report.Renderer {
		return New(t)
	})
}

// Ext implements report.Renderer.
func (renderer) Ext() string { return "json" }

// orderedReport is a wire-format mirror of types.ScanReport that
// replaces the unordered maps with ordered slices so the JSON encoder
// produces deterministic byte output. Field tags match the original
// types.ScanReport JSON shape for the top-level keys.
type orderedReport struct {
	GeneratedAt string            `json:"generatedAt"`
	ScanPath    string            `json:"scanPath"`
	Ecosystems  []ecosystemBucket `json:"ecosystems"`
	Summary     orderedSummary    `json:"summary"`
	// Verdict is the actionability decision (PRD §6). Emitted as a
	// pointer so the zero-value Verdict (e.g. tests that build a
	// ScanReport without calling the aggregator) can be omitted from
	// the wire format and preserve byte-level backward compatibility
	// for pre-v0.2 fixtures.
	Verdict *types.Verdict `json:"verdict,omitempty"`
	// Warnings carries non-fatal pipeline messages (best-effort
	// enrichment failures, etc.). The omitempty tag keeps the legacy
	// JSON shape when no warnings were produced.
	Warnings []string `json:"warnings,omitempty"`
	// Metadata is additive (T007). It currently carries only the
	// language code; future advisory fields (renderer version, etc.)
	// can land here without breaking the legacy schema.
	Metadata metadataDTO `json:"metadata"`
}

// metadataDTO is the advisory metadata block. Lang reflects the
// configured --lang at render time; it is informational only and does
// NOT imply that payload strings have been translated.
type metadataDTO struct {
	Lang string `json:"lang"`
}

type ecosystemBucket struct {
	Ecosystem types.Ecosystem        `json:"ecosystem"`
	Results   []types.EnrichedResult `json:"results"`
}

type orderedSummary struct {
	TotalPackages        int                 `json:"totalPackages"`
	TotalVulnerabilities int                 `json:"totalVulnerabilities"`
	BySeverity           []severityCountPair `json:"bySeverity"`
	UpgradesAvailable    int                 `json:"upgradesAvailable"`
	// EOLRuntimes is preserved for backward compatibility (count of
	// unique EOL products with EOLStatus.EOL=true).
	EOLRuntimes int `json:"eolRuntimes"`
	// EOLExpired / EOLWarnSoon / EOLSupported / EOLUnknown surface the
	// 4-bucket urgency breakdown computed by the aggregator (T004) so
	// JSON consumers can drive dashboards / CI gates without recomputing
	// the urgency against their own clock. Always emitted (zero is a
	// meaningful value).
	EOLExpired   int `json:"eolExpired"`
	EOLWarnSoon  int `json:"eolWarnSoon"`
	EOLSupported int `json:"eolSupported"`
	EOLUnknown   int `json:"eolUnknown"`
}

type severityCountPair struct {
	Severity types.Severity `json:"severity"`
	Count    int            `json:"count"`
}

// severityOrder defines a stable highest-first ordering for BySeverity
// output. Severities not in this list (should never happen) are
// appended in lexicographic order to keep the encoder total.
var severityOrder = []types.Severity{
	types.SeverityCritical,
	types.SeverityHigh,
	types.SeverityMedium,
	types.SeverityLow,
	types.SeverityUnknown,
}

// Render implements report.Renderer. The output is RFC-8259 JSON with
// two-space indentation and a trailing newline.
func (r *renderer) Render(w io.Writer, rep types.ScanReport) error {
	out := r.toOrdered(rep)
	enc := encjson.NewEncoder(w)
	enc.SetIndent("", "  ")
	// Preserve characters like '&', '<', '>' as-is in advisory URLs and
	// summaries; the default escaping would make golden tests brittle.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return fmt.Errorf("report/json: encode: %w", err)
	}
	return nil
}

// toOrdered converts a ScanReport to its deterministic wire form. It
// sorts ecosystems by their string key and emits BySeverity in
// severityOrder.
func (r *renderer) toOrdered(rep types.ScanReport) orderedReport {
	ecoKeys := make([]types.Ecosystem, 0, len(rep.Ecosystems))
	for k := range rep.Ecosystems {
		ecoKeys = append(ecoKeys, k)
	}
	sort.Slice(ecoKeys, func(i, j int) bool {
		return string(ecoKeys[i]) < string(ecoKeys[j])
	})
	buckets := make([]ecosystemBucket, 0, len(ecoKeys))
	for _, k := range ecoKeys {
		// Defensive copy so callers can't observe later mutation.
		results := append([]types.EnrichedResult(nil), rep.Ecosystems[k]...)
		// Ensure each EnrichedResult.Vulnerabilities is non-nil for
		// stable JSON ([] vs null).
		for i := range results {
			if results[i].Vulnerabilities == nil {
				results[i].Vulnerabilities = []types.Vulnerability{}
			}
		}
		// Sort results by UrgencyRank desc (Expired=3 → Warn=2 →
		// Supported=1 → Unknown=0). This is a BREAKING change in
		// ordering for JSON consumers that relied on the previous
		// (aggregator-supplied risk) order. Stable sort preserves the
		// upstream alpha / risk order within each urgency bucket so
		// renderers and CI gates see deterministic output.
		sort.SliceStable(results, func(i, j int) bool {
			return results[i].UrgencyRank > results[j].UrgencyRank
		})
		buckets = append(buckets, ecosystemBucket{Ecosystem: k, Results: results})
	}

	sevPairs := make([]severityCountPair, 0, len(severityOrder))
	seen := make(map[types.Severity]bool, len(severityOrder))
	for _, s := range severityOrder {
		seen[s] = true
		sevPairs = append(sevPairs, severityCountPair{Severity: s, Count: rep.Summary.BySeverity[s]})
	}
	// Append any extra severities that aren't in the canonical list to
	// keep the encoder total. Sorted for determinism.
	extras := make([]types.Severity, 0)
	for k := range rep.Summary.BySeverity {
		if !seen[k] {
			extras = append(extras, k)
		}
	}
	sort.Slice(extras, func(i, j int) bool { return string(extras[i]) < string(extras[j]) })
	for _, s := range extras {
		sevPairs = append(sevPairs, severityCountPair{Severity: s, Count: rep.Summary.BySeverity[s]})
	}

	var verdictPtr *types.Verdict
	// Emit the verdict block only when the aggregator actually
	// populated a decision. The zero-value Verdict.Decision is ""
	// (which would otherwise serialize as a confusing "decision": "").
	if rep.Verdict.Decision != "" {
		v := rep.Verdict
		verdictPtr = &v
	}
	// Defensive copy of warnings so the wire-format slice cannot be
	// mutated by callers after Render returns.
	var warnings []string
	if len(rep.Warnings) > 0 {
		warnings = append([]string(nil), rep.Warnings...)
	}

	// Resolve lang code. Nil translator (legacy callers) → "en".
	lang := "en"
	if r.t != nil {
		if l := r.t.Lang(); l != "" {
			lang = l
		}
	}

	return orderedReport{
		// time.Time.MarshalJSON would emit RFC-3339 with sub-second
		// precision; format explicitly so golden tests with zero-value
		// times don't drift.
		GeneratedAt: rep.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z"),
		ScanPath:    rep.ScanPath,
		Ecosystems:  buckets,
		Summary: orderedSummary{
			TotalPackages:        rep.Summary.TotalPackages,
			TotalVulnerabilities: rep.Summary.TotalVulnerabilities,
			BySeverity:           sevPairs,
			UpgradesAvailable:    rep.Summary.UpgradesAvailable,
			EOLRuntimes:          rep.Summary.EOLRuntimes,
			EOLExpired:           rep.Summary.EOLExpired,
			EOLWarnSoon:          rep.Summary.EOLWarnSoon,
			EOLSupported:         rep.Summary.EOLSupported,
			EOLUnknown:           rep.Summary.EOLUnknown,
		},
		Verdict:  verdictPtr,
		Warnings: warnings,
		Metadata: metadataDTO{Lang: lang},
	}
}
