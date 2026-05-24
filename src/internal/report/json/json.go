// Package json renders a ScanReport as indented, deterministic JSON.
//
// Determinism: map iteration order is randomized in Go, so the
// Ecosystems map and the BySeverity map are materialized into ordered
// structures before encoding. The result is byte-for-byte stable for a
// given input report.
package json

import (
	encjson "encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/vocweb/libscan-cli/src/internal/report"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// renderer is the concrete implementation; exported only via New.
type renderer struct{}

// New returns a Renderer that emits indent=2 JSON.
func New() report.Renderer { return &renderer{} }

// Ext implements report.Renderer.
func (renderer) Ext() string { return "json" }

// orderedReport is a wire-format mirror of types.ScanReport that
// replaces the unordered maps with ordered slices so the JSON encoder
// produces deterministic byte output. Field tags match the original
// types.ScanReport JSON shape for the top-level keys.
type orderedReport struct {
	GeneratedAt string                      `json:"generatedAt"`
	ScanPath    string                      `json:"scanPath"`
	Ecosystems  []ecosystemBucket           `json:"ecosystems"`
	Summary     orderedSummary              `json:"summary"`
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
	EOLRuntimes          int                 `json:"eolRuntimes"`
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
func (renderer) Render(w io.Writer, r types.ScanReport) error {
	out := toOrdered(r)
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
func toOrdered(r types.ScanReport) orderedReport {
	ecoKeys := make([]types.Ecosystem, 0, len(r.Ecosystems))
	for k := range r.Ecosystems {
		ecoKeys = append(ecoKeys, k)
	}
	sort.Slice(ecoKeys, func(i, j int) bool {
		return string(ecoKeys[i]) < string(ecoKeys[j])
	})
	buckets := make([]ecosystemBucket, 0, len(ecoKeys))
	for _, k := range ecoKeys {
		// Defensive copy so callers can't observe later mutation.
		results := append([]types.EnrichedResult(nil), r.Ecosystems[k]...)
		// Ensure each EnrichedResult.Vulnerabilities is non-nil for
		// stable JSON ([] vs null).
		for i := range results {
			if results[i].Vulnerabilities == nil {
				results[i].Vulnerabilities = []types.Vulnerability{}
			}
		}
		buckets = append(buckets, ecosystemBucket{Ecosystem: k, Results: results})
	}

	sevPairs := make([]severityCountPair, 0, len(severityOrder))
	seen := make(map[types.Severity]bool, len(severityOrder))
	for _, s := range severityOrder {
		seen[s] = true
		sevPairs = append(sevPairs, severityCountPair{Severity: s, Count: r.Summary.BySeverity[s]})
	}
	// Append any extra severities that aren't in the canonical list to
	// keep the encoder total. Sorted for determinism.
	extras := make([]types.Severity, 0)
	for k := range r.Summary.BySeverity {
		if !seen[k] {
			extras = append(extras, k)
		}
	}
	sort.Slice(extras, func(i, j int) bool { return string(extras[i]) < string(extras[j]) })
	for _, s := range extras {
		sevPairs = append(sevPairs, severityCountPair{Severity: s, Count: r.Summary.BySeverity[s]})
	}

	return orderedReport{
		// time.Time.MarshalJSON would emit RFC-3339 with sub-second
		// precision; format explicitly so golden tests with zero-value
		// times don't drift.
		GeneratedAt: r.GeneratedAt.UTC().Format("2006-01-02T15:04:05Z"),
		ScanPath:    r.ScanPath,
		Ecosystems:  buckets,
		Summary: orderedSummary{
			TotalPackages:        r.Summary.TotalPackages,
			TotalVulnerabilities: r.Summary.TotalVulnerabilities,
			BySeverity:           sevPairs,
			UpgradesAvailable:    r.Summary.UpgradesAvailable,
			EOLRuntimes:          r.Summary.EOLRuntimes,
		},
	}
}
