// Package types defines the shared domain types that flow between the
// pipeline stages (scanner -> parser -> aggregator -> report).
//
// These types form the stable contract between packages; changing them
// is a cross-cutting change. JSON tags use camelCase so the JSON report
// is consumable by web tooling without further transformation.
package types

import "time"

// Ecosystem identifies the package ecosystem a Package belongs to.
// Values map directly to OSV.dev's ecosystem identifiers (see
// docs/blueprints §7.1):
//
//	EcosystemComposer -> "Packagist"
//	EcosystemNPM      -> "npm"
type Ecosystem string

// Supported ecosystems for v1.
const (
	EcosystemComposer Ecosystem = "composer"
	EcosystemNPM      Ecosystem = "npm"
)

// Package is a single resolved dependency parsed from a lock file.
type Package struct {
	// Name is the package identifier as it appears in the lock file
	// (e.g. "laravel/framework" for composer, "next" for npm). It is
	// kept in the source ecosystem's native format; cross-ecosystem
	// canonicalization happens at the source layer.
	Name string `json:"name"`
	// Version is the exact, resolved version string (e.g. "11.2.0").
	Version string `json:"version"`
	// Ecosystem identifies which registry / OSV ecosystem this package
	// belongs to.
	Ecosystem Ecosystem `json:"ecosystem"`
	// LockFile is the absolute path to the lock file that produced
	// this package. Useful for warnings and multi-lockfile repos.
	LockFile string `json:"lockFile"`
}

// Severity is a coarse CVSS-v3 bucket. Buckets are assigned by
// internal/severity (CRITICAL >= 9.0, HIGH 7.0-8.9, MEDIUM 4.0-6.9,
// LOW < 4.0, UNKNOWN when no score is available).
type Severity string

// Ordered severity buckets, highest first. Code that sorts or compares
// severities should use internal/severity helpers rather than rely on
// the string ordering.
const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityUnknown  Severity = "UNKNOWN"
)

// Vulnerability is a single advisory record returned by a CVE source.
type Vulnerability struct {
	// ID is the canonical advisory identifier (e.g. "CVE-2024-12345"
	// or "GHSA-xxxx-xxxx-xxxx").
	ID string `json:"id"`
	// Summary is a short, human-readable description.
	Summary string `json:"summary"`
	// Severity is the bucketed severity derived from CVSSScore.
	Severity Severity `json:"severity"`
	// CVSSScore is the CVSS v3 base score (0.0-10.0). Zero indicates
	// the upstream advisory did not provide a score.
	CVSSScore float64 `json:"cvssScore"`
	// FixedIn is the smallest semver "fixed" version from the OSV
	// affected ranges; empty if no fix is known.
	FixedIn string `json:"fixedIn"`
	// Reference is a canonical URL for the advisory.
	Reference string `json:"reference"`
	// EPSSScore is the FIRST.org EPSS exploit-probability score in
	// [0.0, 1.0]; zero when unknown / not enriched.
	EPSSScore float64 `json:"epssScore"`
	// KEVListed is true when the advisory's CVE appears in CISA's
	// Known Exploited Vulnerabilities catalog.
	KEVListed bool `json:"kevListed"`
}

// EOLStatus describes the end-of-life status of a runtime / framework
// (PHP, Node.js, Laravel, Next.js, ...) as returned by endoflife.date.
//
// Use the Urgency(now, warnMonths) helper (in eol_urgency.go) to
// classify an EOLStatus into the ordered UrgencyUnknown / Supported /
// Warn / Expired buckets used by the aggregator summary and by the
// text/pdf/docx renderers for sort + cell rendering.
type EOLStatus struct {
	// Product is the endoflife.date product identifier (e.g. "php",
	// "nodejs", "laravel").
	Product string `json:"product"`
	// Cycle is the major / minor cycle string (e.g. "8.1").
	Cycle string `json:"cycle"`
	// EOL is true when the cycle has reached end-of-life.
	EOL bool `json:"eol"`
	// EOLDate is the ISO-8601 end-of-life date (empty if not set).
	EOLDate string `json:"eolDate"`
	// LatestPatch is the latest patch release within this cycle, when
	// upstream provides it.
	LatestPatch string `json:"latestPatch"`
}

// EnrichedResult is the per-package output of the aggregator stage: a
// Package augmented with registry version info, EOL data, and the list
// of known vulnerabilities.
type EnrichedResult struct {
	// Package is the input package.
	Package Package `json:"package"`
	// LatestVersion is the latest stable version from the registry,
	// or the literal string "N/A" if the package is not present in
	// the registry (AC-013).
	LatestVersion string `json:"latestVersion"`
	// UpgradeAvailable is true when LatestVersion is strictly greater
	// than Package.Version under semver comparison.
	UpgradeAvailable bool `json:"upgradeAvailable"`
	// EOL is non-nil when the package's runtime / framework was
	// matched against an endoflife.date product.
	EOL *EOLStatus `json:"eol,omitempty"`
	// Vulnerabilities is the list of advisories affecting this exact
	// (name, version). Empty slice (not nil) when none are found.
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
	// MaxSeverity is the highest severity bucket across
	// Vulnerabilities; SeverityUnknown when the list is empty.
	MaxSeverity Severity `json:"maxSeverity"`
	// SuggestedFix is a semver target that satisfies every "fixedIn"
	// range across Vulnerabilities; empty when no upgrade is needed
	// or no fix is published.
	SuggestedFix string `json:"suggestedFix"`
	// UpgradeRiskClass classifies the SuggestedFix delta from
	// Package.Version under semver ("patch" | "minor" | "major" |
	// "unknown"); empty when no fix exists.
	UpgradeRiskClass string `json:"upgradeRiskClass"`
	// DepKind reports whether the package is a direct dependency of
	// the project ("direct") or pulled in transitively ("transitive");
	// empty when no manifest reader was wired.
	DepKind string `json:"depKind"`
	// RiskScore is a composite ranking signal derived from severity,
	// EPSS, KEV listing, and dep kind; higher = more actionable.
	RiskScore float64 `json:"riskScore"`
	// UrgencyRank is the numeric EOL urgency bucket (Unknown=0,
	// Supported=1, Warn=2, Expired=3) computed at aggregation time
	// from EOL via EOLStatus.Urgency(now, warnMonths). Renderers reuse
	// this for sort + bucket display without re-injecting the clock.
	// Zero when no EOL data attaches to the runtime.
	UrgencyRank int `json:"urgencyRank"`
}

// Summary holds aggregate counts for a ScanReport. Counts are over all
// EnrichedResults across all ecosystems.
type Summary struct {
	// TotalPackages is the count of distinct (name, version) pairs
	// across all parsed lock files.
	TotalPackages int `json:"totalPackages"`
	// TotalVulnerabilities is the sum of len(EnrichedResult.Vulnerabilities)
	// across the report.
	TotalVulnerabilities int `json:"totalVulnerabilities"`
	// BySeverity maps each severity bucket to the number of
	// EnrichedResults whose MaxSeverity equals that bucket.
	BySeverity map[Severity]int `json:"bySeverity"`
	// UpgradesAvailable counts EnrichedResults where UpgradeAvailable
	// is true.
	UpgradesAvailable int `json:"upgradesAvailable"`
	// EOLRuntimes counts unique EOL products flagged in the report.
	// Preserved with pre-eol-enrichment semantics: distinct products
	// whose EOLStatus.EOL flag is true. Renderers that want the
	// expired+warn breakdown should read EOLExpired / EOLWarnSoon.
	EOLRuntimes int `json:"eolRuntimes"`
	// EOLExpired counts EnrichedResults whose runtime urgency is
	// UrgencyExpired (past EOL date, or EOL=true with unparseable
	// date). Computed at aggregation time against a single injected
	// clock so all four EOL counters are mutually consistent.
	EOLExpired int `json:"eolExpired"`
	// EOLWarnSoon counts results whose EOL date falls within the
	// configured warn window (report.eol_warn_months). Zero when the
	// warn window is disabled (warnMonths <= 0).
	EOLWarnSoon int `json:"eolWarnSoon"`
	// EOLSupported counts results whose EOL date is comfortably in
	// the future (outside the warn window).
	EOLSupported int `json:"eolSupported"`
	// EOLUnknown counts results with no EOL data available (the
	// package did not map onto an endoflife.date product, or upstream
	// returned no record).
	EOLUnknown int `json:"eolUnknown"`
}

// Verdict is the actionable decision derived from a ScanReport: a
// single PASS / REVIEW / BLOCK call plus the inputs that produced it.
// Renderers surface this so a PM can act without re-reading the table.
type Verdict struct {
	// Decision is one of "SAFE", "REVIEW", or "BLOCK".
	Decision string `json:"decision"`
	// Reason is a one-line human summary explaining the Decision.
	Reason string `json:"reason"`
	// BlockCount is the number of vulnerabilities whose CVSS meets or
	// exceeds BlockCVSS (or which are KEV-listed when KEV is wired).
	BlockCount int `json:"blockCount"`
	// ReviewCount is the number of vulnerabilities at or above
	// WarnCVSS but below BlockCVSS.
	ReviewCount int `json:"reviewCount"`
	// SafeCount is the number of vulnerabilities below WarnCVSS.
	SafeCount int `json:"safeCount"`
	// BlockCVSS is the CVSS threshold (inclusive) used for BLOCK.
	BlockCVSS float64 `json:"blockCVSS"`
	// WarnCVSS is the CVSS threshold (inclusive) used for REVIEW.
	WarnCVSS float64 `json:"warnCVSS"`
	// EnrichSkipped is true when EPSS/KEV/manifest enrichment was
	// skipped (offline mode or best-effort failure); callers should
	// treat the verdict as a CVSS-only baseline.
	EnrichSkipped bool `json:"enrichSkipped"`
}

// ScanReport is the top-level artifact rendered by every Renderer.
type ScanReport struct {
	// GeneratedAt is the UTC time the scan completed.
	GeneratedAt time.Time `json:"generatedAt"`
	// ScanPath is the absolute path that was walked.
	ScanPath string `json:"scanPath"`
	// Ecosystems groups EnrichedResults by their source ecosystem so
	// the report can render per-section tables.
	Ecosystems map[Ecosystem][]EnrichedResult `json:"ecosystems"`
	// Summary holds the aggregate counts.
	Summary Summary `json:"summary"`
	// Verdict is the assembled PASS/REVIEW/BLOCK decision for the run.
	Verdict Verdict `json:"verdict"`
	// Warnings collects non-fatal messages produced during the scan
	// (e.g. best-effort enrichment failures). Omitted from JSON when
	// empty to preserve pre-v0.2 output shape.
	Warnings []string `json:"warnings,omitempty"`
}
