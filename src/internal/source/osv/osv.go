// Package osv implements the CVESource interface against OSV.dev's
// public API.
//
// Two endpoints are used (blueprint §7.1):
//
//   - POST /v1/querybatch     — bulk (package, version) → []vulnIDs lookup.
//   - GET  /v1/vulns/{id}     — per-advisory detail (severity, ranges, summary).
//
// The batch endpoint accepts up to 1000 queries per request; this
// package chunks the input package list accordingly. After receiving
// the ID list it fans out detail lookups concurrently, deduplicating
// IDs so an advisory affecting many packages is fetched at most once.
//
// Transport policy (timeout, retries, User-Agent) is owned by the
// shared httpclient; this package only models the OSV payloads.
package osv

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"

	"github.com/vocweb/libscan-cli/src/internal/httpclient"
	"github.com/vocweb/libscan-cli/src/internal/severity"
	"github.com/vocweb/libscan-cli/src/internal/types"
)

// DefaultEndpoint is the production OSV.dev base URL. Tests inject
// httptest.Server.URL instead.
const DefaultEndpoint = "https://api.osv.dev"

// maxBatchSize is OSV.dev's documented per-request query cap.
const maxBatchSize = 1000

// detailConcurrency bounds in-flight /v1/vulns/{id} requests. The
// number is intentionally modest: OSV serves these from a CDN but we
// don't want one scan to monopolise bandwidth or get rate-limited.
const detailConcurrency = 8

// Client is the OSV.dev CVESource implementation.
type Client struct {
	http     *httpclient.Client
	endpoint string
}

// New constructs an OSV client. If endpoint is empty DefaultEndpoint is
// used. The httpclient is reused across all requests so connection
// pooling and retry policy apply uniformly.
func New(client *httpclient.Client, endpoint string) *Client {
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	endpoint = strings.TrimRight(endpoint, "/")
	return &Client{http: client, endpoint: endpoint}
}

// --- Wire types -----------------------------------------------------------

type batchRequest struct {
	Queries []batchQuery `json:"queries"`
}

type batchQuery struct {
	Package batchPackage `json:"package"`
	Version string       `json:"version"`
}

type batchPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type batchResponse struct {
	Results []batchResult `json:"results"`
}

type batchResult struct {
	Vulns []batchVuln `json:"vulns"`
}

type batchVuln struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
}

// vulnDetail mirrors the subset of /v1/vulns/{id} we care about. OSV
// returns many more fields; json.Decoder ignores the rest.
type vulnDetail struct {
	ID               string                 `json:"id"`
	Aliases          []string               `json:"aliases"`
	Summary          string                 `json:"summary"`
	Details          string                 `json:"details"`
	Severity         []severityEntry        `json:"severity"`
	Affected         []affectedEntry        `json:"affected"`
	References       []referenceEntry       `json:"references"`
	DatabaseSpecific map[string]interface{} `json:"database_specific"`
}

type severityEntry struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type affectedEntry struct {
	Ranges           []rangeEntry           `json:"ranges"`
	DatabaseSpecific map[string]interface{} `json:"database_specific"`
}

type rangeEntry struct {
	Type   string       `json:"type"`
	Events []rangeEvent `json:"events"`
}

type rangeEvent struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

type referenceEntry struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// --- Public API -----------------------------------------------------------

// QueryBatch implements source.CVESource. Returned slice has the same
// length and ordering as pkgs; entries are non-nil (possibly empty).
func (c *Client) QueryBatch(ctx context.Context, pkgs []types.Package) ([][]types.Vulnerability, error) {
	if c == nil || c.http == nil {
		return nil, errors.New("osv: nil client")
	}
	out := make([][]types.Vulnerability, len(pkgs))
	for i := range out {
		out[i] = []types.Vulnerability{}
	}
	if len(pkgs) == 0 {
		return out, nil
	}

	// Phase 1: fetch ID lists in batched chunks.
	idsPerPkg := make([][]string, len(pkgs))
	for start := 0; start < len(pkgs); start += maxBatchSize {
		end := start + maxBatchSize
		if end > len(pkgs) {
			end = len(pkgs)
		}
		chunk := pkgs[start:end]
		req := batchRequest{Queries: make([]batchQuery, 0, len(chunk))}
		for _, p := range chunk {
			req.Queries = append(req.Queries, batchQuery{
				Package: batchPackage{Name: p.Name, Ecosystem: ecosystemFor(p.Ecosystem)},
				Version: p.Version,
			})
		}
		var resp batchResponse
		url := c.endpoint + "/v1/querybatch"
		if err := c.http.DoJSON(ctx, "POST", url, req, &resp); err != nil {
			return nil, fmt.Errorf("osv: querybatch: %w", err)
		}
		// Defensive: OSV should return one result per query. If the
		// server returns fewer, treat the tail as empty rather than
		// panic.
		for i := range chunk {
			if i >= len(resp.Results) {
				break
			}
			ids := make([]string, 0, len(resp.Results[i].Vulns))
			for _, v := range resp.Results[i].Vulns {
				if v.ID != "" {
					ids = append(ids, v.ID)
				}
			}
			idsPerPkg[start+i] = ids
		}
	}

	// Phase 2: fetch unique advisory details concurrently.
	unique := make(map[string]struct{})
	for _, ids := range idsPerPkg {
		for _, id := range ids {
			unique[id] = struct{}{}
		}
	}
	details, err := c.fetchDetails(ctx, unique)
	if err != nil {
		return nil, err
	}

	// Phase 3: stitch detail back onto each package's ID list.
	for i, ids := range idsPerPkg {
		vs := make([]types.Vulnerability, 0, len(ids))
		for _, id := range ids {
			d, ok := details[id]
			if !ok {
				continue
			}
			vs = append(vs, vulnFromDetail(d, pkgs[i]))
		}
		out[i] = vs
	}
	return out, nil
}

// fetchDetails concurrently retrieves /v1/vulns/{id} for each id in
// unique. Errors are fail-fast: the first non-nil error cancels the
// rest via ctx and is returned.
func (c *Client) fetchDetails(ctx context.Context, unique map[string]struct{}) (map[string]vulnDetail, error) {
	out := make(map[string]vulnDetail, len(unique))
	if len(unique) == 0 {
		return out, nil
	}

	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		firstMu sync.Mutex
		firstE  error
	)
	sem := make(chan struct{}, detailConcurrency)
	setErr := func(e error) {
		firstMu.Lock()
		if firstE == nil {
			firstE = e
			cancel()
		}
		firstMu.Unlock()
	}

	for id := range unique {
		// Pre-cancellation check so we don't spawn extra goroutines
		// after the first failure.
		if subCtx.Err() != nil {
			break
		}
		id := id
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			var d vulnDetail
			url := c.endpoint + "/v1/vulns/" + id
			if err := c.http.DoJSON(subCtx, "GET", url, nil, &d); err != nil {
				// 404 → advisory withdrawn between batch and detail.
				// Treat as "no detail" rather than abort the run.
				var he *httpclient.HTTPError
				if errors.As(err, &he) && he.StatusCode == 404 {
					return
				}
				// Context cancellation triggered by a sibling error
				// should not overwrite the original error.
				if errors.Is(err, context.Canceled) && firstE != nil {
					return
				}
				setErr(fmt.Errorf("osv: vulns/%s: %w", id, err))
				return
			}
			mu.Lock()
			out[id] = d
			mu.Unlock()
		}()
	}
	wg.Wait()
	if firstE != nil {
		return nil, firstE
	}
	return out, nil
}

// --- Mapping helpers ------------------------------------------------------

// ecosystemFor converts the libscan-cli ecosystem identifier to OSV's
// vocabulary. Unknown ecosystems fall through unchanged so a typo
// surfaces as an OSV 400 rather than silent mis-classification.
func ecosystemFor(e types.Ecosystem) string {
	switch e {
	case types.EcosystemComposer:
		return "Packagist"
	case types.EcosystemNPM:
		return "npm"
	default:
		return string(e)
	}
}

// vulnFromDetail flattens an OSV advisory into the project's
// Vulnerability type for the given package.
func vulnFromDetail(d vulnDetail, pkg types.Package) types.Vulnerability {
	score := maxCVSSScore(d.Severity)
	if score == 0 {
		// Fallback: GitHub Advisory Database puts a textual severity
		// under database_specific.severity ("LOW"/"MODERATE"/"HIGH"/
		// "CRITICAL"). Convert that to a representative score so the
		// bucket lands in the right range.
		if s, ok := d.DatabaseSpecific["severity"].(string); ok {
			score = ghsaTextToScore(s)
		}
	}
	sev := severity.Bucket(score)

	return types.Vulnerability{
		ID:        canonicalID(d),
		Summary:   pickSummary(d),
		Severity:  sev,
		CVSSScore: score,
		FixedIn:   pickFixed(d, pkg),
		Reference: pickReference(d),
	}
}

// maxCVSSScore scans the advisory's severity entries for CVSS_V3 (and
// CVSS_V4) scores and returns the highest base score. OSV stores
// scores as CVSS vector strings; the base score is the numeric prefix
// in the "AV:N/.../BaseScore=X.X" rendering used by some entries, but
// canonically the vector starts with "CVSS:3.1/...". We pull the
// "BaseScore" if explicitly present, otherwise we let downstream skip
// to the GHSA fallback.
func maxCVSSScore(entries []severityEntry) float64 {
	var best float64
	for _, e := range entries {
		if !isCVSSv3OrHigher(e.Type) {
			continue
		}
		s := parseCVSSScore(e.Score)
		if s > best {
			best = s
		}
	}
	return best
}

func isCVSSv3OrHigher(t string) bool {
	switch strings.ToUpper(t) {
	case "CVSS_V3", "CVSS_V4":
		return true
	}
	return false
}

// parseCVSSScore extracts a base score from an OSV severity.score
// value. OSV typically stores the full CVSS vector
// ("CVSS:3.1/AV:N/AC:L/..."); some feeds publish a bare numeric
// ("7.5") or embed "BaseScore=X.X". All three are handled. For CVSS
// v3.x vectors the base score is computed per FIRST.org spec; v4
// vectors fall through to 0 so the caller can use GHSA fallback.
func parseCVSSScore(s string) float64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	// Bare numeric form.
	if v, ok := parseFloat(s); ok {
		return clampScore(v)
	}
	// Vector form may embed a "BaseScore=X.X" segment in some feeds.
	upper := strings.ToUpper(s)
	if idx := strings.Index(upper, "BASESCORE="); idx >= 0 {
		rest := s[idx+len("BASESCORE="):]
		// score runs until the next '/' or end-of-string
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			rest = rest[:slash]
		}
		if v, ok := parseFloat(strings.TrimSpace(rest)); ok {
			return clampScore(v)
		}
	}
	// CVSS v3.x vector: compute base score per FIRST spec.
	if strings.HasPrefix(upper, "CVSS:3.") {
		if v, ok := cvssV3BaseScore(s); ok {
			return clampScore(v)
		}
	}
	// CVSS v4 vector: full calculator not implemented (the v4 formula
	// is materially more complex than v3). Return 0 and rely on the
	// GHSA textual fallback. Most OSV records that publish a v4
	// vector also publish a v3 entry, so this is rarely the only data.
	return 0
}

// --- CVSS v3.x base score calculator -------------------------------------
//
// Implements the metric-to-score formulas from
// https://www.first.org/cvss/v3.1/specification-document (§7.1) and the
// identical v3.0 spec. Only base metrics are computed; temporal and
// environmental groups are ignored. Returns (score, true) on a usable
// vector or (0, false) when required metrics are missing or malformed.

// cvssMetricValue maps a single metric value to its numeric weight, with
// the Privileges Required weights dependent on Scope.
var (
	cvssAV = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
	cvssAC = map[string]float64{"L": 0.77, "H": 0.44}
	cvssUI = map[string]float64{"N": 0.85, "R": 0.62}
	cvssCIA = map[string]float64{"N": 0.0, "L": 0.22, "H": 0.56}
	// Privileges Required is scope-dependent.
	cvssPRUnchanged = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	cvssPRChanged   = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}
)

func cvssV3BaseScore(vector string) (float64, bool) {
	// Strip the leading "CVSS:3.x" prefix.
	parts := strings.Split(vector, "/")
	if len(parts) < 2 {
		return 0, false
	}
	m := make(map[string]string, len(parts))
	for _, seg := range parts[1:] {
		kv := strings.SplitN(seg, ":", 2)
		if len(kv) != 2 {
			continue
		}
		m[strings.ToUpper(strings.TrimSpace(kv[0]))] = strings.ToUpper(strings.TrimSpace(kv[1]))
	}

	av, okAV := cvssAV[m["AV"]]
	ac, okAC := cvssAC[m["AC"]]
	ui, okUI := cvssUI[m["UI"]]
	c, okC := cvssCIA[m["C"]]
	i, okI := cvssCIA[m["I"]]
	a, okA := cvssCIA[m["A"]]
	scope := m["S"]
	if scope != "U" && scope != "C" {
		return 0, false
	}
	var pr float64
	var okPR bool
	if scope == "U" {
		pr, okPR = cvssPRUnchanged[m["PR"]]
	} else {
		pr, okPR = cvssPRChanged[m["PR"]]
	}
	if !(okAV && okAC && okUI && okC && okI && okA && okPR) {
		return 0, false
	}

	iss := 1 - ((1 - c) * (1 - i) * (1 - a))
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * av * ac * pr * ui

	sum := impact + exploitability
	if scope == "C" {
		sum = 1.08 * sum
	}
	if sum > 10 {
		sum = 10
	}
	return cvssRoundup(sum), true
}

// cvssRoundup implements the spec's "Roundup" function: round up to the
// next 0.1. Uses integer math (×100000) to avoid float drift.
func cvssRoundup(x float64) float64 {
	n := int(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000.0
	}
	return float64(n/10000+1) / 10.0
}

func parseFloat(s string) (float64, bool) {
	var f float64
	_, err := fmt.Sscanf(s, "%f", &f)
	if err != nil {
		return 0, false
	}
	return f, true
}

func clampScore(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 10 {
		return 10
	}
	return v
}

// ghsaTextToScore maps GitHub's textual severity to a representative
// CVSS base score so the existing severity bucketing keeps working.
// We pick the bucket midpoint / lower-bound so the bucket assignment
// is stable.
func ghsaTextToScore(s string) float64 {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return 9.5
	case "HIGH":
		return 7.5
	case "MODERATE", "MEDIUM":
		return 5.5
	case "LOW":
		return 2.5
	}
	return 0
}

// canonicalID prefers a CVE alias when available so duplicate
// GHSA/CVE pairs collapse to the more widely-recognised identifier.
func canonicalID(d vulnDetail) string {
	for _, a := range d.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	return d.ID
}

func pickSummary(d vulnDetail) string {
	if s := strings.TrimSpace(d.Summary); s != "" {
		return s
	}
	// Fall back to the first non-empty line of Details. Keep it short
	// so report tables stay readable.
	if det := strings.TrimSpace(d.Details); det != "" {
		if nl := strings.IndexByte(det, '\n'); nl > 0 {
			return strings.TrimSpace(det[:nl])
		}
		return det
	}
	return d.ID
}

// pickFixed walks the affected ranges and returns the smallest "fixed"
// version event. OSV may list multiple ranges (e.g. for a multi-branch
// CVE); the smallest fixed version is the most actionable upgrade
// target.
func pickFixed(d vulnDetail, pkg types.Package) string {
	var best string
	for _, aff := range d.Affected {
		for _, r := range aff.Ranges {
			for _, ev := range r.Events {
				if ev.Fixed == "" {
					continue
				}
				if best == "" || compareSemverLoose(ev.Fixed, best) < 0 {
					best = ev.Fixed
				}
			}
		}
	}
	return best
}

// compareSemverLoose is a tolerant lexical-then-numeric comparison so
// we don't need to import a semver library here just to pick the
// "smaller" fixed version. Returns <0, 0, >0 like strings.Compare.
//
// It splits on '.' and compares numeric segments numerically, falling
// back to string compare for non-numeric segments (e.g. "1.0.0-beta").
func compareSemverLoose(a, b string) int {
	sa := strings.Split(a, ".")
	sb := strings.Split(b, ".")
	n := len(sa)
	if len(sb) < n {
		n = len(sb)
	}
	for i := 0; i < n; i++ {
		ai, aok := parseInt(sa[i])
		bi, bok := parseInt(sb[i])
		if aok && bok {
			if ai != bi {
				if ai < bi {
					return -1
				}
				return 1
			}
			continue
		}
		if c := strings.Compare(sa[i], sb[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(sa) < len(sb):
		return -1
	case len(sa) > len(sb):
		return 1
	}
	return 0
}

func parseInt(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
		n = n*10 + int(r-'0')
	}
	return n, true
}

// pickReference returns the first ADVISORY-typed reference, falling
// back to a constructed osv.dev URL so the report always has a link.
func pickReference(d vulnDetail) string {
	for _, r := range d.References {
		if strings.EqualFold(r.Type, "ADVISORY") && r.URL != "" {
			return r.URL
		}
	}
	for _, r := range d.References {
		if r.URL != "" {
			return r.URL
		}
	}
	if d.ID != "" {
		return "https://osv.dev/vulnerability/" + d.ID
	}
	return ""
}
