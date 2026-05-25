package types

import "time"

// Urgency is an ordered severity for EOL status: higher = more urgent.
// Used by renderers to sort runtime rows and by aggregator to bucket
// EOL counts for the summary section.
type Urgency int

// Ordered urgency buckets, lowest first. The numeric order is part of
// the contract — callers compare with `<` / `>`.
const (
	// UrgencyUnknown applies when no EOL data is available for the
	// runtime (e.g. Product == "" or EOLDate unparseable without an
	// explicit EOL flag).
	UrgencyUnknown Urgency = 0
	// UrgencySupported means the runtime has a known future EOL date
	// outside the warn window.
	UrgencySupported Urgency = 1
	// UrgencyWarn means the runtime is still supported but its EOL
	// date is within the configured warn window.
	UrgencyWarn Urgency = 2
	// UrgencyExpired means the runtime has reached end-of-life (date
	// is in the past, or EOL flag is true with no parseable date).
	UrgencyExpired Urgency = 3
)

// String returns the lowercase tag used in JSON output and locale
// keys ("unknown" / "supported" / "warn" / "expired").
func (u Urgency) String() string {
	switch u {
	case UrgencySupported:
		return "supported"
	case UrgencyWarn:
		return "warn"
	case UrgencyExpired:
		return "expired"
	default:
		return "unknown"
	}
}

// approxMonth is the coarse month length used for the warn window.
// EOL warnings are a heuristic, not a calendar calculation; using a
// fixed 30-day month keeps the helper pure and timezone-agnostic.
const approxMonth = 30 * 24 * time.Hour

// Urgency classifies the EOL status relative to `now`. `warnMonths`
// controls the warn window; values <= 0 disable the warn bucket so
// every still-supported runtime returns UrgencySupported.
//
// The caller injects `now` (typically `time.Now().UTC()`) so tests
// stay deterministic without a global clock.
func (e EOLStatus) Urgency(now time.Time, warnMonths int) Urgency {
	if e.Product == "" {
		return UrgencyUnknown
	}
	date, err := time.Parse("2006-01-02", e.EOLDate)
	if err != nil {
		if e.EOL {
			return UrgencyExpired
		}
		return UrgencyUnknown
	}
	if !date.After(now) {
		return UrgencyExpired
	}
	if warnMonths > 0 && date.Sub(now) <= time.Duration(warnMonths)*approxMonth {
		return UrgencyWarn
	}
	return UrgencySupported
}

// DisplayDate returns the EOL date string when it parses as an
// ISO-8601 date, else the empty string. Renderers use this to decide
// whether to surface the raw date column.
func (e EOLStatus) DisplayDate() string {
	if _, err := time.Parse("2006-01-02", e.EOLDate); err != nil {
		return ""
	}
	return e.EOLDate
}

// DisplayCycleLatest combines Cycle and LatestPatch into the
// "{Cycle} / {LatestPatch}" cell rendered by text/pdf/docx. Rules:
//
//   - both empty           → "-"
//   - latest empty         → Cycle
//   - cycle empty          → "- / {LatestPatch}"
//   - both present         → "{Cycle} / {LatestPatch}"
func (e EOLStatus) DisplayCycleLatest() string {
	switch {
	case e.Cycle == "" && e.LatestPatch == "":
		return "-"
	case e.LatestPatch == "":
		return e.Cycle
	case e.Cycle == "":
		return "- / " + e.LatestPatch
	default:
		return e.Cycle + " / " + e.LatestPatch
	}
}
