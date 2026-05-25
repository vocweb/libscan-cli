package types

import (
	"testing"
	"time"
)

// fixedNow is the canonical "current time" used across all urgency
// tests so date arithmetic is deterministic.
var fixedNow = time.Date(2026, 5, 25, 0, 0, 0, 0, time.UTC)

func TestUrgency_ExpiredDate(t *testing.T) {
	e := EOLStatus{Product: "php", Cycle: "7.4", EOLDate: "2022-11-28"}
	if got := e.Urgency(fixedNow, 6); got != UrgencyExpired {
		t.Fatalf("want UrgencyExpired, got %v", got)
	}
}

func TestUrgency_WarnInWindow(t *testing.T) {
	// 60 days in the future, warn window = 6 months -> Warn.
	date := fixedNow.AddDate(0, 0, 60).Format("2006-01-02")
	e := EOLStatus{Product: "nodejs", Cycle: "18", EOLDate: date}
	if got := e.Urgency(fixedNow, 6); got != UrgencyWarn {
		t.Fatalf("want UrgencyWarn, got %v", got)
	}
}

func TestUrgency_WarnOutOfWindow(t *testing.T) {
	// 400 days out, warn window = 6 months -> Supported.
	date := fixedNow.AddDate(0, 0, 400).Format("2006-01-02")
	e := EOLStatus{Product: "nodejs", Cycle: "22", EOLDate: date}
	if got := e.Urgency(fixedNow, 6); got != UrgencySupported {
		t.Fatalf("want UrgencySupported, got %v", got)
	}
}

func TestUrgency_SupportedNoDate(t *testing.T) {
	e := EOLStatus{Product: "laravel", Cycle: "11", EOL: false}
	if got := e.Urgency(fixedNow, 6); got != UrgencyUnknown {
		t.Fatalf("want UrgencyUnknown (no parseable date, EOL=false), got %v", got)
	}
}

func TestUrgency_UnknownEOLNoDate(t *testing.T) {
	// AC-002: EOL=true with no parseable date -> Expired (label "EOL").
	e := EOLStatus{Product: "php", Cycle: "7.4", EOL: true}
	if got := e.Urgency(fixedNow, 6); got != UrgencyExpired {
		t.Fatalf("want UrgencyExpired (EOL=true no date), got %v", got)
	}
}

func TestUrgency_UnknownProduct(t *testing.T) {
	e := EOLStatus{Product: ""}
	if got := e.Urgency(fixedNow, 6); got != UrgencyUnknown {
		t.Fatalf("want UrgencyUnknown, got %v", got)
	}
}

func TestUrgency_InvalidDate_WithEOLFlag(t *testing.T) {
	// AC-007: unparseable date + EOL flag -> Expired.
	e := EOLStatus{Product: "php", Cycle: "7.4", EOLDate: "not-a-date", EOL: true}
	if got := e.Urgency(fixedNow, 6); got != UrgencyExpired {
		t.Fatalf("want UrgencyExpired, got %v", got)
	}
}

func TestUrgency_InvalidDate_WithoutEOLFlag(t *testing.T) {
	e := EOLStatus{Product: "php", Cycle: "8.3", EOLDate: "not-a-date", EOL: false}
	if got := e.Urgency(fixedNow, 6); got != UrgencyUnknown {
		t.Fatalf("want UrgencyUnknown, got %v", got)
	}
}

func TestUrgency_WarnMonthsZero_DisablesWarn(t *testing.T) {
	// AC-008: warnMonths=0 disables the Warn bucket; a date 30 days
	// out should still be Supported (not Warn).
	date := fixedNow.AddDate(0, 0, 30).Format("2006-01-02")
	e := EOLStatus{Product: "nodejs", Cycle: "20", EOLDate: date}
	if got := e.Urgency(fixedNow, 0); got != UrgencySupported {
		t.Fatalf("want UrgencySupported with warnMonths=0, got %v", got)
	}
}

func TestUrgency_StringTags(t *testing.T) {
	cases := map[Urgency]string{
		UrgencyUnknown:   "unknown",
		UrgencySupported: "supported",
		UrgencyWarn:      "warn",
		UrgencyExpired:   "expired",
	}
	for u, want := range cases {
		if got := u.String(); got != want {
			t.Errorf("Urgency(%d).String() = %q, want %q", u, got, want)
		}
	}
}

func TestDisplayCycleLatest_AllCombos(t *testing.T) {
	tests := []struct {
		name   string
		cycle  string
		latest string
		want   string
	}{
		{"both", "8.3", "8.3.10", "8.3 / 8.3.10"},
		{"cycle-only", "8.3", "", "8.3"},
		{"latest-only", "", "8.3.10", "- / 8.3.10"},
		{"both-empty", "", "", "-"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := EOLStatus{Cycle: tc.cycle, LatestPatch: tc.latest}
			if got := e.DisplayCycleLatest(); got != tc.want {
				t.Errorf("DisplayCycleLatest() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDisplayDate_ParseableAndNot(t *testing.T) {
	if got := (EOLStatus{EOLDate: "2025-11-28"}).DisplayDate(); got != "2025-11-28" {
		t.Errorf("parseable: got %q", got)
	}
	if got := (EOLStatus{EOLDate: "not-a-date"}).DisplayDate(); got != "" {
		t.Errorf("unparseable: want empty, got %q", got)
	}
	if got := (EOLStatus{EOLDate: ""}).DisplayDate(); got != "" {
		t.Errorf("empty: want empty, got %q", got)
	}
}
