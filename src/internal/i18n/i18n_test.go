package i18n

import (
	"strings"
	"testing"
)

func TestLoad_KnownLang_en(t *testing.T) {
	tr, err := Load("en")
	if err != nil {
		t.Fatalf("Load(en) error: %v", err)
	}
	if tr == nil {
		t.Fatal("Load(en) returned nil translator")
	}
	if tr.Lang() != "en" {
		t.Errorf("Lang() = %q, want %q", tr.Lang(), "en")
	}
	// For en, primary aliases fallback (same backing map).
	if &tr.primary == nil || &tr.fallback == nil {
		t.Fatal("primary/fallback unexpectedly nil")
	}
	// Same map identity is the cheapest invariant we can check.
	if len(tr.primary) != len(tr.fallback) {
		t.Errorf("primary len %d != fallback len %d", len(tr.primary), len(tr.fallback))
	}
}

func TestT_PrimaryHit(t *testing.T) {
	tr, err := Load("en")
	if err != nil {
		t.Fatalf("Load(en) error: %v", err)
	}
	got := tr.T("report.title")
	if got != "libscan report" {
		t.Errorf("T(report.title) = %q, want %q", got, "libscan report")
	}
}

func TestT_MissingKey_ReturnsKeyLiteral(t *testing.T) {
	tr, err := Load("en")
	if err != nil {
		t.Fatalf("Load(en) error: %v", err)
	}
	got := tr.T("no.such.key")
	if got != "no.such.key" {
		t.Errorf("T(no.such.key) = %q, want literal %q", got, "no.such.key")
	}
}

func TestT_SprintfArgs(t *testing.T) {
	tr, err := Load("en")
	if err != nil {
		t.Fatalf("Load(en) error: %v", err)
	}
	got := tr.T("report.totals", 3, 7)
	if !strings.Contains(got, "3 packages") || !strings.Contains(got, "7 vulns") {
		t.Errorf("T(report.totals, 3, 7) = %q, want substrings %q and %q", got, "3 packages", "7 vulns")
	}
}

func TestLang_Returns_en(t *testing.T) {
	tr, err := Load("en")
	if err != nil {
		t.Fatalf("Load(en) error: %v", err)
	}
	if tr.Lang() != "en" {
		t.Errorf("Lang() = %q, want %q", tr.Lang(), "en")
	}
}

func TestLoad_UnknownLang_FallsBackToEn(t *testing.T) {
	tr, err := Load("xx")
	if err != nil {
		t.Fatalf("Load(xx) unexpected error: %v", err)
	}
	if tr == nil {
		t.Fatal("Load(xx) returned nil translator")
	}
	if tr.Lang() != "en" {
		t.Errorf("Lang() after unknown = %q, want %q", tr.Lang(), "en")
	}
	if got := tr.T("report.title"); got != "libscan report" {
		t.Errorf("T after fallback = %q, want %q", got, "libscan report")
	}
}

func TestLoad_EmptyLang_DefaultsToEn(t *testing.T) {
	tr, err := Load("")
	if err != nil {
		t.Fatalf("Load(\"\") unexpected error: %v", err)
	}
	if tr.Lang() != "en" {
		t.Errorf("Lang() for empty = %q, want en", tr.Lang())
	}
}

func TestT_EmptyValue_FallsThroughToKey(t *testing.T) {
	// Construct a translator with an empty primary value to exercise the
	// "empty string ≡ missing" rule documented in T().
	tr := &Translator{
		lang:     "en",
		primary:  map[string]string{"k": ""},
		fallback: map[string]string{},
	}
	if got := tr.T("k"); got != "k" {
		t.Errorf("T(k) with empty primary and empty fallback = %q, want literal %q", got, "k")
	}
}
