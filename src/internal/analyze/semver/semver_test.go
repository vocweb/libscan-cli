package semver

import "testing"

func TestClassify(t *testing.T) {
	type pair struct {
		cur, fix string
	}
	cases := map[pair]Class{
		{"11.2.0", "11.3.0"}:      ClassMinor,
		{"11.2.0", "11.2.3"}:      ClassPatch,
		{"11.2.0", "12.0.0"}:      ClassMajor,
		{"0.5.3", "0.6.0"}:        ClassPre1Breaking,
		{"0.5.3", "0.5.4"}:        ClassPatch,
		{"11.2.0", "11.2.0"}:      ClassEmpty,
		{"v11.2.0", "v11.3.0"}:    ClassMinor,
		{"11.2.0-beta", "11.2.0"}: ClassPatch,
		{"abc", "1.0.0"}:          ClassUnknown,
		{"", "1.0.0"}:             ClassUnknown,
		{"1.0.0", ""}:             ClassUnknown,
	}
	for in, want := range cases {
		got := Classify(in.cur, in.fix)
		if got != want {
			t.Errorf("Classify(%q,%q) = %q, want %q", in.cur, in.fix, got, want)
		}
	}
}

// TestClassifyExtraEdges covers extra robustness cases beyond the spec matrix:
// whitespace, "=" prefix from composer-style lock files, pre-release on both
// sides, build metadata, and 0.x patch-only bumps.
func TestClassifyExtraEdges(t *testing.T) {
	type pair struct {
		cur, fix string
	}
	cases := map[pair]Class{
		{"  1.2.3 ", "1.2.4"}:           ClassPatch,
		{"=1.2.3", "=1.3.0"}:            ClassMinor,
		{"1.2.3-alpha", "1.2.3-beta"}:   ClassPatch,
		{"1.2.3+build.1", "1.2.3"}:      ClassPatch, // build metadata diff → not Empty but still patch
		{"0.0.1", "0.0.2"}:              ClassPatch, // 0.x same minor → patch
		{"0.0.1", "0.1.0"}:              ClassPre1Breaking,
		{"1.2.3", "2.0.0"}:              ClassMajor,
		{"not-a-version", "also-bad"}:   ClassUnknown,
		{"1", "1.0.0"}:                  ClassUnknown, // partial version → reject (no panic)
		{"1.0", "1.0.1"}:                ClassUnknown, // partial → reject
		{"1.0.0.0", "1.0.0.1"}:          ClassUnknown, // too many segments → reject
	}
	for in, want := range cases {
		got := Classify(in.cur, in.fix)
		if got != want {
			t.Errorf("Classify(%q,%q) = %q, want %q", in.cur, in.fix, got, want)
		}
	}
}

// TestNoPanicOnMalformed feeds a grab-bag of nasty inputs to ensure no panic.
func TestNoPanicOnMalformed(t *testing.T) {
	inputs := []string{
		"", " ", "v", "=", "vvv", "...", "1..0", "a.b.c",
		"99999999999999999999.0.0", // overflow — should be unknown, not panic
		"\t\n", "1.0.0-", "1.0.0+",
	}
	for _, a := range inputs {
		for _, b := range inputs {
			_ = Classify(a, b) // must not panic
		}
	}
}

func BenchmarkClassify(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = Classify("11.2.0", "11.3.0")
	}
}
