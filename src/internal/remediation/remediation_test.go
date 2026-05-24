package remediation

import (
	"testing"

	"github.com/vocweb/libscan-cli/src/internal/types"
)

func vuln(id, fixed string) types.Vulnerability {
	return types.Vulnerability{ID: id, FixedIn: fixed}
}

func TestSuggestFix(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		current string
		vulns   []types.Vulnerability
		want    string
	}{
		{
			name:    "empty vulns returns empty",
			current: "1.0.0",
			vulns:   nil,
			want:    "",
		},
		{
			name:    "no FixedIn across all vulns returns empty",
			current: "1.0.0",
			vulns:   []types.Vulnerability{vuln("CVE-1", ""), vuln("CVE-2", "")},
			want:    "",
		},
		{
			name:    "single fix above current",
			current: "1.0.0",
			vulns:   []types.Vulnerability{vuln("CVE-1", "1.2.3")},
			want:    "1.2.3",
		},
		{
			name:    "multiple fixes picks max",
			current: "1.0.0",
			vulns:   []types.Vulnerability{vuln("CVE-1", "1.2.3"), vuln("CVE-2", "1.5.0"), vuln("CVE-3", "1.3.0")},
			want:    "1.5.0",
		},
		{
			name:    "current already safe returns empty",
			current: "2.0.0",
			vulns:   []types.Vulnerability{vuln("CVE-1", "1.2.3")},
			want:    "",
		},
		{
			name:    "current equals max fix returns empty",
			current: "1.5.0",
			vulns:   []types.Vulnerability{vuln("CVE-1", "1.5.0")},
			want:    "",
		},
		{
			name:    "invalid FixedIn skipped, remaining used",
			current: "1.0.0",
			vulns:   []types.Vulnerability{vuln("CVE-1", "not-a-version"), vuln("CVE-2", "1.4.2")},
			want:    "1.4.2",
		},
		{
			name:    "all FixedIn invalid returns empty",
			current: "1.0.0",
			vulns:   []types.Vulnerability{vuln("CVE-1", "garbage"), vuln("CVE-2", "also-bad")},
			want:    "",
		},
		{
			name:    "v-prefixed semver preserved in output",
			current: "1.0.0",
			vulns:   []types.Vulnerability{vuln("CVE-1", "v1.2.3")},
			want:    "v1.2.3",
		},
		{
			name:    "unparseable current still returns suggestion",
			current: "dev-master",
			vulns:   []types.Vulnerability{vuln("CVE-1", "1.2.3")},
			want:    "1.2.3",
		},
		{
			name:    "empty current returns suggestion",
			current: "",
			vulns:   []types.Vulnerability{vuln("CVE-1", "1.2.3")},
			want:    "1.2.3",
		},
		{
			name:    "mixed: some empty FixedIn ignored",
			current: "1.0.0",
			vulns:   []types.Vulnerability{vuln("CVE-1", ""), vuln("CVE-2", "1.4.0"), vuln("CVE-3", "")},
			want:    "1.4.0",
		},
		{
			name:    "prerelease ordering",
			current: "1.0.0-alpha",
			vulns:   []types.Vulnerability{vuln("CVE-1", "1.0.0")},
			want:    "1.0.0",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := SuggestFix(tc.current, tc.vulns)
			if got != tc.want {
				t.Fatalf("SuggestFix(%q, %+v) = %q, want %q", tc.current, tc.vulns, got, tc.want)
			}
		})
	}
}
