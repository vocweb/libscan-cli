package yarn

import (
	"bufio"
	"bytes"
	"strings"
)

// parseV1 decodes a Yarn Classic (v1) lockfile.
//
// Format summary (per yarnpkg/yarn source):
//
//	# yarn lockfile v1
//
//	"name@^1.0.0", "name@^1.2.0":
//	  version "1.2.3"
//	  resolved "https://..."
//	  integrity sha512-...
//	  dependencies:
//	    other "^2.0.0"
//
// Rules we rely on:
//   - Top-level entries begin in column 0 with one-or-more
//     comma-separated descriptors and a trailing ":".
//   - Descriptors are either bare ("foo@^1.0.0") or quoted with
//     double quotes ("foo@npm:^1.0.0").
//   - Body lines are indented (2 spaces). Only the "version" line
//     interests us; everything else is ignored.
//   - Blank lines and "#"-prefixed comments separate / annotate
//     entries.
//
// The parser is line-based and does not allocate beyond the slices it
// emits. It deliberately tolerates unknown body keys for forward
// compatibility.
func parseV1(data []byte) ([]rawEntry, error) {
	var entries []rawEntry
	var cur *rawEntry

	sc := bufio.NewScanner(bytes.NewReader(data))
	// Allow long lines (resolved URLs / integrity hashes can be
	// hundreds of bytes; the default 64 KiB bufio limit is plenty
	// but be explicit).
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)

		// Skip blank lines and comments.
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		// Top-level entry header: starts in column 0 and ends
		// with ":".
		if line == trimmed && strings.HasSuffix(trimmed, ":") {
			header := strings.TrimSuffix(trimmed, ":")
			keys := splitV1Descriptors(header)
			if len(keys) == 0 {
				// Defensive: empty header line, treat as
				// no-op rather than aborting the parse.
				cur = nil
				continue
			}
			entries = append(entries, rawEntry{Keys: keys})
			cur = &entries[len(entries)-1]
			continue
		}

		// Body line: indented key/value. We only need version.
		if cur == nil {
			// Stray body content with no header — skip
			// (defensive; real lockfiles never produce this).
			continue
		}
		if v, ok := matchV1Version(trimmed); ok {
			cur.Version = v
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

// splitV1Descriptors splits the comma-separated descriptor list that
// forms a v1 entry header. Descriptors may be quoted, in which case
// commas inside the quotes are not delimiters (Yarn v1 never embeds
// commas in descriptors today, but the quoting rule is normative).
func splitV1Descriptors(header string) []string {
	var out []string
	var buf strings.Builder
	inQuote := false
	for i := 0; i < len(header); i++ {
		c := header[i]
		switch {
		case c == '"':
			inQuote = !inQuote
			// Drop the quote itself; descriptorName trims
			// any remaining quotes defensively.
		case c == ',' && !inQuote:
			s := strings.TrimSpace(buf.String())
			if s != "" {
				out = append(out, s)
			}
			buf.Reset()
		default:
			buf.WriteByte(c)
		}
	}
	if s := strings.TrimSpace(buf.String()); s != "" {
		out = append(out, s)
	}
	return out
}

// matchV1Version recognises a v1 "version" body line and returns the
// unquoted version string. v1 always quotes the value, but we accept
// unquoted as a defensive fallback.
func matchV1Version(trimmed string) (string, bool) {
	const key = "version"
	if !strings.HasPrefix(trimmed, key) {
		return "", false
	}
	rest := trimmed[len(key):]
	// Must be followed by whitespace (not "versionRange" or similar).
	if rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
		return "", false
	}
	rest = strings.TrimSpace(rest)
	// Strip surrounding quotes if present.
	if len(rest) >= 2 && rest[0] == '"' && rest[len(rest)-1] == '"' {
		rest = rest[1 : len(rest)-1]
	}
	return rest, true
}
