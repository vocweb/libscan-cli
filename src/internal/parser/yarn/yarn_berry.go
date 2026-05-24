package yarn

import (
	"bufio"
	"bytes"
	"strings"
)

// parseBerry decodes a Yarn Berry (v2/v3/v4) lockfile.
//
// Berry lockfiles are a strict subset of YAML 1.2: every top-level
// key is a string (the comma-separated descriptor list) mapping to a
// block with two-space-indented string fields:
//
//	__metadata:
//	  version: 6
//	  cacheKey: 8
//	"foo@npm:^1.0.0, foo@npm:^1.2.0":
//	  version: 1.2.3
//	  resolution: "foo@npm:1.2.3"
//	  checksum: ...
//	  languageName: node
//	  linkType: hard
//
// Rather than depend on a YAML library for this narrow shape, we
// hand-parse with the same line-based strategy as v1. Values are
// scalar strings and may optionally be quoted with double quotes.
// The "__metadata" entry is recognised and excluded from the output.
//
// Hoisting in Berry simply means a package appears once with a single
// resolution; the lockfile structure is identical, so no special
// handling is required here. Workspace entries (resolution
// "name@workspace:.") are emitted but typically lack a useful
// "version: 0.0.0-use.local" — we still emit them; downstream code
// can decide to filter.
func parseBerry(data []byte) ([]rawEntry, error) {
	var entries []rawEntry
	var cur *rawEntry
	skipCurrent := false

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)

		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		// Top-level entry: column-0 line ending with ":".
		if line == trimmed && strings.HasSuffix(trimmed, ":") {
			header := strings.TrimSuffix(trimmed, ":")
			// Strip surrounding quotes if the descriptor
			// list was quoted as a whole (Berry quotes it
			// when descriptors contain special chars like
			// "@" or ":").
			header = unquote(header)

			// __metadata is the only reserved top-level key
			// — drop it entirely.
			if header == "__metadata" {
				cur = nil
				skipCurrent = true
				continue
			}
			keys := splitBerryDescriptors(header)
			if len(keys) == 0 {
				cur = nil
				skipCurrent = true
				continue
			}
			entries = append(entries, rawEntry{Keys: keys})
			cur = &entries[len(entries)-1]
			skipCurrent = false
			continue
		}

		// Body line: indented "key: value".
		if cur == nil || skipCurrent {
			continue
		}
		if v, ok := matchBerryVersion(trimmed); ok {
			cur.Version = v
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

// splitBerryDescriptors splits the comma-separated descriptor list
// inside a Berry top-level key. Individual descriptors may carry their
// own quotes, which descriptorName strips.
func splitBerryDescriptors(header string) []string {
	parts := strings.Split(header, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(p)
		s = unquote(s)
		// Berry descriptors carry a protocol segment
		// ("foo@npm:^1.0.0"). descriptorName already returns
		// just the name portion, so leave the rest intact for
		// downstream visibility.
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// matchBerryVersion recognises an indented "version: X" line. Berry
// usually writes the value unquoted (it's a scalar string), but we
// also accept double-quoted values.
func matchBerryVersion(trimmed string) (string, bool) {
	const key = "version:"
	if !strings.HasPrefix(trimmed, key) {
		return "", false
	}
	rest := strings.TrimSpace(trimmed[len(key):])
	rest = unquote(rest)
	return rest, true
}

// unquote strips a single layer of surrounding double quotes if
// present. Berry uses standard YAML double-quoted strings without
// escape sequences in the fields we care about, so a literal strip is
// sufficient.
func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}
