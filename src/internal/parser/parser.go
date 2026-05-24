// Package parser defines the Parser contract: each concrete parser
// (composer, npm, yarn, pnpm) knows how to read a single lock-file
// format and produce a normalized []types.Package for downstream
// enrichment.
//
// Parsers are stateless and safe for concurrent use; the scanner
// instantiates each parser once and dispatches files via Match.
package parser

import "github.com/vocweb/libscan-cli/src/internal/types"

// MaxLockFileSize is the upper bound (in bytes) that any Parser
// implementation should accept. It mirrors the scanner-level cap to
// guard against accidentally loading a malicious / unbounded JSON
// document. See blueprint §12 "Input validation".
const MaxLockFileSize int64 = 50 * 1024 * 1024 // 50 MiB

// Parser is the contract every lock-file parser implements. See
// blueprint §6.
type Parser interface {
	// Match reports whether this parser can handle the given file
	// basename (e.g. "composer.lock", "package-lock.json"). It must
	// not consult the file contents.
	Match(filename string) bool

	// Parse reads the file at the given absolute path and returns
	// the production packages it declares. Implementations MUST
	// wrap any underlying I/O or decoding error with enough context
	// (path + format) so the caller can surface a useful message.
	Parse(path string) ([]types.Package, error)

	// Ecosystem returns the OSV ecosystem identifier these packages
	// belong to (e.g. types.EcosystemComposer).
	Ecosystem() types.Ecosystem
}
