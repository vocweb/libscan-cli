// Package report defines the Renderer interface implemented by every
// output format (text, json, docx, pdf).
//
// A Renderer is stateless and writes a fully-rendered ScanReport to an
// io.Writer chosen by the caller (stdout, file, both via io.MultiWriter).
// Callers decide where bytes go; renderers decide only how they look.
package report

import (
	"io"

	"github.com/vocweb/libscan-cli/src/internal/types"
)

// Renderer turns a ScanReport into a serialized representation.
//
// Implementations must be safe for concurrent use only when the
// underlying io.Writer is — the renderer itself holds no mutable state.
type Renderer interface {
	// Ext returns the file extension used when writing this format to
	// disk, without the leading dot (e.g. "txt", "json").
	Ext() string
	// Render serializes report to w. Implementations must produce
	// deterministic output for a given (report, renderer config) pair
	// so that golden-file tests are stable.
	Render(w io.Writer, report types.ScanReport) error
}
