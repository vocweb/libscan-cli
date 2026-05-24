// Package main is the libscan-cli entrypoint. The build-time
// version metadata lives here in package-level vars so the Makefile
// can inject values via -ldflags `-X`.
package main

// Build metadata injected by the Makefile / goreleaser via:
//
//	-ldflags "-X main.version=...
//	          -X main.commit=...
//	          -X main.date=..."
//
// `package main` is special-cased by the Go linker: ldflags must
// reference `main.<var>`, not the full import path. Using the full
// import path silently no-ops.
//
// All three default to "dev" so a `go run` without ldflags still works
// and `--version` produces a useful string.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// versionString returns the human-readable build identifier rendered by
// `libscan --version`. Kept as a function (rather than a constant) so
// the values composed at link time are observed at call time.
func versionString() string {
	return "libscan-cli " + version + " (commit " + commit + ", built " + date + ")"
}
