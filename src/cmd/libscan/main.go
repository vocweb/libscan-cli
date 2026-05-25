// Command libscan is the libscan-cli entrypoint. It wires every
// internal package together and dispatches to the cobra root command.
//
// Exit code policy (PRD §6, §7, blueprint §10):
//
//	0  — scan completed, no policy fail-on tripped.
//	1  — verdict policy tripped (--fail-on=REVIEW met by REVIEW/BLOCK,
//	     or --fail-on=BLOCK met by BLOCK). Mapped by verdict.ExitCode.
//	2  — user error (bad flag, missing config, malformed .ini, scan path missing).
//	3  — runtime error (network/source fail-fast, render write failure, panic).
//
// main keeps almost no logic: orchestration lives in cli.go so it can
// be unit-tested without spawning a child process. The thin wrapper here
// exists only to install the top-level panic recovery — any uncaught
// panic inside the pipeline becomes a clean exit-3 instead of a runtime
// stack trace.
package main

import (
	"fmt"
	"os"
)

func main() {
	os.Exit(run())
}

// run is the recoverable entrypoint. Any panic that escapes Execute is
// converted into a single stderr line plus exit code 3. We deliberately
// do NOT re-panic so the user sees a stable failure mode in CI.
func run() (code int) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "error: libscan: panic: %v\n", r)
			code = 3
		}
	}()
	return Execute(os.Args[1:], os.Stdout, os.Stderr)
}
