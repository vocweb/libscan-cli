// Command libscan is the libscan-cli entrypoint. It wires every
// internal package together and dispatches to the cobra root command.
//
// Exit code policy (PRD §6, blueprint §10):
//
//	0  — scan completed, report rendered (vulns found is NOT an error in v1).
//	2  — user error (bad flag, missing config, malformed .ini, scan path missing).
//	3  — runtime error (network/source fail-fast, render write failure, panic).
//
// main keeps no logic of its own: the orchestration lives in cli.go so
// it can be unit-tested without spawning a child process.
package main

import "os"

func main() {
	os.Exit(Execute(os.Args[1:], os.Stdout, os.Stderr))
}
