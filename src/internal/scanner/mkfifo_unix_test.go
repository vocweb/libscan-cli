//go:build !windows

package scanner

import "syscall"

// mkfifo wraps syscall.Mkfifo for the FIFO regression test. Kept
// in a build-tagged file so the windows build doesn't fail.
func mkfifo(path string, mode uint32) error {
	return syscall.Mkfifo(path, mode)
}
