//go:build windows

package scanner

import "errors"

func mkfifo(path string, mode uint32) error {
	return errors.New("mkfifo not supported on windows")
}
