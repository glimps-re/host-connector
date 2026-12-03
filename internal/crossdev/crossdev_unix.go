//go:build !windows

package crossdev

import (
	"errors"
	"syscall"
)

// Is reports whether err means that source and destination are on different devices.
func Is(err error) bool {
	return errors.Is(err, syscall.EXDEV)
}
