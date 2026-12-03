//go:build windows

package crossdev

import (
	"errors"

	"golang.org/x/sys/windows"
)

// Is reports whether err means that source and destination are on different volumes.
func Is(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_SAME_DEVICE)
}
