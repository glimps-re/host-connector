//go:build windows

package crossdev

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func TestIs(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"ERROR_NOT_SAME_DEVICE", windows.ERROR_NOT_SAME_DEVICE, true},
		{"link error", &os.LinkError{Op: "rename", Err: windows.ERROR_NOT_SAME_DEVICE}, true},
		{"wrapped", fmt.Errorf("move: %w", &os.LinkError{Err: windows.ERROR_NOT_SAME_DEVICE}), true},
		{"EXDEV is never returned by Windows", syscall.EXDEV, false},
		{"ERROR_ACCESS_DENIED", syscall.Errno(5), false},
		{"plain error", errors.New("not same device"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Is(tt.err); got != tt.want {
				t.Errorf("Is(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}
