//go:build !windows

package crossdev

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"
)

func TestIs(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"EXDEV", syscall.EXDEV, true},
		{"link error", &os.LinkError{Op: "rename", Err: syscall.EXDEV}, true},
		{"wrapped", fmt.Errorf("move: %w", &os.LinkError{Err: syscall.EXDEV}), true},
		{"other errno", syscall.EPERM, false},
		{"Windows code is not a device change here", syscall.Errno(17), false},
		{"plain error", errors.New("EXDEV"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Is(tt.err); got != tt.want {
				t.Errorf("Is(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}
