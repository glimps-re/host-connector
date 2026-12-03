//go:build !windows

package scanner

import "syscall"

const errCrossDevice = syscall.EXDEV
