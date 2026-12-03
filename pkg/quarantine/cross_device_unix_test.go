//go:build !windows

package quarantine

import "syscall"

const errCrossDevice = syscall.EXDEV
