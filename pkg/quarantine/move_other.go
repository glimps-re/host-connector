//go:build !linux && !windows

package quarantine

import (
	"os"
	"syscall"
)

// renameAtNoReplaceOS is not available: the caller falls back on a check under
// an exclusive lock.
func renameAtNoReplaceOS(*os.Root, string, *os.Root, string) (bool, error) { return false, nil }

func ownedByCurrentUser(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}
