//go:build windows

package quarantine

import "os"

// ownedByCurrentUser cannot tell portably: the directory is created by this
// process in a folder the operator chose.
func ownedByCurrentUser(os.FileInfo) bool { return true }
