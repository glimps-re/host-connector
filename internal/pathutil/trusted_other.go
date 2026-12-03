//go:build !unix

package pathutil

import "io/fs"

// TrustedLink trusts no link: ownership cannot be established portably.
func TrustedLink(_, _ fs.FileInfo) bool { return false }

// checkAncestorDir accepts any folder: the ACLs of Windows are not read, so
// the folders above a destination must be writable by administrators only
// (documented requirement); the links and junctions of the path are still
// refused.
func checkAncestorDir(string, fs.FileInfo) error { return nil }

// checkStickyParent accepts any parent: Windows has no sticky bit and its ACLs
// are not read.
func checkStickyParent(string, fs.FileInfo, fs.FileInfo) error { return nil }
