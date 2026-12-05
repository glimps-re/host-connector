package monitorstate

import "io/fs"

const openFlags = 0

// checkOwner accepts any file: Windows has no Unix owner or mode bits.
func checkOwner(string, fs.FileInfo) error { return nil }

// checkDirOwner accepts any folder, for the same reason.
func checkDirOwner(string, fs.FileInfo, bool) error { return nil }
