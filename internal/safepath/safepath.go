// Package safepath opens, reads and deletes files, and opens directories,
// without ever following a symbolic link below a given root nor the root
// itself, and acts on what was opened rather than on a name someone can
// redirect in the meantime.
package safepath

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var (
	// ErrSymlink is wrapped by the error of an open that met a symbolic link
	// (or an irregular entry) below the root.
	ErrSymlink = errors.New("a component of the path is a symbolic link")
	// ErrRootLink is wrapped by the error of an open whose root itself is a
	// symbolic link (or a junction). It does not wrap ErrSymlink: a root swapped
	// for a link is refused whatever follow_symlinks says.
	ErrRootLink = errors.New("the root is a symbolic link")
	// ErrChanged is returned by Remove when the name no longer is the file that
	// was opened.
	ErrChanged = errors.New("the file is no longer the one that was opened")
	// ErrNotRegular is returned by Open for anything that is not a regular
	// file: a named pipe would block every reader for ever.
	ErrNotRegular = errors.New("not a regular file")
	// ErrNotDir is returned by OpenDir for a component that is not a directory.
	ErrNotDir = errors.New("not a directory")
	// ErrBadPath is returned for a relative path that is empty, absolute or
	// leaves the root.
	ErrBadPath = errors.New("not a path below the root")
)

// Open opens root/rel read-only and fails if root itself (its last component:
// the folders above it are followed) is a symbolic link or junction
// (ErrRootLink) or if any component below root is one (ErrSymlink). On Linux
// the refusal is atomic and the directory the file was found in stays open, so
// that Remove acts on that directory even if its path is redirected; on other
// systems the checks and the open are separate steps.
func Open(root, rel string) (*File, error) {
	return open(root, rel, false)
}

// OpenFollowRoot is Open for a root the operator named (a scan argument, the
// folder of a scanned file): root may be a symbolic link, followed once; no
// link is followed below it.
func OpenFollowRoot(root, rel string) (*File, error) {
	return open(root, rel, true)
}

// OS returns the opened file. It stays owned by the File: Close closes it.
func (f *File) OS() *os.File { return f.f }

// cleanRel validates rel: relative, inside the root, naming something.
func cleanRel(rel string) (string, error) {
	rel = filepath.Clean(rel)
	if rel == "." || rel == "" || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q", ErrBadPath, rel)
	}
	return rel, nil
}
