package safepath

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/glimps-re/host-connector/internal/pathutil"
)

// beforeCreate is called before each folder is created or opened; tests use it
// to swap a folder for a link at the worst moment.
var beforeCreate = func(string) {}

// beforeOpenRoot is called between the check of the root and its opening;
// tests use it to swap the root for a link at the worst moment.
var beforeOpenRoot = func(string) {}

// OpenDir opens root/rel as a directory without following any symbolic link
// below root, creating the missing components with mode when create is true.
// The result is confined to the directory: a link that appears later cannot
// redirect what is done through it. root itself (its last component: the
// folders above it are followed) must not be a link or junction (ErrRootLink);
// rel "." opens root.
func OpenDir(root, rel string, create bool, mode os.FileMode) (*os.Root, error) {
	cur, err := openRootDir(root)
	if err != nil {
		return nil, err
	}
	dir, err := OpenDirAt(cur, rel, create, mode)
	closeRoot(cur)
	return dir, err
}

// OpenDirAt is OpenDir below a directory already opened: parent stays open and
// owned by the caller; rel "." opens parent again.
func OpenDirAt(parent *os.Root, rel string, create bool, mode os.FileMode) (*os.Root, error) {
	rel = filepath.Clean(rel)
	if rel == "." {
		return parent.OpenRoot(".")
	}
	if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("%w: %q", ErrBadPath, rel)
	}
	cur := parent
	for part := range strings.SplitSeq(rel, string(filepath.Separator)) {
		next, err := openChild(cur, part, create, mode)
		if cur != parent {
			closeRoot(cur)
		}
		if err != nil {
			return nil, err
		}
		cur = next
	}
	return cur, nil
}

// openRootDir opens root, refusing a link or junction. os.OpenRoot follows a
// link, so the opened directory is compared with the entry examined before: a
// root swapped for a link in between is refused.
func openRootDir(root string) (*os.Root, error) {
	pre, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if pathutil.IsLinkLike(pre.Mode()) {
		return nil, fmt.Errorf("%w: %q", ErrRootLink, root)
	}
	if !pre.IsDir() {
		return nil, fmt.Errorf("%w: %q", ErrNotDir, root)
	}
	beforeOpenRoot(root)
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	post, err := r.Stat(".")
	if err != nil {
		closeRoot(r)
		return nil, err
	}
	if !os.SameFile(pre, post) {
		closeRoot(r)
		return nil, fmt.Errorf("%w: %q was replaced while it was opened", ErrRootLink, root)
	}
	return r, nil
}

// openChild opens the directory name of dir, creating it if asked. The entry is
// examined before and after it is opened: it must be a directory, not a link,
// and the same one.
func openChild(dir *os.Root, name string, create bool, mode os.FileMode) (*os.Root, error) {
	beforeCreate(name)
	pre, err := dir.Lstat(name)
	if err != nil && create && os.IsNotExist(err) {
		if err = dir.Mkdir(name, mode); err != nil && !os.IsExist(err) {
			return nil, err
		}
		pre, err = dir.Lstat(name)
	}
	if err != nil {
		return nil, err
	}
	if pre.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return nil, fmt.Errorf("%w: %q", ErrSymlink, name)
	}
	if !pre.IsDir() {
		return nil, fmt.Errorf("%w: %q", ErrNotDir, name)
	}
	child, err := dir.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	post, err := child.Stat(".")
	if err != nil || !os.SameFile(pre, post) {
		closeRoot(child)
		return nil, fmt.Errorf("%w: %q was replaced while it was opened", ErrSymlink, name)
	}
	return child, nil
}

func closeRoot(r *os.Root) {
	if err := r.Close(); err != nil {
		slog.Warn("cannot close a directory handle", slog.String("error", err.Error()))
	}
}
