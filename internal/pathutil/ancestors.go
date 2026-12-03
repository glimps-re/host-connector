package pathutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrUnsafeAncestor is wrapped by the refusals of CheckTrustedAncestors and
// CheckRootAncestors.
var ErrUnsafeAncestor = errors.New("the folder can be redirected by another account")

// ResolveExisting splits path into its deepest ancestor that can be examined
// (path itself when it exists), resolved by ResolveTrustedPath with trusted, and the
// components below it that do not exist yet. rest is "." when path exists.
func ResolveExisting(path string, trusted func(link, parent os.FileInfo) bool) (anchor, rest string, err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", "", err
	}
	existing, rest := abs, "."
	for {
		// Any failure (missing, not a folder, not readable) is left to the
		// writes below the anchor, which create or refuse what follows.
		if _, err := os.Lstat(existing); err == nil {
			break
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return "", "", fmt.Errorf("no existing folder above %q", abs)
		}
		rest = filepath.Join(filepath.Base(existing), rest)
		existing = parent
	}
	anchor, err = ResolveTrustedPath(existing, trusted)
	if err != nil {
		return "", "", err
	}
	return anchor, rest, nil
}

// CheckTrustedAncestors refuses a folder the connector writes into while others
// may write below it (move.destination, a plugin output folder): the folder
// itself must not be a symbolic link or junction, and no folder above it may be
// redirected by another account. A folder above it must be reached without any
// link but a system one (TrustedLink), and, where the system tells owners and
// modes, belong to root or to the connector account and be writable by neither
// its group nor others, unless it is a root folder with the sticky bit (/tmp).
// Missing folders are accepted: the connector creates them. On Windows only the
// links and junctions are checked: the ACLs are not read, and the folders above
// must be writable by administrators only.
func CheckTrustedAncestors(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if fi, err := os.Lstat(abs); err == nil && isLinkLike(fi.Mode()) {
		return fmt.Errorf("%w: %q is a symbolic link or a junction; give the real path of the folder", ErrUnsafeAncestor, abs)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(abs)
	if parent == abs {
		return nil
	}
	anchor, _, err := ResolveExisting(parent, TrustedLink)
	if err != nil {
		if errors.Is(err, ErrSymlinkInPath) {
			return fmt.Errorf("%w: the path of %q crosses a symbolic link that is not a system link: %w; give the real path of the folder", ErrUnsafeAncestor, abs, err)
		}
		return err
	}
	return checkAncestorChain(abs, anchor)
}

// CheckRootAncestors refuses a watched path whose location can be redirected
// by another account. The path itself and its parent may be writable by
// others: whoever writes in the parent can only swap the path, which the
// walks and safepath refuse. Every link up to the parent must be a system link
// (TrustedLink), every folder above the parent must pass the rule of
// CheckTrustedAncestors, and a parent placed in a sticky folder must belong to
// root or to the connector account. Wraps ErrUnsafeAncestor. On Windows only
// links and junctions are checked.
func CheckRootAncestors(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	parent := filepath.Dir(abs)
	if parent == abs {
		return nil
	}
	resolved, err := ResolveTrustedPath(parent, TrustedLink)
	if err != nil {
		if errors.Is(err, ErrSymlinkInPath) {
			return fmt.Errorf("%w: the path of %q crosses a symbolic link that is not a system link: %w; give the real path of the folder", ErrUnsafeAncestor, abs, err)
		}
		return err
	}
	above := filepath.Dir(resolved)
	if above == resolved {
		return nil
	}
	pfi, err := os.Lstat(resolved)
	if err != nil {
		return err
	}
	afi, err := os.Lstat(above)
	if err != nil {
		return err
	}
	if err := checkStickyParent(resolved, pfi, afi); err != nil {
		return fmt.Errorf("%w: %q is below %q, which %w", ErrUnsafeAncestor, abs, resolved, err)
	}
	return checkAncestorChain(abs, above)
}

// checkAncestorChain applies checkAncestorDir to from and every folder above
// it, up to the filesystem root; abs is the checked path, for the message.
func checkAncestorChain(abs, from string) error {
	for cur := from; ; cur = filepath.Dir(cur) {
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if err := checkAncestorDir(cur, fi); err != nil {
			return fmt.Errorf("%w: %q is below %q, which %w", ErrUnsafeAncestor, abs, cur, err)
		}
		if filepath.Dir(cur) == cur {
			return nil
		}
	}
}
