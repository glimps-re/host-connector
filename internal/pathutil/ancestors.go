package pathutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

// ErrUnsafeAncestor is wrapped by the refusals of CheckTrustedAncestors and
// CheckRootAncestors.
var ErrUnsafeAncestor = errors.New("a folder on the path can be redirected by another account")

// ResolveExisting splits path into its deepest ancestor that can be examined
// (path itself when it exists), resolved by ResolveTrustedPath with trusted, and the
// components below it that do not exist yet. rest is "." when path exists.
func ResolveExisting(path string, trusted func(link, parent os.FileInfo) bool) (anchor, rest string, err error) {
	return resolveExisting(path, trusted, nil)
}

func resolveExisting(path string, trusted func(link, parent os.FileInfo) bool, linkDir func(dir string) error) (anchor, rest string, err error) {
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
	anchor, err = resolveTrustedPath(existing, trusted, linkDir)
	if err != nil {
		return "", "", err
	}
	return anchor, rest, nil
}

// CheckTrustedAncestors accepts a folder the connector writes into while others
// may write below it (move.destination, a plugin output folder) when it is not
// a link and no other account can redirect a folder on its path (README,
// move.destination). Missing folders are accepted. A refusal wraps
// ErrUnsafeAncestor. On Windows only links and junctions are checked.
func CheckTrustedAncestors(path string) error {
	return checkTrustedAncestors(path, TrustedLink)
}

func checkTrustedAncestors(path string, trusted func(link, parent os.FileInfo) bool) error {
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
	anchor, _, err := resolveExisting(parent, trusted, func(dir string) error {
		return checkAncestorChain(dir, viaLink(abs), false)
	})
	if err != nil {
		return wrapLinkRefusal(abs, err)
	}
	return checkAncestorChain(anchor, below(abs), false)
}

// CheckRootAncestors accepts a watched path when no other account can redirect
// a folder on its path; the path itself and its parent may be shared (README,
// Watched folder permissions). A refusal wraps ErrUnsafeAncestor. On Windows
// only links and junctions are checked.
func CheckRootAncestors(path string) error {
	return checkRootAncestors(path, TrustedLink)
}

func checkRootAncestors(path string, trusted func(link, parent os.FileInfo) bool) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	parent := filepath.Dir(abs)
	if parent == abs {
		return nil
	}
	resolved, err := resolveTrustedPath(parent, trusted, func(dir string) error {
		return checkAncestorChain(dir, viaLink(abs), true)
	})
	if err != nil {
		return wrapLinkRefusal(abs, err)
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
	return checkAncestorChain(above, below(abs), true)
}

// wrapLinkRefusal leaves errors other than a link refusal unchanged.
func wrapLinkRefusal(abs string, err error) error {
	if errors.Is(err, ErrSymlinkInPath) {
		return fmt.Errorf("%w: the path of %q crosses a link the connector does not follow (only system links are, at most %d in a row): %w; give the real path of the folder", ErrUnsafeAncestor, abs, MaxLinks, err)
	}
	return err
}

// below and viaLink start the refusal of a folder that checkAncestorChain
// names: above the checked path abs, or reached by way of a link on its path.
func below(abs string) string { return fmt.Sprintf("%q is below", abs) }

func viaLink(abs string) string {
	return fmt.Sprintf("the path of %q, by way of a link, goes through", abs)
}

// checkAncestorChain applies checkAncestorDir to from and every folder above
// it, up to the filesystem root; lead starts the refusal (below, viaLink).
// directFix adds the other fix open to a watched path, whose parent may be
// shared: watching a folder placed directly in the refused one.
func checkAncestorChain(from, lead string, directFix bool) error {
	for cur := from; ; cur = filepath.Dir(cur) {
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if err := checkAncestorDir(cur, fi); err != nil {
			if directFix && printable(cur) {
				return fmt.Errorf("%w: %s %q, which %w, or watch a folder placed directly in %s", ErrUnsafeAncestor, lead, cur, err, shellQuote(cur))
			}
			return fmt.Errorf("%w: %s %q, which %w", ErrUnsafeAncestor, lead, cur, err)
		}
		if filepath.Dir(cur) == cur {
			return nil
		}
	}
}

// shellQuote quotes p only when a shell would interpret one of its characters.
func shellQuote(p string) string {
	if p != "" && strings.Trim(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+:@,") == "" {
		return p
	}
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

// printable reports whether p can be shown raw in a message: a newline or a
// terminal escape in a folder name would break the log line or drive the
// terminal of whoever reads it.
func printable(p string) bool {
	return !strings.ContainsFunc(p, func(r rune) bool { return !unicode.IsPrint(r) })
}
