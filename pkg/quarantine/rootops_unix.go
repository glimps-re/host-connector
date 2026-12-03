//go:build unix

package quarantine

import (
	"os"

	"golang.org/x/sys/unix"
)

// withDirFDs runs fn with descriptors of the directories a and b: the names fn
// gives the system are resolved in them, never through a path.
func withDirFDs(a, b *os.Root, fn func(afd, bfd int) error) error {
	fa, err := a.Open(".")
	if err != nil {
		return err
	}
	defer closeQuietly(fa, "directory")
	fb := fa
	if b != a {
		if fb, err = b.Open("."); err != nil {
			return err
		}
		defer closeQuietly(fb, "directory")
	}
	return fn(int(fa.Fd()), int(fb.Fd()))
}

// rootLinkOS makes newname of to a hard link to oldname of from; neither name
// is followed if it is a link.
func rootLinkOS(from *os.Root, oldname string, to *os.Root, newname string) error {
	return withDirFDs(from, to, func(ffd, tfd int) error {
		if err := unix.Linkat(ffd, oldname, tfd, newname, 0); err != nil {
			return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: err}
		}
		return nil
	})
}

// rootRenameOS renames oldname of from to newname of to, replacing newname.
func rootRenameOS(from *os.Root, oldname string, to *os.Root, newname string) error {
	return withDirFDs(from, to, func(ffd, tfd int) error {
		if err := unix.Renameat(ffd, oldname, tfd, newname); err != nil {
			return &os.LinkError{Op: "rename", Old: oldname, New: newname, Err: err}
		}
		return nil
	})
}

// syncRoot makes the entries of dir durable.
func syncRoot(dir *os.Root) error {
	d, err := dir.Open(".")
	if err != nil {
		return err
	}
	err = d.Sync()
	if closeErr := d.Close(); err == nil {
		err = closeErr
	}
	return err
}
