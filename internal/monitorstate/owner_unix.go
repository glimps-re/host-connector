//go:build !windows

package monitorstate

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// O_NONBLOCK: opening a FIFO put in place of the file must not hang.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func checkOwner(path string, info fs.FileInfo) error {
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: %q has mode %04o, it must give no right to its group or to others (chmod 600)", ErrUnsafe, path, perm)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: cannot read the owner of %q", ErrUnsafe, path)
	}
	if uid := int(st.Uid); uid != os.Geteuid() {
		return fmt.Errorf("%w: %q belongs to uid %d, not to the connector user (uid %d)", ErrUnsafe, path, uid, os.Geteuid())
	}
	// Another name of the same file could sit in a folder we did not check.
	if st.Nlink != 1 {
		return fmt.Errorf("%w: %q has %d hard links, it must have one", ErrUnsafe, path, st.Nlink)
	}
	return nil
}

func checkDirOwner(dir string, info fs.FileInfo, parent bool) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: cannot read the owner of %q", ErrUnsafe, dir)
	}
	uid := int(st.Uid)
	if uid != 0 && uid != os.Geteuid() {
		return fmt.Errorf("%w: the folder %q belongs to uid %d, neither root nor the connector user (uid %d)", ErrUnsafe, dir, uid, os.Geteuid())
	}
	perm := info.Mode().Perm()
	if perm&0o022 == 0 {
		return nil
	}
	sticky := info.Mode()&fs.ModeSticky != 0
	// A chmod of a shared folder (/tmp) or of a folder of root would break
	// other users or be undone: the advice is then to move the database.
	advice := "move monitoring.state_db into a folder private to the connector user"
	if uid == os.Geteuid() && !sticky {
		advice = "chmod go-w " + dir
	}
	if parent {
		return fmt.Errorf("%w: the folder %q of the database is writable by its group or by others (mode %04o): %s", ErrUnsafe, dir, perm, advice)
	}
	// A root-owned sticky folder (/tmp) is shared, but nobody else can rename
	// or remove what is in it.
	if uid != 0 || !sticky {
		return fmt.Errorf("%w: the folder %q is writable by its group or by others (mode %04o): %s", ErrUnsafe, dir, perm, advice)
	}
	return nil
}
