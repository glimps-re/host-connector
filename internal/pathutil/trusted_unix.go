//go:build unix

package pathutil

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// TrustedLink reports whether a link is the system's own: owned by root, in a
// directory owned by root that neither the group nor others can write. There is
// no exception for the sticky bit: a root link in /tmp is not trusted.
func TrustedLink(link, parent fs.FileInfo) bool {
	ls, ok := link.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	ps, ok := parent.Sys().(*syscall.Stat_t)
	return ok && ls.Uid == 0 && ps.Uid == 0 && parent.Mode().Perm()&0o022 == 0
}

// DirAccess tells who besides root and the connector account can change the
// entries of the folder fi: foreign is its owner when it is neither (-1
// otherwise), writable reports write access for its group or others, not
// counted for a root folder with the sticky bit when stickyRootOK. known is
// false when the system gives no owner.
func DirAccess(fi fs.FileInfo, stickyRootOK bool) (foreign int, writable, known bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, false, false
	}
	foreign = -1
	if owner := int(st.Uid); owner != 0 && owner != os.Geteuid() {
		foreign = owner
	}
	sticky := stickyRootOK && st.Uid == 0 && fi.Mode()&fs.ModeSticky != 0
	return foreign, fi.Mode().Perm()&0o022 != 0 && !sticky, true
}

// errNoOwner refuses a folder whose owner the system does not give: who can
// change it is unknown.
var errNoOwner = errors.New("has no owner the connector can read")

// checkAncestorDir accepts a folder above a destination when only root or the
// connector account can change its entries: a folder another account can write
// lets it swap the folder below for a link between the checks and the writes.
// The sticky bit of a root folder (/tmp) keeps others from renaming or removing
// what they do not own.
func checkAncestorDir(dir string, fi fs.FileInfo) error {
	foreign, writable, known := DirAccess(fi, true)
	if !known {
		return errNoOwner
	}
	if foreign >= 0 {
		return fmt.Errorf("belongs to uid %d, neither root nor the connector account%s", foreign, fixWith("chown root", dir))
	}
	if writable {
		return fmt.Errorf("is writable by its group or by others (mode %04o)%s", fi.Mode().Perm(), fixWith("chmod go-w", dir))
	}
	return nil
}

// checkStickyParent refuses a parent folder that its owner, another account,
// can rename out of a sticky folder above it (/tmp/alice): the sticky bit
// keeps others out but not the owner, who could put a link in its place.
func checkStickyParent(parent string, pfi, above fs.FileInfo) error {
	if above.Mode()&fs.ModeSticky == 0 {
		return nil
	}
	foreign, _, known := DirAccess(pfi, false)
	if !known {
		return errNoOwner
	}
	if foreign >= 0 {
		return fmt.Errorf("belongs to uid %d, neither root nor the connector account, and sits in a sticky folder its owner can rename it out of%s", foreign, fixWith("chown root", parent))
	}
	return nil
}

// fixWith returns "; fix it with: <cmd> <dir>", ready to paste, or nothing
// when dir is not printable: the message already names it with %q.
func fixWith(cmd, dir string) string {
	if !printable(dir) {
		return ""
	}
	return "; fix it with: " + cmd + " " + shellQuote(dir)
}
