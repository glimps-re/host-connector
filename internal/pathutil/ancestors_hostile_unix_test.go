//go:build unix

package pathutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/internal/pathutil/trustedtest"
)

// groupShared is the mode of a folder its group can write.
const groupShared os.FileMode = 0o770

// privateBase is a folder only the test account can write, so that its own
// ancestors (TMPDIR) do not decide.
func privateBase(t *testing.T) string {
	t.Helper()
	return trustedtest.Base(t, CheckTrustedAncestors)
}

func mkdirMode(t *testing.T, p string, mode os.FileMode) string {
	t.Helper()
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func wantUnsafe(t *testing.T, path string) {
	t.Helper()
	err := CheckTrustedAncestors(path)
	if !errors.Is(err, ErrUnsafeAncestor) {
		t.Fatalf("CheckTrustedAncestors(%q) = %v, want ErrUnsafeAncestor", path, err)
	}
}

func wantSafe(t *testing.T, path string) {
	t.Helper()
	if err := CheckTrustedAncestors(path); err != nil {
		t.Fatalf("CheckTrustedAncestors(%q) = %v, want it accepted", path, err)
	}
}

func TestCheckTrustedAncestors_hostileLayouts(t *testing.T) {
	t.Run("grandparent open to all, parent private", func(t *testing.T) {
		base := privateBase(t)
		open := mkdirMode(t, filepath.Join(base, "open"), 0o777)
		mkdirMode(t, filepath.Join(open, "p"), 0o700)
		wantUnsafe(t, filepath.Join(open, "p", "dest"))
	})
	t.Run("ancestor 0775, whatever its group", func(t *testing.T) {
		base := privateBase(t)
		shared := mkdirMode(t, filepath.Join(base, "shared"), 0o775)
		if groups, err := os.Getgroups(); err == nil {
			for _, g := range groups {
				if g != os.Getegid() {
					if err := os.Lchown(shared, -1, g); err != nil {
						t.Logf("chgrp %d: %v", g, err)
					}
					break
				}
			}
		}
		wantUnsafe(t, filepath.Join(shared, "dest"))
	})
	t.Run("ancestor writable by others only (0757)", func(t *testing.T) {
		base := privateBase(t)
		wantUnsafe(t, filepath.Join(mkdirMode(t, filepath.Join(base, "o"), 0o757), "dest"))
	})
	t.Run("sticky ancestor of the connector account, not root's", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("as root the folder is root's")
		}
		base := privateBase(t)
		wantUnsafe(t, filepath.Join(mkdirMode(t, filepath.Join(base, "s"), 0o777|os.ModeSticky), "dest"))
	})
	t.Run("sticky but group-writable folder of the account (1770)", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("as root the folder is root's")
		}
		base := privateBase(t)
		wantUnsafe(t, filepath.Join(mkdirMode(t, filepath.Join(base, "s"), 0o770|os.ModeSticky), "a", "dest"))
	})
	t.Run("the destination is a dangling link", func(t *testing.T) {
		base := privateBase(t)
		dest := filepath.Join(base, "dest")
		if err := os.Symlink(filepath.Join(base, "nowhere"), dest); err != nil {
			t.Fatal(err)
		}
		wantUnsafe(t, dest)
	})
	t.Run("missing folders below a dangling link", func(t *testing.T) {
		base := privateBase(t)
		if err := os.Symlink(filepath.Join(base, "nowhere"), filepath.Join(base, "dl")); err != nil {
			t.Fatal(err)
		}
		wantUnsafe(t, filepath.Join(base, "dl", "a", "dest"))
	})
	t.Run("a link to a private folder above the destination", func(t *testing.T) {
		base := privateBase(t)
		target := mkdirMode(t, filepath.Join(base, "real"), 0o700)
		if err := os.Symlink(target, filepath.Join(base, "ln")); err != nil {
			t.Fatal(err)
		}
		wantUnsafe(t, filepath.Join(base, "ln", "a", "dest"))
	})
	t.Run("dot-dot that lands below a group-writable folder", func(t *testing.T) {
		base := privateBase(t)
		mkdirMode(t, filepath.Join(base, "private"), 0o700)
		mkdirMode(t, filepath.Join(base, "shared"), 0o770)
		wantUnsafe(t, filepath.Join(base, "private")+"/../shared/dest")
	})
	t.Run("the destination itself open to its consumers (0777, sticky)", func(t *testing.T) {
		base := privateBase(t)
		wantSafe(t, mkdirMode(t, filepath.Join(base, "d1"), 0o777))
		wantSafe(t, mkdirMode(t, filepath.Join(base, "d2"), 0o777|os.ModeSticky))
	})
	t.Run("the destination itself owned by another group and group-writable", func(t *testing.T) {
		base := privateBase(t)
		wantSafe(t, mkdirMode(t, filepath.Join(base, "d"), 0o775|os.ModeSetgid))
	})
	t.Run("deep missing tree below a private folder", func(t *testing.T) {
		base := privateBase(t)
		wantSafe(t, filepath.Join(base, "a", "b", "c", "d", "e", "f", "dest"))
	})
}

// The root sticky folder (/tmp) is accepted above a destination, as for
// state_db (D-135); a link to it from a world-writable place is not.
func TestCheckTrustedAncestors_rootStickyTmp(t *testing.T) {
	fi, err := os.Lstat("/tmp")
	st, ok := fi.Sys().(*syscall.Stat_t)
	if err != nil || !ok || st.Uid != 0 || fi.Mode()&os.ModeSticky == 0 || fi.Mode().Perm()&0o002 == 0 || !fi.IsDir() {
		t.Skip("/tmp is not a root-owned sticky world-writable folder here")
	}
	wantSafe(t, "/tmp/t143b-does-not-exist/dest")
	// t.TempDir is not below /tmp itself and its folders follow the umask.
	priv := filepath.Join("/tmp", fmt.Sprintf("hc-t143b-%d-%d", os.Getpid(), time.Now().UnixNano()))
	if err := os.Mkdir(priv, privateMode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(priv); err != nil {
			t.Error(err)
		}
	})
	wantSafe(t, filepath.Join(priv, "dest"))
	// The account's own folder in /tmp made group-writable is refused again.
	if err := os.Chmod(priv, groupShared); err != nil { //nolint:gosec // G302: the loose mode is the case under test
		t.Fatal(err)
	}
	wantUnsafe(t, filepath.Join(priv, "dest"))
}

// A system link (root's, in a root folder nobody else writes: /var/run ->
// /run) is followed above the destination, but a destination that is itself a
// link is refused even when it is a system one.
func TestCheckTrustedAncestors_systemLinks(t *testing.T) {
	fi, err := os.Lstat("/var/run")
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Skip("/var/run is not a link here")
	}
	parent, err := os.Lstat("/var")
	if err != nil || !TrustedLink(fi, parent) {
		t.Skip("/var/run is not a system link here")
	}
	if err := CheckTrustedAncestors("/run/probe"); err != nil {
		t.Skipf("/run itself is refused here: %v", err)
	}
	wantSafe(t, "/var/run/t143b-does-not-exist")
	wantUnsafe(t, "/var/run")
}

// An ancestor owned by another account (neither root nor the connector) is
// refused even when only its owner can write it.
func TestCheckTrustedAncestors_ancestorOfAnotherAccount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("giving a folder to another account needs root")
	}
	base := privateBase(t)
	other := mkdirMode(t, filepath.Join(base, "other"), 0o755)
	if err := os.Lchown(other, foreignUID, foreignUID); err != nil {
		t.Fatal(err)
	}
	wantUnsafe(t, filepath.Join(other, "dest"))
}
