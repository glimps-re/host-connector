//go:build unix

package pathutil

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/glimps-re/host-connector/internal/pathutil/trustedtest"
)

// foreignUID is an account that is neither root nor the connector account
// (nobody on most systems).
const foreignUID = 65534

func mkdirAllMode(t *testing.T, mode os.FileMode, parts ...string) string {
	t.Helper()
	p := filepath.Join(parts...)
	mkdirs(t, p)
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckRootAncestors_folderAboveTheParent(t *testing.T) {
	tests := []struct {
		name   string
		mode   os.FileMode
		depth  int
		ok     bool
		refuse string
	}{
		{name: "grandparent open to all", mode: openToAll, depth: 1, refuse: "(mode 0777)"},
		{name: "grandparent writable by others only", mode: othersOnly, depth: 1, refuse: "(mode 0757)"},
		{name: "great-grandparent writable by its group", mode: groupWritable, depth: 2, refuse: "(mode 0775)"},
		{name: "grandparent of the system kind", mode: systemDir, depth: 1, ok: true},
		{name: "parent open to all", mode: openToAll, depth: 0, ok: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := trustedtest.Base(t, CheckRootAncestors)
			anc := mkdirAllMode(t, privateMode, base, "anc")
			parts := []string{anc}
			for range tt.depth {
				parts = append(parts, "p")
			}
			path := filepath.Join(append(parts, "in")...)
			mkdirs(t, path)
			if err := os.Chmod(anc, tt.mode); err != nil {
				t.Fatal(err)
			}
			err := CheckRootAncestors(path)
			if tt.ok {
				if err != nil {
					t.Fatalf("CheckRootAncestors(%q) = %v, want it accepted", path, err)
				}
				return
			}
			if !errors.Is(err, ErrUnsafeAncestor) {
				t.Fatalf("CheckRootAncestors(%q) = %v, want ErrUnsafeAncestor", path, err)
			}
			msg := err.Error()
			for _, want := range []string{tt.refuse, "chmod go-w " + shellQuote(anc), "placed directly in " + shellQuote(anc)} {
				if !strings.Contains(msg, want) {
					t.Errorf("error %q does not contain %q", msg, want)
				}
			}
		})
	}
}

func TestCheckRootAncestors_homeFolderOfTheConnectorAccount(t *testing.T) {
	base := trustedtest.Base(t, CheckRootAncestors)
	home := mkdirAllMode(t, systemDir, base, "home", "user")
	mkdirs(t, filepath.Join(home, "Downloads"), filepath.Join(home, "Documents", "inbox"))
	for _, p := range []string{filepath.Join(home, "Downloads"), filepath.Join(home, "Documents", "inbox")} {
		if err := CheckRootAncestors(p); err != nil {
			t.Errorf("CheckRootAncestors(%q) = %v, want it accepted: the home belongs to the connector account", p, err)
		}
	}
}

func TestCheckRootAncestors_relativePath(t *testing.T) {
	base := trustedtest.Base(t, CheckRootAncestors)
	share := mkdirAllMode(t, privateMode, base, "share")
	mkdirs(t, filepath.Join(share, "in"), filepath.Join(share, "dept", "in"))
	if err := os.Chmod(share, groupWritable); err != nil { //nolint:gosec // G302: the loose mode is the case under test
		t.Fatal(err)
	}
	t.Chdir(base)
	if err := CheckRootAncestors(filepath.Join("share", "in")); err != nil {
		t.Errorf("share/in = %v, want it accepted", err)
	}
	err := CheckRootAncestors(filepath.Join("share", "dept", "in"))
	if !errors.Is(err, ErrUnsafeAncestor) {
		t.Fatalf("share/dept/in = %v, want ErrUnsafeAncestor", err)
	}
	if !strings.Contains(err.Error(), filepath.Join(base, "share", "dept", "in")) {
		t.Errorf("error %q does not name the absolute path", err)
	}
}

func TestCheckRootAncestors_directlyUnderTheFilesystemRoot(t *testing.T) {
	path := string(filepath.Separator) + "hc-not-there"
	if err := CheckRootAncestors(path); err != nil {
		t.Errorf("CheckRootAncestors(%q) = %v, want it accepted: nothing above /", path, err)
	}
}

func TestCheckRootAncestors_missingParentIsNotAnUnsafeAncestor(t *testing.T) {
	base := trustedtest.Base(t, CheckRootAncestors)
	err := CheckRootAncestors(filepath.Join(base, "missing", "in"))
	if !errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrUnsafeAncestor) {
		t.Fatalf("= %v, want fs.ErrNotExist and not ErrUnsafeAncestor", err)
	}
}

func TestCheckRootAncestors_parentThroughADanglingLink(t *testing.T) {
	base := trustedtest.Base(t, CheckRootAncestors)
	mkdirs(t, filepath.Join(base, "priv"))
	symlink(t, filepath.Join(base, "gone"), filepath.Join(base, "priv", "lnk"))
	if err := checkRootAncestors(filepath.Join(base, "priv", "lnk", "in"), trustAnyLink); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("= %v, want fs.ErrNotExist", err)
	}
}

// The machine's own links (/bin -> usr/bin on merged-/usr systems) are the
// "/data is a root link in /" case of the design.
func TestCheckRootAncestors_systemLinkOfTheMachine(t *testing.T) {
	root := string(filepath.Separator)
	rfi, err := os.Lstat(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bin", "sbin", "lib", "lib64"} {
		link := filepath.Join(root, name)
		fi, err := os.Lstat(link)
		if err != nil || fi.Mode()&fs.ModeSymlink == 0 || !TrustedLink(fi, rfi) {
			continue
		}
		if err := CheckRootAncestors(filepath.Join(link, "hc-probe")); err != nil {
			t.Fatalf("a folder below the system link %s: %v", link, err)
		}
		return
	}
	t.Skip("no root link in / on this machine")
}

func TestCheckRootAncestors_homeOfAnotherAccountAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	base := trustedtest.Base(t, CheckRootAncestors)
	home := mkdirAllMode(t, systemDir, base, "home", "user")
	mkdirs(t, filepath.Join(home, "Downloads"), filepath.Join(home, "Documents", "inbox"))
	if err := os.Chown(home, foreignUID, foreignUID); err != nil {
		t.Fatal(err)
	}
	if err := CheckRootAncestors(filepath.Join(home, "Downloads")); err != nil {
		t.Errorf("/home/user/Downloads = %v, want it accepted: the parent may belong to another account", err)
	}
	err := CheckRootAncestors(filepath.Join(home, "Documents", "inbox"))
	if !errors.Is(err, ErrUnsafeAncestor) {
		t.Fatalf("/home/user/Documents/inbox = %v, want ErrUnsafeAncestor", err)
	}
	for _, want := range []string{fmt.Sprintf("belongs to uid %d", foreignUID), "chown root " + shellQuote(home)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

func TestAncestorRefusalsOfAForeignOwnerWithoutRoot(t *testing.T) {
	foreign := fakeInfo{fs.ModeDir | systemDir, foreignUID}
	mine, err := os.Lstat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st, ok := mine.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("no owner on this system")
	}
	own := fakeInfo{fs.ModeDir | systemDir, st.Uid}
	sticky := fakeInfo{fs.ModeDir | fs.ModeSticky | openToAll, 0}
	plain := fakeInfo{fs.ModeDir | systemDir, 0}
	if err := checkAncestorDir("/home/user", foreign); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("belongs to uid %d", foreignUID)) || !strings.Contains(err.Error(), "chown root /home/user") {
		t.Errorf("checkAncestorDir(foreign) = %v, want the owner and the chown fix", err)
	}
	if err := checkAncestorDir("/tmp", sticky); err != nil {
		t.Errorf("checkAncestorDir(root sticky) = %v, want it accepted", err)
	}
	if err := checkStickyParent("/tmp/alice", foreign, sticky); err == nil || !strings.Contains(err.Error(), "sticky folder its owner can rename it out of; fix it with: chown root /tmp/alice") {
		t.Errorf("checkStickyParent(foreign in sticky) = %v, want the sticky refusal", err)
	}
	if err := checkStickyParent("/tmp/alice", own, sticky); err != nil {
		t.Errorf("checkStickyParent(connector account in sticky) = %v, want it accepted", err)
	}
	if err := checkStickyParent("/srv/alice", foreign, plain); err != nil {
		t.Errorf("checkStickyParent(foreign in a plain folder) = %v, want it accepted", err)
	}
}
