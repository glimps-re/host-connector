//go:build unix

package pathutil

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/internal/pathutil/trustedtest"
)

// Constants: gosec flags literal modes.
const (
	groupWritable os.FileMode = 0o775
	openToAll     os.FileMode = 0o777
	othersOnly    os.FileMode = 0o757
	systemDir     os.FileMode = 0o755
)

func trustAnyLink(_, _ fs.FileInfo) bool { return true }

func mkdirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.MkdirAll(d, privateMode); err != nil {
			t.Fatal(err)
		}
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// Each layout builds, under base, a share folder and a watched path whose
// resolution goes through share only by way of links, then returns the
// watched path. data, the final target, is private.
var linkLayouts = []struct {
	name   string
	layout func(t *testing.T, base, share string) string
}{
	{"link held in the share", func(t *testing.T, base, share string) string {
		mkdirs(t, filepath.Join(share, "cur"), filepath.Join(base, "data", "in"))
		symlink(t, filepath.Join(base, "data"), filepath.Join(share, "cur", "lnk"))
		return filepath.Join(share, "cur", "lnk", "in")
	}},
	{"second link of a chain held in the share", func(t *testing.T, base, share string) string {
		mkdirs(t, filepath.Join(base, "priv"), filepath.Join(share, "cur"), filepath.Join(base, "data", "in"))
		symlink(t, filepath.Join(base, "data"), filepath.Join(share, "cur", "l2"))
		symlink(t, filepath.Join(share, "cur", "l2"), filepath.Join(base, "priv", "l1"))
		return filepath.Join(base, "priv", "l1", "in")
	}},
	{"share crossed then left by .. in a link target", func(t *testing.T, base, share string) string {
		mkdirs(t, filepath.Join(base, "priv"), filepath.Join(share, "x"), filepath.Join(base, "data", "in"))
		symlink(t, share+"/x/../../data", filepath.Join(base, "priv", "lnk"))
		return filepath.Join(base, "priv", "lnk", "in")
	}},
	{"share crossed then left by .. in a relative link target", func(t *testing.T, base, share string) string {
		mkdirs(t, filepath.Join(base, "priv"), filepath.Join(share, "x"), filepath.Join(base, "data", "in"))
		symlink(t, "../share/x/../../data", filepath.Join(base, "priv", "lnk"))
		return filepath.Join(base, "priv", "lnk", "in")
	}},
}

var ancestorChecks = []struct {
	name      string
	check     func(path string, trusted func(link, parent fs.FileInfo) bool) error
	base      func(path string) error
	directFix bool
}{
	{"root ancestors", checkRootAncestors, CheckRootAncestors, true},
	{"trusted ancestors", checkTrustedAncestors, CheckTrustedAncestors, false},
}

func TestAncestorChecksCoverFoldersReachedByALink(t *testing.T) {
	modes := []struct {
		name string
		mode os.FileMode
		ok   bool
	}{
		{"open to all", openToAll, false},
		{"writable by its group", groupWritable, false},
		{"writable by others only", othersOnly, false},
		{"private", privateMode, true},
	}
	for _, c := range ancestorChecks {
		for _, l := range linkLayouts {
			for _, m := range modes {
				t.Run(c.name+"/"+l.name+"/"+m.name, func(t *testing.T) {
					base := trustedtest.Base(t, c.base)
					share := filepath.Join(base, "share")
					path := l.layout(t, base, share)
					if err := os.Chmod(share, m.mode); err != nil {
						t.Fatal(err)
					}
					err := c.check(path, trustAnyLink)
					if m.ok {
						if err != nil {
							t.Fatalf("%q = %v, want it accepted", path, err)
						}
						return
					}
					if !errors.Is(err, ErrUnsafeAncestor) {
						t.Fatalf("%q = %v, want ErrUnsafeAncestor", path, err)
					}
					msg := err.Error()
					if !strings.Contains(msg, "by way of a link, goes through") || !strings.Contains(msg, "chmod go-w "+shellQuote(share)) {
						t.Errorf("error %q does not name %q as reached by way of a link", msg, share)
					}
					if hint := strings.Contains(msg, "placed directly in "+shellQuote(share)); hint != c.directFix {
						t.Errorf("error %q: watched-path fix given %v, want %v", msg, hint, c.directFix)
					}
				})
			}
		}
	}
}

func TestAncestorChecksSystemLinkUnderShareAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("a system link must belong to root")
	}
	for _, c := range ancestorChecks {
		t.Run(c.name, func(t *testing.T) {
			base := trustedtest.Base(t, c.base)
			share := filepath.Join(base, "share")
			path := linkLayouts[0].layout(t, base, share)
			if err := os.Chmod(filepath.Join(share, "cur"), systemDir); err != nil { //nolint:gosec // G302: the loose mode is the case under test
				t.Fatal(err)
			}
			if err := c.base(path); err != nil {
				t.Fatalf("below a root link in a root folder of a private share: %v", err)
			}
			if err := os.Chmod(share, openToAll); err != nil { //nolint:gosec // G302: the loose mode is the case under test
				t.Fatal(err)
			}
			if err := c.base(path); !errors.Is(err, ErrUnsafeAncestor) {
				t.Fatalf("= %v, want ErrUnsafeAncestor", err)
			}
		})
	}
}

func TestCheckRootAncestorsSuggestsAFolderDirectlyInTheShare(t *testing.T) {
	base := trustedtest.Base(t, CheckRootAncestors)
	share := filepath.Join(base, "share")
	mkdirs(t, filepath.Join(share, "dept", "in"))
	if err := os.Chmod(share, groupWritable); err != nil { //nolint:gosec // G302: the loose mode is the case under test
		t.Fatal(err)
	}
	err := CheckRootAncestors(filepath.Join(share, "dept", "in"))
	if want := "or watch a folder placed directly in " + shellQuote(share); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error %v does not contain %q", err, want)
	}
	if err := CheckTrustedAncestors(filepath.Join(share, "dept", "in")); err == nil || strings.Contains(err.Error(), "placed directly") {
		t.Fatalf("CheckTrustedAncestors error %v: want a refusal without the watched-path fix", err)
	}
}

func TestAncestorRefusalOfANonPrintableFolderGivesNoCommand(t *testing.T) {
	base := trustedtest.Base(t, CheckRootAncestors)
	share := filepath.Join(base, "sh\nare\x1b[31m")
	mkdirs(t, filepath.Join(share, "dept", "in"))
	if err := os.Chmod(share, groupWritable); err != nil { //nolint:gosec // G302: the loose mode is the case under test
		t.Fatal(err)
	}
	err := CheckRootAncestors(filepath.Join(share, "dept", "in"))
	if !errors.Is(err, ErrUnsafeAncestor) {
		t.Fatalf("= %v, want ErrUnsafeAncestor", err)
	}
	msg := err.Error()
	if strings.ContainsAny(msg, "\n\x1b") || strings.Contains(msg, "fix it with") || strings.Contains(msg, "placed directly") {
		t.Fatalf("error %q: want the folder escaped and no command", msg)
	}
	if !strings.Contains(msg, `sh\nare\x1b[31m`) {
		t.Fatalf("error %q does not name the folder escaped", msg)
	}
}

type ownerlessInfo struct{ fs.FileInfo }

func (ownerlessInfo) Sys() any { return nil }

func TestAncestorChecksRefuseAFolderWithoutOwner(t *testing.T) {
	fi, err := os.Lstat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := checkAncestorDir("/x", ownerlessInfo{fi}); !errors.Is(err, errNoOwner) {
		t.Errorf("checkAncestorDir = %v, want errNoOwner", err)
	}
	sticky := ownerlessInfo{stickyInfo{fi}}
	if err := checkStickyParent("/x", ownerlessInfo{fi}, sticky); !errors.Is(err, errNoOwner) {
		t.Errorf("checkStickyParent = %v, want errNoOwner", err)
	}
}

type stickyInfo struct{ fs.FileInfo }

func (i stickyInfo) Mode() fs.FileMode { return i.FileInfo.Mode() | fs.ModeSticky }

func TestAncestorChecksLinkCountLimit(t *testing.T) {
	for _, c := range ancestorChecks {
		for _, n := range []int{MaxLinks, MaxLinks + 1} {
			t.Run(fmt.Sprintf("%s/%d links", c.name, n), func(t *testing.T) {
				base := trustedtest.Base(t, c.base)
				mkdirs(t, filepath.Join(base, "data", "in"))
				target := filepath.Join(base, "data")
				for i := n; i >= 1; i-- {
					link := filepath.Join(base, fmt.Sprintf("l%d", i))
					symlink(t, target, link)
					target = link
				}
				err := c.check(filepath.Join(target, "in"), trustAnyLink)
				if n <= MaxLinks {
					if err != nil {
						t.Fatalf("%d links = %v, want them followed", n, err)
					}
					return
				}
				if !errors.Is(err, ErrUnsafeAncestor) || !strings.Contains(err.Error(), fmt.Sprintf("more than %d links", MaxLinks)) {
					t.Fatalf("%d links = %v, want ErrUnsafeAncestor naming the limit", n, err)
				}
			})
		}
	}
}
