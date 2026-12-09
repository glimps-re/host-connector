package quarantine

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

// These cover pathMove, the move by name of the systems without a descriptor to
// publish (Windows, macOS), driven directly so that they also run on Linux.

// byName runs the move by name of src to to, as moveSource does where there is
// no descriptor.
func byName(t *testing.T, src MoveSource, to Target, maxConflicts int) (string, error) {
	t.Helper()
	if err := to.check(); err != nil {
		return "", err
	}
	from := openTestRoot(t, filepath.Dir(src.Path))
	m := &pathMove{ctx: t.Context(), sha256: src.SHA256, src: src.Path, from: from, oldname: filepath.Base(src.Path), to: to}
	return runPublication(m, to, conflictNames(to.Name, testNow, maxConflicts))
}

// Modes of the source folder: read-only, then writable again.
const (
	readOnlyDir os.FileMode = 0o500
	writableDir os.FileMode = 0o700
)

func byNameSource(t *testing.T, content string) MoveSource {
	t.Helper()
	src := filepath.Join(t.TempDir(), "in.bin")
	writeFile(t, src, content, 0o640)
	return MoveSource{Path: src, SHA256: shaHex(content)}
}

func stubEXDEV(t *testing.T, srcDir string) {
	t.Helper()
	stubLink(t, func(from *os.Root, oldname string, to *os.Root, newname string) error {
		if from.Name() == srcDir {
			return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: errCrossDevice}
		}
		return rootLinkOS(from, oldname, to, newname)
	})
}

func assertGone(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s still exists (%v)", path, err)
	}
}

func TestPathMoveHostile_aHardLinkPlantedAtTheNameIsNeverWritten(t *testing.T) {
	f := newCopyFixture(t, "", 0o600)
	victim := filepath.Join(t.TempDir(), "victim")
	writeFile(t, victim, "victim", 0o600)
	if err := os.Link(victim, f.dst("f.bin")); err != nil {
		t.Skipf("hard links not supported here: %v", err)
	}
	src := byNameSource(t, "analyzed")
	got, err := byName(t, src, testTarget(t, f.dst("f.bin"), f.staging), 3)
	if err != nil {
		t.Fatal(err)
	}
	if got != f.dst(ConflictName("f.bin", testNow(), 0)) {
		t.Errorf("moved to %q, want the first conflict name", got)
	}
	if readFile(t, victim) != "victim" {
		t.Error("the planted name was rewritten")
	}
}

func TestPathMoveHostile_renameFallbackWhenLinksAreRefused(t *testing.T) {
	stubLink(t, refuseLinks)
	f := newCopyFixture(t, "", 0o600)
	writeFile(t, f.dst("f.bin"), "taken", 0o600)
	src := byNameSource(t, "analyzed")
	got, err := byName(t, src, testTarget(t, f.dst("f.bin"), f.staging), 3)
	if err != nil {
		t.Fatal(err)
	}
	if readFile(t, got) != "analyzed" || readFile(t, f.dst("f.bin")) != "taken" {
		t.Error("the rename replaced the taken name")
	}
	assertGone(t, src.Path)
}

func TestPathMoveHostile_aCopyWithoutTransitFolderIsRefused(t *testing.T) {
	f := newCopyFixture(t, "", 0o600)
	src := byNameSource(t, "analyzed")
	stubEXDEV(t, filepath.Dir(src.Path))
	if _, err := byName(t, src, testTarget(t, f.dst("f.bin"), ""), 3); !errors.Is(err, ErrNoStaging) {
		t.Fatalf("error = %v, want ErrNoStaging", err)
	}
	assertGone(t, f.dst("f.bin"))
}

// The source cannot be removed (read-only folder): the published name is taken
// back, the source stays.
func TestPathMoveHostile_aRemovalRefusedTakesTheDestinationBack(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs folder permissions that bind the test account")
	}
	f := newCopyFixture(t, "", 0o600)
	src := byNameSource(t, "analyzed")
	dir := filepath.Dir(src.Path)
	if err := os.Chmod(dir, readOnlyDir); err != nil { //nolint:gosec // G302: a read-only folder is the case under test
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, writableDir) }) //nolint:gosec // G302: restores owner access so t.TempDir can clean it
	if _, err := byName(t, src, testTarget(t, f.dst("f.bin"), f.staging), 3); !errors.Is(err, ErrSourceNotRemovable) {
		t.Fatalf("error = %v, want ErrSourceNotRemovable", err)
	}
	assertGone(t, f.dst("f.bin"))
	if readFile(t, src.Path) != "analyzed" {
		t.Error("the source was lost")
	}
}

// After a copy, the published name is replaced by a consumer before the
// rollback: the rollback leaves it alone (D-183).
func TestPathMoveHostile_theRollbackKeepsANameThatIsNoLongerOurs(t *testing.T) {
	f := newCopyFixture(t, "", 0o600)
	src := byNameSource(t, "analyzed")
	stubEXDEV(t, filepath.Dir(src.Path))
	prev := syncDir
	t.Cleanup(func() { syncDir = prev })
	syncDir = func(*os.Root) error {
		if err := os.Remove(f.dst("f.bin")); err != nil {
			t.Error(err)
		}
		writeFile(t, f.dst("f.bin"), "consumer", 0o600)
		return syscall.EIO
	}
	if _, err := byName(t, src, testTarget(t, f.dst("f.bin"), f.staging), 0); !errors.Is(err, syscall.EIO) {
		t.Fatalf("error = %v, want the sync failure", err)
	}
	if readFile(t, f.dst("f.bin")) != "consumer" {
		t.Error("the rollback removed a file that is not ours")
	}
	assertEmptyDir(t, f.staging)
}

func TestPathMoveHostile_aTargetThatIsNotOneComponentIsRefused(t *testing.T) {
	f := newCopyFixture(t, "", 0o600)
	src := byNameSource(t, "analyzed")
	to := testTarget(t, f.dst("x"), f.staging)
	to.Name = ".." + string(filepath.Separator) + "escape"
	if _, err := byName(t, src, to, 0); !errors.Is(err, ErrBadTarget) {
		t.Fatalf("error = %v, want ErrBadTarget", err)
	}
	assertGone(t, filepath.Join(filepath.Dir(f.out), "escape"))
}
