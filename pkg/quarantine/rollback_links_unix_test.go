//go:build unix

package quarantine

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The folder of the destination is swapped for a link to outside, where a file
// has the published name, between the publication and its rollback: the
// rollback acts in the folder that was opened and never removes that file.
func TestRollback_aFolderSwappedBeforeTheRollbackKeepsTheFileOfTheSameNameElsewhere(t *testing.T) {
	content := "analyzed content"
	f := newCopyFixture(t, content, 0o600)
	sub := filepath.Join(f.out, "sub")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	victim := filepath.Join(outside, "x.bin")
	writeFile(t, victim, "victim", 0o600)
	to := testTarget(t, filepath.Join(sub, "x.bin"), f.staging)
	prev := syncDir
	t.Cleanup(func() { syncDir = prev })
	syncDir = func(*os.Root) error {
		if err := os.Rename(sub, sub+".real"); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(outside, sub); err != nil {
			t.Error(err)
		}
		return syscall.EIO
	}
	if _, err := MoveVerifiedCopy(t.Context(), f.src, nil, to, shaHex(content), testNow, 0); !errors.Is(err, syscall.EIO) {
		t.Fatalf("error = %v, want the sync failure", err)
	}
	if readFile(t, victim) != "victim" {
		t.Error("the rollback removed a file outside the destination")
	}
	assertEmptyDir(t, sub+".real")
}
