//go:build unix

package quarantine

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMoveFile_CrossDeviceSourceNotRemovableLeavesNoCopy(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root removes files from a read-only directory")
	}
	crossDeviceRename(t)
	srcDir, dstDir := t.TempDir(), t.TempDir()
	src, dst := filepath.Join(srcDir, "src"), filepath.Join(dstDir, "dst")
	if err := os.WriteFile(src, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(srcDir, readOnlyDir); err != nil { //nolint:gosec // G302: a read-only folder is the case under test
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(srcDir, writableDir); err != nil { //nolint:gosec // G302: restores owner access so t.TempDir can clean it
			t.Error(err)
		}
	})
	if err := MoveFile(src, dst); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("MoveFile() error = %v, want a permission error", err)
	}
	if got, err := os.ReadFile(filepath.Clean(src)); err != nil || string(got) != "content" {
		t.Errorf("source = %q, %v, want it intact", got, err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("destination left behind: %v", err)
	}
}
