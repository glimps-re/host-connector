package quarantine

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
	"testing"
)

// Whatever way a file is published, a source that cannot be removed takes the
// destination back and stays: the file is never in two places.
func TestRunPublication_everyStrategyTakesTheDestinationBackWhenTheSourceStays(t *testing.T) {
	content := "analyzed content"
	strategies := map[string]func(t *testing.T, f *copyFixture) error{
		"verified copy": func(t *testing.T, f *copyFixture) error {
			_, err := MoveVerifiedCopy(t.Context(), f.src, func() error { return syscall.EACCES }, testTarget(t, f.dst("x.bin"), f.staging), shaHex(content), testNow, 1)
			return err
		},
		"empty file": func(t *testing.T, f *copyFixture) error {
			_, err := MoveEmpty(func() error { return syscall.EACCES }, f.srcPath, 0o600, testTarget(t, f.dst("x.bin"), ""), testNow, 1)
			return err
		},
	}
	for name, run := range strategies {
		t.Run(name, func(t *testing.T) {
			f := newCopyFixture(t, content, 0o600)
			if err := run(t, f); !errors.Is(err, ErrSourceNotRemovable) {
				t.Fatalf("error = %v, want ErrSourceNotRemovable", err)
			}
			if _, err := os.Lstat(f.dst("x.bin")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("destination must be taken back: %v", err)
			}
			if _, err := os.Lstat(f.srcPath); err != nil {
				t.Errorf("the source must stay: %v", err)
			}
		})
	}
}

func TestSyncDir_aDirectoryThatCannotBeMadeDurableKeepsTheSourceAndTheDestinationOut(t *testing.T) {
	prev := syncDir
	t.Cleanup(func() { syncDir = prev })
	syncDir = func(*os.Root) error { return syscall.EIO }
	content := "analyzed content"
	t.Run("verified copy", func(t *testing.T) {
		f := newCopyFixture(t, content, 0o600)
		removed := false
		_, err := MoveVerifiedCopy(t.Context(), f.src, func() error { removed = true; return nil }, testTarget(t, f.dst("x.bin"), f.staging), shaHex(content), testNow, 1)
		if !errors.Is(err, syscall.EIO) || removed {
			t.Fatalf("error = %v, removed %v: the source must be kept", err, removed)
		}
		if _, err := os.Lstat(f.dst("x.bin")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("destination must be taken back: %v", err)
		}
	})
	t.Run("empty file", func(t *testing.T) {
		f := newCopyFixture(t, "", 0o600)
		removed := false
		_, err := MoveEmpty(func() error { removed = true; return nil }, f.srcPath, 0o600, testTarget(t, f.dst("x.bin"), ""), testNow, 1)
		if !errors.Is(err, syscall.EIO) || removed {
			t.Fatalf("error = %v, removed %v", err, removed)
		}
	})
}

func TestCopies_dropWriteForOthersAndNeverKeepSetuid(t *testing.T) {
	content := "analyzed content"
	t.Run("verified copy", func(t *testing.T) {
		f := newCopyFixture(t, content, 0o666)
		if err := copyVerifiedTo(t.Context(), t, f.src, f.dst("x.bin"), f.staging, shaHex(content)); err != nil {
			t.Fatal(err)
		}
		if got := modeOf(t, f.dst("x.bin")); got != 0o664 {
			t.Errorf("mode = %o, want 664: write for others is dropped, write for the group kept", got)
		}
	})
	t.Run("empty file", func(t *testing.T) {
		f := newCopyFixture(t, "", 0o666)
		if _, err := MoveEmpty(nil, f.srcPath, 0o666, testTarget(t, f.dst("e"), ""), testNow, 1); err != nil {
			t.Fatal(err)
		}
		if got := modeOf(t, f.dst("e")); got != 0o664 {
			t.Errorf("mode = %o, want 664 whatever the umask", got)
		}
	})
}

func modeOf(t *testing.T, path string) fs.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func TestCopyVerified_aFileThatGrowsByOneByteAfterTheLastBlockIsNeverPublished(t *testing.T) {
	content := string(make([]byte, 2*copyBlockSize))
	f := newCopyFixture(t, content, 0o600)
	withHooks(t, func(copied int64) {
		if copied == int64(len(content)) {
			if _, err := f.src.WriteAt([]byte("x"), copied); err != nil {
				t.Error(err)
			}
		}
	}, nil)
	err := copyVerifiedTo(t.Context(), t, f.src, f.dst("x.bin"), f.staging, shaHex(content))
	if !errors.Is(err, ErrContentChanged) {
		t.Errorf("error = %v, want ErrContentChanged: the size is a multiple of the block, the probe byte tells", err)
	}
	if got := treeOf(t, f.out); len(got) > 1 {
		t.Errorf("published something: %v", got)
	}
}
