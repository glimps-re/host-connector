package quarantine

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// newPublishDirs gives a source folder holding "src" (content new) and a
// destination folder, both opened.
func newPublishDirs(t *testing.T) (srcDir, dstDir string, from, to *os.Root) {
	t.Helper()
	srcDir, dstDir = t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(srcDir, "src"), "new", 0o640)
	return srcDir, dstDir, openTestRoot(t, srcDir), openTestRoot(t, dstDir)
}

func TestPublishNoReplace_refusedLinksNeverOverwrite(t *testing.T) {
	t.Run("existing destination is kept and the source stays", func(t *testing.T) {
		srcDir, dstDir, from, to := newPublishDirs(t)
		stubLink(t, refuseLinks)
		writeFile(t, filepath.Join(dstDir, "f"), "original", 0o640)
		if _, err := publishNoReplace(from, "src", to, "f"); !errors.Is(err, ErrDestinationExists) {
			t.Fatalf("error = %v, want ErrDestinationExists", err)
		}
		if readFile(t, filepath.Join(dstDir, "f")) != "original" || readFile(t, filepath.Join(srcDir, "src")) != "new" {
			t.Error("a refused move must leave both files untouched")
		}
	})
	t.Run("destination that is a dangling link is not written through", func(t *testing.T) {
		_, dstDir, from, to := newPublishDirs(t)
		stubLink(t, refuseLinks)
		victim := filepath.Join(t.TempDir(), "victim")
		if err := os.Symlink(victim, filepath.Join(dstDir, "f")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if _, err := publishNoReplace(from, "src", to, "f"); !errors.Is(err, ErrDestinationExists) {
			t.Fatalf("error = %v, want ErrDestinationExists", err)
		}
		if _, statErr := os.Lstat(victim); !errors.Is(statErr, fs.ErrNotExist) {
			t.Errorf("the link was followed: %v", statErr)
		}
	})
	t.Run("without atomic rename the checked rename never overwrites either", func(t *testing.T) {
		srcDir, dstDir, from, to := newPublishDirs(t)
		stubLink(t, refuseLinks)
		prev := atomicRename
		atomicRename = func(*os.Root, string, *os.Root, string) (bool, error) { return false, nil }
		t.Cleanup(func() { atomicRename = prev })
		writeFile(t, filepath.Join(dstDir, "f"), "original", 0o640)
		if _, err := publishNoReplace(from, "src", to, "f"); !errors.Is(err, ErrDestinationExists) {
			t.Fatalf("error = %v, want ErrDestinationExists", err)
		}
		renamed, err := publishNoReplace(from, "src", to, "g")
		if err != nil || !renamed || readFile(t, filepath.Join(dstDir, "g")) != "new" {
			t.Fatalf("renamed = %v, error = %v", renamed, err)
		}
		if _, err := os.Lstat(filepath.Join(srcDir, "src")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("a rename leaves no source: %v", err)
		}
	})
	t.Run("free destination is published by rename", func(t *testing.T) {
		srcDir, dstDir, from, to := newPublishDirs(t)
		stubLink(t, refuseLinks)
		renamed, err := publishNoReplace(from, "src", to, "f")
		if err != nil || !renamed || readFile(t, filepath.Join(dstDir, "f")) != "new" {
			t.Fatalf("renamed = %v, error = %v", renamed, err)
		}
		if _, err := os.Lstat(filepath.Join(srcDir, "src")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("source must be gone: %v", err)
		}
	})
}

func TestPublishNoReplace_linkFailureThatIsNotARefusal(t *testing.T) {
	srcDir, dstDir, from, to := newPublishDirs(t)
	stubLink(t, func(*os.Root, string, *os.Root, string) error {
		return &os.LinkError{Op: "link", Err: syscall.EIO}
	})
	if _, err := publishNoReplace(from, "src", to, "f"); !errors.Is(err, syscall.EIO) {
		t.Fatalf("error = %v, want the I/O error returned as is", err)
	}
	if readFile(t, filepath.Join(srcDir, "src")) != "new" {
		t.Error("source must be kept")
	}
	if _, statErr := os.Lstat(filepath.Join(dstDir, "f")); !errors.Is(statErr, fs.ErrNotExist) {
		t.Errorf("nothing must appear at the destination: %v", statErr)
	}
}

func TestRollback_removesOnlyThePublishedFile(t *testing.T) {
	dir := t.TempDir()
	root := openTestRoot(t, dir)
	cause := errors.New("original failure")
	writeFile(t, filepath.Join(dir, "published"), "x", 0o640)
	published, err := os.Lstat(filepath.Join(dir, "published"))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("the published file is removed", func(t *testing.T) {
		if got := rollback(root, "published", published, cause); !errors.Is(got, cause) {
			t.Errorf("rollback() = %v, want the original cause", got)
		}
		if _, err := os.Lstat(filepath.Join(dir, "published")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("published file kept: %v", err)
		}
	})
	t.Run("a name that holds another file now is left alone", func(t *testing.T) {
		writeFile(t, filepath.Join(dir, "published"), "someone else's", 0o640)
		if got := rollback(root, "published", published, cause); !errors.Is(got, cause) {
			t.Errorf("rollback() = %v, want the original cause", got)
		}
		if readFile(t, filepath.Join(dir, "published")) != "someone else's" {
			t.Error("a file that is not the published one was removed")
		}
	})
	t.Run("a missing name or a failed removal keep the cause", func(t *testing.T) {
		if got := rollback(root, "already-gone", published, cause); !errors.Is(got, cause) {
			t.Errorf("rollback() of a missing file = %v, want the original cause", got)
		}
		if err := os.MkdirAll(filepath.Join(dir, "not-empty", "child"), 0o750); err != nil {
			t.Fatal(err)
		}
		notEmpty, err := os.Lstat(filepath.Join(dir, "not-empty"))
		if err != nil {
			t.Fatal(err)
		}
		if got := rollback(root, "not-empty", notEmpty, cause); !errors.Is(got, cause) {
			t.Errorf("rollback() = %v, want the original cause", got)
		}
	})
}

func TestPurgeStaging_ignoresWhatIsNotAnOldFile(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, "old")
	writeFile(t, old, "x", 0o600)
	past := time.Now().Add(-2 * stagingTTL)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(sub, past, past); err != nil {
		t.Fatal(err)
	}
	purgeStaging(openTestRoot(t, dir))
	if _, err := os.Lstat(old); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("an old file must be purged: %v", err)
	}
	if _, err := os.Lstat(sub); err != nil {
		t.Errorf("a directory is never purged: %v", err)
	}
}
