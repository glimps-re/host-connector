//go:build linux

package plugins

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/glimps-re/host-connector/test/internal/harness"
)

// treeSize adds up the sizes of the regular files below dir, as they are on the
// disk: a link (the plugin stages the archive it runs 7-Zip on as one) is not
// followed and counts for nothing. A folder that does not exist, or any other
// failure of the walk, is an error; an entry that goes away while it is
// measured (a clean-up in progress) is not, and a walk that ends early for that
// reason gives the partial total of that sample, which is harmless since only
// the largest sample counts.
func treeSize(dir string) (total int64, err error) {
	if _, err = os.Lstat(dir); err != nil {
		return 0, err
	}
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if path != dir && errors.Is(walkErr, fs.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, infoErr := d.Info()
		switch {
		case errors.Is(infoErr, fs.ErrNotExist):
			return nil
		case infoErr != nil:
			return infoErr
		}
		total += info.Size()
		return nil
	})
	return total, err
}

// treeSize counts regular files only: a link is no failure and no size, a
// missing folder is an error.
func TestTreeSize(t *testing.T) {
	dir := t.TempDir()
	harness.Write(t, filepath.Join(dir, "a.bin"), make([]byte, 1000))
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	harness.Write(t, filepath.Join(dir, "sub", "b.bin"), make([]byte, 24))
	if err := os.Symlink(filepath.Join(dir, "a.bin"), filepath.Join(dir, "link-to-file")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "sub"), filepath.Join(dir, "link-to-dir")); err != nil {
		t.Fatal(err)
	}
	total, err := treeSize(dir)
	if err != nil || total != 1024 {
		t.Errorf("treeSize = %d, %v; want 1024 and no error: links count for nothing and are no failure", total, err)
	}
	if _, err = treeSize(filepath.Join(dir, "missing")); err == nil {
		t.Error("treeSize of a missing folder is not an error")
	}
}
