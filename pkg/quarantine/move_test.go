package quarantine

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writeFile(t *testing.T, path, content string, mode fs.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func stubLink(t *testing.T, f func(from *os.Root, oldname string, to *os.Root, newname string) error) {
	t.Helper()
	prev := moveLink
	moveLink = f
	t.Cleanup(func() { moveLink = prev })
}

func refuseLinks(*os.Root, string, *os.Root, string) error {
	return &os.LinkError{Op: "link", Err: syscall.EPERM}
}

func newMoveDirs(t *testing.T) (src, dst, staging string) {
	t.Helper()
	root := t.TempDir()
	src = filepath.Join(root, "in", "f.txt")
	if err := os.MkdirAll(filepath.Dir(src), 0o750); err != nil {
		t.Fatal(err)
	}
	dstDir := filepath.Join(root, "out")
	if err := os.MkdirAll(dstDir, 0o750); err != nil {
		t.Fatal(err)
	}
	return src, filepath.Join(dstDir, "f.txt"), filepath.Join(dstDir, StagingDir)
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("%s holds %v, want it empty", dir, entries)
	}
}

func TestCopyAndDelete_neverOverwritesNorKeepsSetuid(t *testing.T) {
	src, dst, _ := newMoveDirs(t)
	writeFile(t, src, "new", 0o755)
	writeFile(t, dst, "original", 0o640)
	if err := copyAndDelete(src, dst); err == nil {
		t.Fatal("copyAndDelete over an existing file must fail")
	}
	if readFile(t, dst) != "original" || readFile(t, src) != "new" {
		t.Error("a file was lost or replaced")
	}
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(src, 0o755|fs.ModeSetuid); err != nil { //nolint:gosec // G302: the loose mode is the case under test
		t.Fatal(err)
	}
	if err := copyAndDelete(src, dst); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dst); err != nil || fi.Mode()&fs.ModeSetuid != 0 {
		t.Errorf("destination mode = %v, %v; want no setuid", fi.Mode(), err)
	}
}

func TestConflictName(t *testing.T) {
	ts := time.Date(2026, 11, 19, 20, 30, 15, 0, time.UTC)
	tests := []struct {
		name string
		dst  string
		n    int
		want string
	}{
		{"with extension", "/out/u/report.pdf", 0, "/out/u/report.conflict-20261119T203015Z.pdf"},
		{"numbered", "/out/u/report.pdf", 2, "/out/u/report.conflict-20261119T203015Z-2.pdf"},
		{"no extension", "/out/u/notes", 0, "/out/u/notes.conflict-20261119T203015Z"},
		{"double extension keeps the last", "/out/a.tar.gz", 0, "/out/a.tar.conflict-20261119T203015Z.gz"},
		{"local time converted", "/out/f.txt", 0, "/out/f.conflict-20261119T203015Z.txt"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := ts
			if tt.name == "local time converted" {
				in = ts.In(time.FixedZone("x", 3600))
			}
			if got := ConflictName(tt.dst, in, tt.n); got != tt.want {
				t.Errorf("ConflictName() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestConflictName_longNamesKeepTheirSuffix(t *testing.T) {
	ts := time.Date(2026, 11, 19, 20, 30, 15, 0, time.UTC)
	for _, base := range []string{strings.Repeat("a", 255-len(".pdf")), strings.Repeat("é", 200)} {
		got := ConflictName("/out/"+base+".pdf", ts, 3)
		name := filepath.Base(got)
		if len(name) > 255 {
			t.Errorf("name is %d bytes long, want at most 255", len(name))
		}
		if !strings.HasSuffix(name, ".conflict-20261119T203015Z-3.pdf") {
			t.Errorf("name = %q, the suffix must never be cut", name)
		}
		if strings.ContainsRune(name, '�') {
			t.Errorf("name = %q: a character was cut", name)
		}
	}
}

func TestFitName(t *testing.T) {
	got := FitName("/d/", strings.Repeat("x", 300), "-lockreport0101_1200.json")
	if len(filepath.Base(got)) != 255 || !strings.HasSuffix(got, "-lockreport0101_1200.json") {
		t.Errorf("FitName() = %q (%d bytes)", filepath.Base(got), len(filepath.Base(got)))
	}
	if got := FitName("/d/", "short", ".x"); got != "/d/short.x" {
		t.Errorf("FitName(short) = %q", got)
	}
}

func TestOpenStaging(t *testing.T) {
	t.Run("a directory open to others is refused", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("permission bits do not apply")
		}
		base := t.TempDir()
		dir := filepath.Join(base, StagingDir)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, stagingTooOpen); err != nil { //nolint:gosec // G302: the loose mode is the case under test
			t.Fatal(err)
		}
		if _, err := OpenStaging(openTestRoot(t, base)); !errors.Is(err, ErrStagingUnsafe) {
			t.Errorf("error = %v, want ErrStagingUnsafe", err)
		}
	})
	t.Run("a link is refused", func(t *testing.T) {
		base := t.TempDir()
		target := filepath.Join(base, "elsewhere")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(base, StagingDir)); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenStaging(openTestRoot(t, base)); !errors.Is(err, ErrStagingUnsafe) {
			t.Errorf("error = %v, want ErrStagingUnsafe", err)
		}
	})
	t.Run("created private, old leftovers purged once, recent ones kept", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, StagingDir)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		old, recent := filepath.Join(dir, "old"), filepath.Join(dir, "recent")
		writeFile(t, old, "x", 0o600)
		writeFile(t, recent, "x", 0o600)
		past := time.Now().Add(-48 * time.Hour)
		if err := os.Chtimes(old, past, past); err != nil {
			t.Fatal(err)
		}
		staging, err := OpenStaging(openTestRoot(t, base))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = staging.Close() })
		if _, err := os.Stat(old); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("old leftover kept: %v", err)
		}
		if _, err := os.Stat(recent); err != nil {
			t.Errorf("recent file removed: %v", err)
		}
	})
}

func TestPublishResolvingConflicts(t *testing.T) {
	fixed := func() time.Time { return time.Date(2026, 11, 19, 20, 0, 0, 0, time.UTC) }
	setup := func(t *testing.T) (string, *os.Root) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "tmp"), "new", 0o640)
		return dir, openTestRoot(t, dir)
	}
	t.Run("publishes under the name and removes the temporary name", func(t *testing.T) {
		dir, root := setup(t)
		got, err := PublishResolvingConflicts(root, "tmp", createdOf(t, filepath.Join(dir, "tmp")), "f.txt", fixed, 5)
		if err != nil || got != "f.txt" || readFile(t, filepath.Join(dir, "f.txt")) != "new" {
			t.Fatalf("got %q, %v", got, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "tmp")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("temporary name kept: %v", err)
		}
	})
	t.Run("never overwrites: conflict names, original untouched", func(t *testing.T) {
		dir, root := setup(t)
		writeFile(t, filepath.Join(dir, "f.txt"), "original", 0o640)
		writeFile(t, filepath.Join(dir, "f.conflict-20261119T200000Z.txt"), "other", 0o640)
		got, err := PublishResolvingConflicts(root, "tmp", createdOf(t, filepath.Join(dir, "tmp")), "f.txt", fixed, 5)
		if err != nil || got != "f.conflict-20261119T200000Z-1.txt" || readFile(t, filepath.Join(dir, got)) != "new" {
			t.Fatalf("got %q, %v", got, err)
		}
		if readFile(t, filepath.Join(dir, "f.txt")) != "original" {
			t.Error("destination overwritten")
		}
	})
	t.Run("names exhausted: ErrDestinationExists, temporary file kept", func(t *testing.T) {
		dir, root := setup(t)
		writeFile(t, filepath.Join(dir, "f.txt"), "original", 0o640)
		if _, err := PublishResolvingConflicts(root, "tmp", createdOf(t, filepath.Join(dir, "tmp")), "f.txt", fixed, 0); !errors.Is(err, ErrDestinationExists) {
			t.Fatalf("error = %v, want ErrDestinationExists", err)
		}
		if readFile(t, filepath.Join(dir, "tmp")) != "new" {
			t.Error("temporary file lost")
		}
	})
	t.Run("links refused: the rename fallback never overwrites", func(t *testing.T) {
		dir, root := setup(t)
		stubLink(t, refuseLinks)
		writeFile(t, filepath.Join(dir, "f.txt"), "original", 0o640)
		got, err := PublishResolvingConflicts(root, "tmp", createdOf(t, filepath.Join(dir, "tmp")), "f.txt", fixed, 1)
		if err != nil || readFile(t, filepath.Join(dir, got)) != "new" || readFile(t, filepath.Join(dir, "f.txt")) != "original" {
			t.Fatalf("got %q, %v", got, err)
		}
	})
	t.Run("a name that is a link is taken, never followed", func(t *testing.T) {
		dir, root := setup(t)
		outside := t.TempDir()
		if err := os.Symlink(filepath.Join(outside, "planted"), filepath.Join(dir, "f.txt")); err != nil {
			t.Fatal(err)
		}
		got, err := PublishResolvingConflicts(root, "tmp", createdOf(t, filepath.Join(dir, "tmp")), "f.txt", fixed, 1)
		if err != nil || got == "f.txt" {
			t.Fatalf("got %q, %v; want a conflict name", got, err)
		}
		assertEmptyDir(t, outside)
	})
	t.Run("a temporary name that holds another file than the one written is refused", func(t *testing.T) {
		dir, root := setup(t)
		written := createdOf(t, filepath.Join(dir, "tmp"))
		if err := os.Remove(filepath.Join(dir, "tmp")); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, "tmp"), "swapped", 0o640)
		if _, err := PublishResolvingConflicts(root, "tmp", written, "f.txt", fixed, 1); !errors.Is(err, ErrSourceChanged) {
			t.Fatalf("error = %v, want ErrSourceChanged", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "f.txt")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the swapped file was published: %v", err)
		}
	})
	t.Run("a temporary name swapped around the link never publishes the other file", func(t *testing.T) {
		dir, root := setup(t)
		written := createdOf(t, filepath.Join(dir, "tmp"))
		tmp, aside := filepath.Join(dir, "tmp"), filepath.Join(dir, "aside")
		stubLink(t, func(from *os.Root, oldname string, to *os.Root, newname string) error {
			if err := os.Rename(tmp, aside); err != nil {
				t.Fatal(err)
			}
			writeFile(t, tmp, "forged", 0o640)
			err := rootLinkOS(from, oldname, to, newname)
			if e := os.Rename(aside, tmp); e != nil {
				t.Fatal(e)
			}
			return err
		})
		if _, err := PublishResolvingConflicts(root, "tmp", written, "f.txt", fixed, 1); !errors.Is(err, ErrSourceChanged) {
			t.Fatalf("error = %v, want ErrSourceChanged", err)
		}
		if readFile(t, tmp) != "new" {
			t.Error("the real report was removed")
		}
	})
	t.Run("a temporary name that is not a single component is refused", func(t *testing.T) {
		dir, root := setup(t)
		if _, err := PublishResolvingConflicts(root, "../tmp", createdOf(t, filepath.Join(dir, "tmp")), "f.txt", fixed, 1); !errors.Is(err, ErrBadTarget) {
			t.Errorf("error = %v, want ErrBadTarget", err)
		}
	})
}

func TestConflictName_neverExceeds255Bytes(t *testing.T) {
	ts := time.Date(2026, 11, 19, 20, 30, 15, 0, time.UTC)
	for _, dst := range []string{
		"/out/" + strings.Repeat("a", 250) + ".txt",
		"/out/" + strings.Repeat("a", 251) + ".txt",
		"/out/" + strings.Repeat("a", 10) + "." + strings.Repeat("e", 244),
		"/out/." + strings.Repeat("e", 253),
	} {
		for _, n := range []int{0, 5} {
			if got := filepath.Base(ConflictName(dst, ts, n)); len(got) > 255 || !strings.Contains(got, ".conflict-20261119T203015Z") {
				t.Errorf("ConflictName(%.20q..., %d) = %d bytes %q", dst, n, len(got), got)
			}
		}
	}
}

// createdOf is the identity of the file at path, as its creator took it.
func createdOf(t *testing.T, path string) fs.FileInfo {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}
