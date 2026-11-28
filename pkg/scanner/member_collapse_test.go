package scanner

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

// putFile creates dir/rel (and its folders) with a content, and returns its path.
func putFile(t *testing.T, dir, rel, content string) string {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeFiles(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, n := range names {
		putFile(t, dir, n, "content of "+n)
	}
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
}

func TestCountFiles(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string)
		want  int
	}{
		{"empty folder", func(*testing.T, string) {}, 0},
		{"regular files", func(t *testing.T, dir string) { writeFiles(t, dir, "a", "b", "c") }, 3},
		{"nested folders are not counted", func(t *testing.T, dir string) {
			writeFiles(t, dir, "x/y/z/a", "x/b")
			if err := os.MkdirAll(filepath.Join(dir, "empty", "deeper"), 0o750); err != nil {
				t.Fatal(err)
			}
		}, 2},
		{"links are not counted, nor followed", func(t *testing.T, dir string) {
			outside := t.TempDir()
			writeFiles(t, outside, "o1", "o2")
			writeFiles(t, dir, "a")
			symlinkOrSkip(t, filepath.Join(outside, "o1"), filepath.Join(dir, "lf"))
			symlinkOrSkip(t, outside, filepath.Join(dir, "ld"))
			symlinkOrSkip(t, "missing", filepath.Join(dir, "dangling"))
		}, 1},
		{"two hard links count twice", func(t *testing.T, dir string) {
			writeFiles(t, dir, "a")
			if err := os.Link(filepath.Join(dir, "a"), filepath.Join(dir, "b")); err != nil {
				t.Skipf("no hard links here: %v", err)
			}
		}, 2},
		{"a named pipe is counted", func(t *testing.T, dir string) {
			writeFiles(t, dir, "a")
			if err := mkfifoFile(filepath.Join(dir, "pipe")); err != nil {
				t.Skipf("no named pipes here: %v", err)
			}
		}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.setup(t, dir)
			got, err := countFiles(dir)
			if err != nil || got != tt.want {
				t.Errorf("countFiles() = %d, %v, want %d", got, err, tt.want)
			}
		})
	}
	t.Run("a missing folder is an error", func(t *testing.T) {
		if _, err := countFiles(filepath.Join(t.TempDir(), "missing")); err == nil {
			t.Error("no error")
		}
	})
}

func TestCheckNoCollapse(t *testing.T) {
	t.Run("two names that collapsed into one file", func(t *testing.T) {
		out := t.TempDir()
		writeFiles(t, out, "a")
		err := checkNoCollapse(out, []string{filepath.Join(out, "a"), filepath.Join(out, "A")})
		if !errors.Is(err, plugins.ErrArchiveAnomaly) {
			t.Errorf("error = %v, want ErrArchiveAnomaly", err)
		}
	})
	t.Run("a file left aside is not a collision", func(t *testing.T) {
		out := t.TempDir()
		writeFiles(t, out, "a", "aside")
		if err := checkNoCollapse(out, []string{filepath.Join(out, "a")}); err != nil {
			t.Errorf("error = %v, want nil", err)
		}
	})
	t.Run("as many files as members", func(t *testing.T) {
		out := t.TempDir()
		writeFiles(t, out, "a", "b")
		if err := checkNoCollapse(out, []string{filepath.Join(out, "a"), filepath.Join(out, "b")}); err != nil {
			t.Errorf("error = %v, want nil", err)
		}
	})
	t.Run("an unremoved link does not make up for a collapse", func(t *testing.T) {
		out := t.TempDir()
		writeFiles(t, out, "a")
		symlinkOrSkip(t, "a", filepath.Join(out, "l"))
		err := checkNoCollapse(out, []string{filepath.Join(out, "a"), filepath.Join(out, "A")})
		if !errors.Is(err, plugins.ErrArchiveAnomaly) {
			t.Errorf("error = %v, want ErrArchiveAnomaly", err)
		}
	})
	t.Run("an unreadable folder is an error", func(t *testing.T) {
		if err := checkNoCollapse(filepath.Join(t.TempDir(), "missing"), nil); err == nil {
			t.Error("no error")
		}
	})
}

func TestSplitExtracted_hardLinkedMembersAreTwoMembers(t *testing.T) {
	out := t.TempDir()
	writeFiles(t, out, "a")
	if err := os.Link(filepath.Join(out, "a"), filepath.Join(out, "b")); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	members, links, linkCount, err := splitExtracted(out, []string{"a", "b"})
	if err != nil {
		t.Fatalf("splitExtracted() error = %v", err)
	}
	if len(members) != 2 || len(links) != 0 || linkCount != 0 {
		t.Errorf("got %v, %v, %d, want 2 members and no link", members, links, linkCount)
	}
}
