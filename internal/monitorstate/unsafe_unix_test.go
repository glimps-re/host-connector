//go:build !windows

package monitorstate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestOpenRefusesUnsafeFileUntouched(t *testing.T) {
	setup := map[string]func(t *testing.T, dir, path string){
		"symlink to a valid database": func(t *testing.T, dir, path string) {
			target := filepath.Join(dir, "target.db")
			seedDB(t, target, 3)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		},
		"dangling symlink": func(t *testing.T, dir, path string) {
			if err := os.Symlink(filepath.Join(dir, "target.db"), path); err != nil {
				t.Fatal(err)
			}
		},
		"directory": func(t *testing.T, dir, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"fifo": func(t *testing.T, dir, path string) {
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"mode 0644": func(t *testing.T, dir, path string) {
			seedDB(t, path, 3)
			chmod(t, path, 0o644)
		},
		"mode 0640": func(t *testing.T, dir, path string) {
			seedDB(t, path, 3)
			chmod(t, path, 0o640)
		},
		"mode 0602": func(t *testing.T, dir, path string) {
			seedDB(t, path, 3)
			chmod(t, path, 0o602)
		},
		"mode 0666": func(t *testing.T, dir, path string) {
			seedDB(t, path, 3)
			chmod(t, path, 0o666)
		},
		"-wal mode 0666": func(t *testing.T, dir, path string) {
			seedDB(t, path, 3)
			writeModed(t, path+"-wal", []byte("wal"), 0o666)
		},
		"-wal mode 0640": func(t *testing.T, dir, path string) {
			seedDB(t, path, 3)
			writeModed(t, path+"-wal", []byte("wal"), 0o640)
		},
		"-journal mode 0666": func(t *testing.T, dir, path string) {
			seedDB(t, path, 3)
			writeModed(t, path+"-journal", []byte("journal"), 0o666)
		},
		"-wal symlink": func(t *testing.T, dir, path string) {
			seedDB(t, path, 3)
			if err := os.Symlink(filepath.Join(dir, "elsewhere"), path+"-wal"); err != nil {
				t.Fatal(err)
			}
		},
		"-journal directory": func(t *testing.T, dir, path string) {
			seedDB(t, path, 3)
			if err := os.Mkdir(path+"-journal", 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"-wal beside a missing database": func(t *testing.T, dir, path string) {
			writeModed(t, path+"-wal", []byte("wal"), 0o666)
		},
	}
	for name, prepare := range setup {
		t.Run(name, func(t *testing.T) {
			dir := tempDir(t)
			path := filepath.Join(dir, "state.db")
			prepare(t, dir, path)
			before := snapshotDir(t, dir)
			type result struct {
				s   *Store
				err error
			}
			ch := make(chan result, 1)
			go func() {
				s, err := openErr(path)
				ch <- result{s, err}
			}()
			select {
			case r := <-ch:
				if !isUnsafe(r.err) {
					closeIfOpen(t, r.s)
					t.Fatalf("Open = %v, want ErrUnsafe", r.err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Open blocked")
			}
			assertSnapshot(t, dir, before)
		})
	}
}

func isUnsafe(err error) bool { return err != nil && errors.Is(err, ErrUnsafe) }

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func writeModed(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(filepath.Clean(path), data, mode); err != nil {
		t.Fatal(err)
	}
	chmod(t, path, mode)
}

func TestOpenRefusesFileOwnedByAnotherUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing the owner needs root")
	}
	dir := tempDir(t)
	path := filepath.Join(dir, "state.db")
	seedDB(t, path, 3)
	if err := os.Chown(path, 12345, -1); err != nil {
		t.Fatal(err)
	}
	if s, err := openErr(path); !isUnsafe(err) {
		closeIfOpen(t, s)
		t.Fatalf("Open = %v, want ErrUnsafe", err)
	}
}

func TestOpenRefusesUnsafeAncestors(t *testing.T) {
	sticky := os.FileMode(0o777) | os.ModeSticky
	cases := map[string]func(t *testing.T, root string) string{
		"group-writable parent": func(t *testing.T, root string) string {
			return mkdirMode(t, filepath.Join(root, "p"), 0o770)
		},
		"world-writable parent": func(t *testing.T, root string) string {
			return mkdirMode(t, filepath.Join(root, "p"), 0o777)
		},
		"group-writable grandparent": func(t *testing.T, root string) string {
			mkdirMode(t, filepath.Join(root, "a"), 0o770)
			return mkdirMode(t, filepath.Join(root, "a", "b"), 0o700)
		},
		"sticky world-writable parent owned by the connector user": func(t *testing.T, root string) string {
			return mkdirMode(t, filepath.Join(root, "p"), sticky)
		},
		"symlinked parent": func(t *testing.T, root string) string {
			target := mkdirMode(t, filepath.Join(root, "real"), 0o700)
			link := filepath.Join(root, "link")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			return link
		},
		"symlinked grandparent": func(t *testing.T, root string) string {
			target := mkdirMode(t, filepath.Join(root, "real"), 0o700)
			mkdirMode(t, filepath.Join(target, "sub"), 0o700)
			link := filepath.Join(root, "link")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(link, "sub")
		},
	}
	for name, prepare := range cases {
		t.Run(name, func(t *testing.T) {
			root := tempDir(t)
			parent := prepare(t, root)
			resolved, err := filepath.EvalSymlinks(parent)
			if err != nil {
				t.Fatal(err)
			}
			before := snapshotDir(t, resolved)
			s, err := openErr(filepath.Join(parent, "state.db"))
			if !isUnsafe(err) {
				closeIfOpen(t, s)
				t.Fatalf("Open = %v, want ErrUnsafe", err)
			}
			assertSnapshot(t, resolved, before)
		})
	}
}

func mkdirMode(t *testing.T, path string, mode os.FileMode) string {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	chmod(t, path, mode)
	return path
}

func TestOpenAcceptsRootStickyAncestor(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	found := false
	for dir := filepath.Dir(path); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid == 0 && info.Mode()&os.ModeSticky != 0 && info.Mode().Perm()&0o022 != 0 {
			found = true
		}
	}
	if !found {
		t.Skip("no root-owned sticky world-writable ancestor (run with TMPDIR=/tmp)")
	}
	mustClose(t, newStore(t, path))
}

func TestOpenRefusesHardLinkedDatabase(t *testing.T) {
	dir := tempDir(t)
	path := filepath.Join(dir, "state.db")
	seedDB(t, path, 3)
	other := filepath.Join(dir, "other.db")
	if err := os.Link(path, other); err != nil {
		t.Fatal(err)
	}
	before := snapshotDir(t, dir)
	for _, p := range []string{path, other} {
		if s, err := openErr(p); !isUnsafe(err) {
			closeIfOpen(t, s)
			t.Fatalf("Open(%s) = %v, want ErrUnsafe", p, err)
		}
	}
	assertSnapshot(t, dir, before)
}

func TestOpenRefusesRootStickyParent(t *testing.T) {
	dir := os.TempDir()
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || info.Mode()&os.ModeSticky == 0 || info.Mode().Perm()&0o022 == 0 {
		t.Skipf("%s is not a root-owned sticky world-writable folder", dir)
	}
	path := filepath.Join(dir, fmt.Sprintf("monitorstate-%d-%s.db", os.Getpid(), t.Name()))
	s, err := openErr(path)
	if !isUnsafe(err) {
		closeIfOpen(t, s)
		t.Fatalf("Open = %v, want ErrUnsafe", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Lstat(%s) = %v, want the file not created", path, err)
	}
	if !strings.Contains(err.Error(), "move monitoring.state_db") || strings.Contains(err.Error(), "chmod") {
		t.Errorf("Open = %v, want the advice to move the database, not to chmod a shared folder", err)
	}
}

func TestUnsafeParentAdvice(t *testing.T) {
	cases := []struct {
		name, want string
		mode       fs.FileMode
	}{
		{name: "own folder", mode: 0o770, want: "chmod go-w"},
		{name: "own sticky folder", mode: 0o777 | fs.ModeSticky, want: "move monitoring.state_db"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := tempDir(t)
			if err := os.Chmod(dir, tc.mode); err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(dir)
			if err != nil {
				t.Fatal(err)
			}
			err = checkDirOwner(dir, info, true)
			if !isUnsafe(err) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("checkDirOwner = %v, want ErrUnsafe advising %q", err, tc.want)
			}
		})
	}
}
