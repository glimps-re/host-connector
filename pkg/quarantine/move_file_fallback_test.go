package quarantine

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func crossDeviceRename(t *testing.T) {
	t.Helper()
	previous := renameFile
	t.Cleanup(func() { renameFile = previous })
	renameFile = func(oldpath, newpath string) error {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: errCrossDevice}
	}
}

func TestMoveFile_CrossDeviceFallsBackToCopy(t *testing.T) {
	crossDeviceRename(t)
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MoveFile(src, dst); err != nil {
		t.Fatalf("MoveFile() error = %v", err)
	}
	got, err := os.ReadFile(filepath.Clean(dst))
	if err != nil || string(got) != "content" {
		t.Errorf("destination = %q, %v, want content", got, err)
	}
	if _, err := os.Stat(src); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("source still there: %v", err)
	}
}

func TestMoveFile_CrossDeviceFailureKeepsSourceAndLeavesNoCopy(t *testing.T) {
	failure := errors.New("injected")
	tests := []struct {
		name  string
		setup func(t *testing.T)
	}{
		{"write", func(t *testing.T) {
			previous := copyStream
			t.Cleanup(func() { copyStream = previous })
			copyStream = func(io.Writer, io.Reader) (int64, error) { return 0, failure }
		}},
		{"sync", func(t *testing.T) {
			previous := syncFile
			t.Cleanup(func() { syncFile = previous })
			syncFile = func(*os.File) error { return failure }
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			crossDeviceRename(t)
			tt.setup(t)
			dir := t.TempDir()
			src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
			if err := os.WriteFile(src, []byte("content"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := MoveFile(src, dst); !errors.Is(err, failure) {
				t.Fatalf("MoveFile() error = %v, want %v", err, failure)
			}
			if _, err := os.Stat(src); err != nil {
				t.Errorf("source lost: %v", err)
			}
			if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("partial destination left: %v", err)
			}
		})
	}
}

func TestMoveFile_OtherRenameErrorDoesNotCopy(t *testing.T) {
	previous := renameFile
	t.Cleanup(func() { renameFile = previous })
	renameFile = func(string, string) error { return &os.LinkError{Op: "rename", Err: os.ErrPermission} }
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := MoveFile(src, dst); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("MoveFile() error = %v", err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("destination created: %v", err)
	}
}
