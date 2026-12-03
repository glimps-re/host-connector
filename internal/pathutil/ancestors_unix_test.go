//go:build unix

package pathutil

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/glimps-re/host-connector/internal/pathutil/trustedtest"
)

// privateMode is the mode of a folder only its owner can write.
const privateMode os.FileMode = 0o700

func TestCheckTrustedAncestors(t *testing.T) {
	base := trustedtest.Base(t, CheckTrustedAncestors)
	mk := func(name string, mode os.FileMode) string {
		p := filepath.Join(base, name)
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	private := mk("private", 0o750)
	shared := mk("shared", 0o770)
	open := mk("open", 0o777)
	sticky := mk("sticky", 0o777|os.ModeSticky)
	link := filepath.Join(base, "link")
	if err := os.Symlink(private, link); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		path string
		ok   bool
	}{
		{"existing private folder", private, true},
		{"the folder itself may be open to its consumers", open, true},
		{"missing folders below a private one", filepath.Join(private, "a", "b"), true},
		{"the folder is a link", link, false},
		{"below a link that is not a system one", filepath.Join(link, "dest"), false},
		{"below a folder its group can write", filepath.Join(shared, "dest"), false},
		{"below a folder others can write", filepath.Join(open, "dest"), false},
		{"below a sticky folder that is not root's", filepath.Join(sticky, "dest"), os.Geteuid() == 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckTrustedAncestors(tt.path)
			if (err == nil) != tt.ok {
				t.Fatalf("CheckTrustedAncestors(%q) = %v, want ok %v", tt.path, err, tt.ok)
			}
			if err != nil && !errors.Is(err, ErrUnsafeAncestor) {
				t.Errorf("error = %v, want ErrUnsafeAncestor", err)
			}
		})
	}
}

func TestResolveExisting(t *testing.T) {
	base := t.TempDir()
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		path, anchor, rest string
	}{
		{base, base, "."},
		{filepath.Join(base, "a", "b"), base, filepath.Join("a", "b")},
		{filepath.Join(file, "x"), file, "x"},
	}
	for _, tt := range tests {
		anchor, rest, err := ResolveExisting(tt.path, TrustedLink)
		if err != nil || anchor != tt.anchor || rest != tt.rest {
			t.Errorf("ResolveExisting(%q) = %q, %q, %v; want %q, %q", tt.path, anchor, rest, err, tt.anchor, tt.rest)
		}
	}
}
