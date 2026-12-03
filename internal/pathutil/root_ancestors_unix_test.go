//go:build unix

package pathutil

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/internal/pathutil/trustedtest"
)

func TestCheckRootAncestors(t *testing.T) {
	base := trustedtest.Base(t, CheckRootAncestors)
	mk := func(mode os.FileMode, parts ...string) string {
		p := filepath.Join(append([]string{base}, parts...)...)
		if err := os.MkdirAll(p, privateMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	share := mk(groupWritable|os.ModeSetgid, "share")
	mk(privateMode, "share", "in")
	mk(0o777, "share", "dept")
	mk(privateMode, "share", "dept", "in")
	sticky := mk(openToAll|os.ModeSticky, "sticky")
	mk(privateMode, "sticky", "alice", "in")
	link := filepath.Join(base, "link")
	if err := os.Symlink(share, link); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		path string
		ok   bool
	}{
		{"parent shared by its group", filepath.Join(share, "in"), true},
		{"root itself open to others", filepath.Join(share, "dept"), true},
		{"grandparent writable by its group", filepath.Join(share, "dept", "in"), false},
		{"link that is not a system one above the root", filepath.Join(link, "in"), false},
		{"below a sticky folder that is not root's", filepath.Join(sticky, "alice", "in"), os.Geteuid() == 0},
		{"filesystem root", string(filepath.Separator), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckRootAncestors(tt.path)
			if (err == nil) != tt.ok {
				t.Fatalf("CheckRootAncestors(%q) = %v, want ok %v", tt.path, err, tt.ok)
			}
			if err != nil && !errors.Is(err, ErrUnsafeAncestor) {
				t.Errorf("error = %v, want ErrUnsafeAncestor", err)
			}
		})
	}
}

func TestCheckRootAncestorsStickyParentOwner(t *testing.T) {
	tmp := string(filepath.Separator) + "tmp"
	if fi, err := os.Stat(tmp); err != nil || fi.Mode()&os.ModeSticky == 0 {
		t.Skip("no sticky /tmp")
	}
	// Directly in /tmp, not under t.TempDir: the case is a parent sitting in
	// the sticky /tmp itself.
	own := filepath.Join(tmp, fmt.Sprintf("hc-root-ancestors-%d-%d", os.Getpid(), time.Now().UnixNano()))
	if err := os.Mkdir(own, privateMode); err != nil {
		if errors.Is(err, fs.ErrPermission) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(own); err != nil {
			t.Error(err)
		}
	})
	if err := CheckRootAncestors(own); err != nil {
		t.Fatalf("a folder directly in /tmp: %v", err)
	}
	if err := CheckRootAncestors(filepath.Join(own, "in")); err != nil {
		t.Fatalf("a parent of the connector account in /tmp: %v", err)
	}
	if os.Geteuid() != 0 {
		t.Skip("chown needs root")
	}
	if err := os.Chown(own, foreignUID, foreignUID); err != nil {
		t.Fatal(err)
	}
	err := CheckRootAncestors(filepath.Join(own, "in"))
	if !errors.Is(err, ErrUnsafeAncestor) {
		t.Fatalf("a parent of another account in /tmp = %v, want ErrUnsafeAncestor", err)
	}
	if msg := err.Error(); !strings.Contains(msg, "sticky folder its owner can rename it out of") || strings.Contains(msg, "placed directly") {
		t.Errorf("error %q: want the sticky-parent refusal, without the watched-path fix", msg)
	}
}
