//go:build unix

package handler

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/glimps-re/host-connector/internal/pathutil"
	"github.com/glimps-re/host-connector/internal/pathutil/trustedtest"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

// groupSharedMode is a setgid share its group writes (/srv/share). A constant:
// gosec flags a literal mode above 0600.
const groupSharedMode = 0o775 | os.ModeSetgid

func TestRootUnderUnsafeAncestorRefused(t *testing.T) {
	base := trustedtest.Base(t, pathutil.CheckRootAncestors)
	share := filepath.Join(base, "share")
	refused := filepath.Join(share, "dept", "in")
	accepted := filepath.Join(share, "in")
	for _, p := range []string{refused, accepted} {
		if err := os.MkdirAll(p, privateMode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(share, groupSharedMode); err != nil { //nolint:gosec // G302: the loose mode is the case under test
		t.Fatal(err)
	}
	if err := checkWatchRoots([]string{accepted}); err != nil {
		t.Fatalf("checkWatchRoots(%q) = %v", accepted, err)
	}
	if err := checkWatchRoots([]string{refused}); !errors.Is(err, pathutil.ErrUnsafeAncestor) {
		t.Fatalf("checkWatchRoots(%q) = %v, want ErrUnsafeAncestor", refused, err)
	}
	m, err := NewMonitor(func(string, scanner.FileIdentity) (bool, error) { return true, nil }, Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := m.Add(accepted); err != nil {
		t.Fatalf("Add(%q) = %v", accepted, err)
	}
	if err := m.Add(refused); !errors.Is(err, pathutil.ErrUnsafeAncestor) {
		t.Fatalf("Add(%q) = %v, want ErrUnsafeAncestor", refused, err)
	}
	if err := m.rewatch(refused); !errors.Is(err, pathutil.ErrUnsafeAncestor) {
		t.Fatalf("rewatch(%q) = %v, want ErrUnsafeAncestor", refused, err)
	}
}
