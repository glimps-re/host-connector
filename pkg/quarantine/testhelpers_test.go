package quarantine

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

const testRestoreID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func newE2EHandler(t *testing.T, format Format) (*QuarantineHandler, string) {
	t.Helper()
	dir := t.TempDir()
	q, err := NewQuarantineHandler(t.Context(), Config{Location: dir, LockPassword: "infected", Format: format})
	if err != nil {
		t.Fatalf("NewQuarantineHandler() error = %v", err)
	}
	t.Cleanup(func() {
		if err := q.Close(); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	return q, dir
}

func writeSample(t *testing.T, name string, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// openTestRoot opens dir, closed at the end of the test.
func openTestRoot(t testing.TB, dir string) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

// testTarget is the Target of dst: its folder, and as transit directory staging
// (a StagingDir opened by OpenStaging from its parent), or none when staging is
// empty. Everything is closed at the end of the test.
func testTarget(t testing.TB, dst, staging string) Target {
	t.Helper()
	to := Target{Dir: openTestRoot(t, filepath.Dir(dst)), Name: filepath.Base(dst), Path: dst}
	if staging != "" {
		if filepath.Base(staging) != StagingDir {
			t.Fatalf("transit directory %q is not a %s", staging, StagingDir)
		}
		s, err := OpenStaging(openTestRoot(t, filepath.Dir(staging)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		to.Staging = s
	}
	return to
}
