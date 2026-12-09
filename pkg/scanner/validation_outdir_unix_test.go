//go:build unix

package scanner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/glimps-re/host-connector/internal/pathutil/trustedtest"

	"github.com/glimps-re/host-connector/internal/pathutil"
)

// Modes of the folders above an output folder.
const (
	privateMode os.FileMode = 0o700
	openToAll   os.FileMode = 0o777
)

// An output folder a plugin writes into (session exports) is refused when it
// is a link or below a folder another account can write.
func TestValidationContext_refusesAnOutputDirOthersCanRedirect(t *testing.T) {
	vc, err := NewValidationContext(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vc.Close() })
	base := trustedtest.Base(t, pathutil.CheckTrustedAncestors)
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(base, "shared")
	if err := os.Mkdir(shared, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, openToAll); err != nil { //nolint:gosec // G302: the loose mode is the case under test
		t.Fatal(err)
	}
	for _, refused := range []string{link, filepath.Join(link, "exports"), filepath.Join(shared, "exports")} {
		if err := vc.DeclareOutputDir(refused); err == nil {
			t.Errorf("DeclareOutputDir(%q) accepted", refused)
		}
	}
	if err := vc.DeclareOutputDir(filepath.Join(realDir, "exports")); err != nil {
		t.Errorf("DeclareOutputDir(private) error = %v", err)
	}
}
