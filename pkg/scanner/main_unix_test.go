//go:build unix

package scanner

import (
	"os"
	"testing"

	"github.com/glimps-re/host-connector/internal/pathutil"
	"github.com/glimps-re/host-connector/internal/pathutil/trustedtest"
)

// Tests write below folders of t.TempDir, which pathutil.CheckTrustedAncestors
// refuses when TMPDIR sits below a folder another account can write (D-211).
func TestMain(m *testing.M) {
	os.Exit(trustedtest.Main(m, pathutil.CheckTrustedAncestors))
}
