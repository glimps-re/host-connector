//go:build unix

package handler

import (
	"os"
	"testing"

	"github.com/glimps-re/host-connector/internal/pathutil"
	"github.com/glimps-re/host-connector/internal/pathutil/trustedtest"
)

// Most tests watch a folder of t.TempDir: refuseLinkRoot refuses it when TMPDIR
// sits below a folder another account can write (D-199).
func TestMain(m *testing.M) {
	os.Exit(trustedtest.Main(m, pathutil.CheckRootAncestors))
}
