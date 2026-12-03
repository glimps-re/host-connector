//go:build unix

package handler

import (
	"testing"

	"github.com/glimps-re/host-connector/internal/pathutil"
	"github.com/glimps-re/host-connector/internal/pathutil/trustedtest"
)

// rootTempDir is a test folder under which a watched path two levels down
// passes pathutil.CheckRootAncestors whatever the umask or TMPDIR.
func rootTempDir(t *testing.T) string {
	t.Helper()
	return trustedtest.Base(t, pathutil.CheckRootAncestors)
}
