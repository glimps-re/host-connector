//go:build !unix

package handler

import "testing"

// rootTempDir is t.TempDir(): outside unix only links and junctions are
// checked above a watched path.
func rootTempDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}
