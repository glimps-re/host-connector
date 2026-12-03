//go:build !linux

package quarantine

import (
	"context"
	"os"
	"path/filepath"
)

// moveSource moves by name: these systems have no way to publish a descriptor,
// and the file is closed before the action. The window between the check and
// the move is a documented limit on the side of the source; the destination is
// reached through the opened directory of to. A copy made when the file is on
// another device is verified against the SHA256 of the source, which must be
// given.
func moveSource(ctx context.Context, src MoveSource, to Target, next func(attempt int) (string, bool)) (string, error) {
	if err := to.check(); err != nil {
		return "", err
	}
	from, err := os.OpenRoot(filepath.Dir(src.Path))
	if err != nil {
		return "", err
	}
	defer closeQuietly(from, "source directory")
	m := &pathMove{ctx: ctx, sha256: src.SHA256, src: src.Path, from: from, oldname: filepath.Base(src.Path), to: to}
	return runPublication(m, to, next)
}
