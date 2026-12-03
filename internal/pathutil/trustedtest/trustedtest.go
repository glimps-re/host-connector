//go:build unix

// Package trustedtest gives tests a folder whose ancestors no other account
// can change, as pathutil.CheckTrustedAncestors requires, whatever the umask
// or TMPDIR of the machine.
package trustedtest

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// privateMode is the mode of the folder given: only its owner can write it.
const privateMode os.FileMode = 0o700

// Base returns an empty folder, mode 0700, removed at the end of the test, such
// that check(<folder>/probe) passes. It is made under the test temporary folder
// when its ancestors pass check, otherwise under /tmp (a root folder with the
// sticky bit). The test is skipped, with the reason, only when neither does.
func Base(t testing.TB, check func(path string) error) string {
	t.Helper()
	base := t.TempDir()
	if err := os.Chmod(base, privateMode); err != nil {
		t.Fatal(err)
	}
	first := check(filepath.Join(base, "probe"))
	if first == nil {
		return base
	}
	dir := filepath.Join(string(filepath.Separator)+"tmp", fmt.Sprintf("hc-trusted-%d-%d", os.Getpid(), time.Now().UnixNano()))
	if err := os.Mkdir(dir, privateMode); err != nil {
		t.Skipf("no trusted folder: %v; and /tmp: %v", first, err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	if err := os.Chmod(dir, privateMode); err != nil {
		t.Fatal(err)
	}
	if err := check(filepath.Join(dir, "probe")); err != nil {
		t.Skipf("no trusted folder: %v; and /tmp: %v", first, err)
	}
	return dir
}
