//go:build unix

// Package trustedtest gives tests a folder whose ancestors no other account
// can change, as pathutil.CheckTrustedAncestors requires, whatever the umask
// or TMPDIR of the machine.
package trustedtest

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
	if err := os.Chmod(base, privateMode); err != nil { //nolint:gosec // G302: a folder needs its execute bit to be used
		t.Fatal(err)
	}
	first := check(filepath.Join(base, "probe"))
	if first == nil {
		return base
	}
	dir, err := makeTrustedDir(func(dir string) error { return check(filepath.Join(dir, "probe")) })
	if err != nil {
		t.Skipf("no trusted folder: %v; and /tmp: %v", first, err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return dir
}

// Main runs m with TMPDIR moved to a new folder of mode 0700 under /tmp when
// check refuses a folder made under the current one, so that the folders of
// t.TempDir pass check; it returns the code of m.Run. When /tmp does not pass
// either, it says so on stderr and runs m unchanged.
func Main(m *testing.M, check func(path string) error) int {
	first := checkUnder(os.TempDir(), check)
	if first == nil {
		return m.Run()
	}
	dir, err := makeTrustedDir(func(dir string) error { return checkUnder(dir, check) })
	if err != nil {
		fmt.Fprintf(os.Stderr, "trustedtest: TMPDIR kept: %v; and /tmp: %v\n", first, err)
		return m.Run()
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			fmt.Fprintf(os.Stderr, "trustedtest: %v\n", err)
		}
	}()
	if err := os.Setenv("TMPDIR", dir); err != nil {
		fmt.Fprintf(os.Stderr, "trustedtest: TMPDIR kept: %v\n", err)
	}
	return m.Run()
}

// makeTrustedDir makes a new folder of mode 0700 under /tmp, a root folder
// with the sticky bit, after sweeping the stale ones, and removes it again
// when verify refuses it.
func makeTrustedDir(verify func(dir string) error) (string, error) {
	tmp := string(filepath.Separator) + "tmp"
	sweepStale(tmp)
	dir, err := os.MkdirTemp(tmp, trustedPrefix)
	if err != nil {
		return "", err
	}
	if err := verify(dir); err != nil {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			fmt.Fprintf(os.Stderr, "trustedtest: %v\n", rmErr)
		}
		return "", err
	}
	return dir, nil
}

// trustedPrefix names the folders Base and Main make under /tmp.
const trustedPrefix = "hc-trusted-"

// staleAge is the age past which a folder of Base or Main is taken as left by a test
// process killed before its cleanup (-timeout, SIGKILL): /tmp may be a small
// tmpfs.
const staleAge = time.Hour

// sweepStale removes the folders of Base and Main older than staleAge that belong to
// the current account; those of other accounts are left alone.
func sweepStale(tmp string) {
	entries, err := os.ReadDir(tmp)
	if err != nil {
		fmt.Fprintf(os.Stderr, "trustedtest: %v\n", err)
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), trustedPrefix) {
			continue
		}
		fi, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "trustedtest: %v\n", err)
			continue
		}
		if time.Since(fi.ModTime()) < staleAge {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
			continue
		}
		if err := os.RemoveAll(filepath.Join(tmp, e.Name())); err != nil {
			fmt.Fprintf(os.Stderr, "trustedtest: %v\n", err)
		}
	}
}

// checkUnder applies check to a path below a new folder of tmp, as t.TempDir
// makes them.
func checkUnder(tmp string, check func(path string) error) error {
	probe, err := os.MkdirTemp(tmp, "hc-probe-")
	if err != nil {
		return err
	}
	defer func() {
		if err := os.Remove(probe); err != nil {
			fmt.Fprintf(os.Stderr, "trustedtest: %v\n", err)
		}
	}()
	return check(filepath.Join(probe, "root"))
}
