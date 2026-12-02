//go:build unix

package scanner

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/internal/safepath"
)

// newRootLinkFixture gives a monitored root holding x, swapped for a link to
// out, which holds its own x; want is the identity of out/x.
func newRootLinkFixture(t *testing.T, follow bool) (c *Connector, root, outFile string, want FileIdentity) {
	t.Helper()
	root = filepath.Join(t.TempDir(), "in")
	out := t.TempDir()
	if err := os.Mkdir(root, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(root, "x"), filepath.Join(out, "x")} {
		if err := os.WriteFile(p, []byte("content of "+p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := NewConnector(Config{WorkDir: t.TempDir(), Roots: []string{root}, FollowSymlinks: follow}, nil, cleanSubmitter())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(t.Context()) })
	swapDirForLink(t, root, out)
	outFile = filepath.Join(out, "x")
	info, err := os.Stat(outFile)
	if err != nil {
		t.Fatal(err)
	}
	return c, root, outFile, IdentityOf(info)
}

func TestPrepareFile_refusesAMonitoredRootSwappedForALink(t *testing.T) {
	for _, follow := range []bool{false, true} {
		t.Run(map[bool]string{false: "no follow", true: "follow_symlinks"}[follow], func(t *testing.T) {
			c, root, outFile, want := newRootLinkFixture(t, follow)
			buf := captureLogs(t)
			run := &ongoing{}
			file, skip := c.prepareFile(filepath.Join(root, "x"), want, run)
			if !skip {
				closeInput(file.input)
				t.Fatal("prepareFile() read a file through a monitored root swapped for a link")
			}
			if run.kind == OutcomeFinal {
				t.Error("a file refused during a root swap is final: it must be retried")
			}
			if !strings.Contains(buf.String(), `"level":"WARN"`) || !strings.Contains(buf.String(), "refused") {
				t.Errorf("no refusal warning: %s", buf.String())
			}
			if _, err := os.Stat(outFile); err != nil {
				t.Errorf("the file out of the tree is gone: %v", err)
			}
		})
	}
}

func TestSourceOpenPath_refusesAMonitoredRootSwappedForALink(t *testing.T) {
	_, root, _, want := newRootLinkFixture(t, true)
	src := Source{Path: filepath.Join(root, "x"), Root: root, Identity: want}
	f, err := src.openPath()
	if err == nil {
		closeFileQuietly(t, f)
		t.Fatal("openPath() reopened a file through a monitored root swapped for a link")
	}
	if !errors.Is(err, safepath.ErrRootLink) {
		t.Errorf("openPath() error = %v, want ErrRootLink", err)
	}
	src.followRoot = true
	f, err = src.openPath()
	if err != nil {
		t.Fatalf("openPath() error = %v, want a root named by the operator followed", err)
	}
	closeFileQuietly(t, f)
}

func TestPrepareFile_followSymlinksFallbackRefusesARootSwappedBeforeIt(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "in")
	out := t.TempDir()
	for _, dir := range []string{filepath.Join(parent, "target"), filepath.Join(out, "l")} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "f"), []byte("content of "+dir), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(root, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(parent, "target"), filepath.Join(root, "l")); err != nil {
		t.Fatal(err)
	}
	c, err := NewConnector(Config{WorkDir: t.TempDir(), Roots: []string{root}, FollowSymlinks: true}, nil, cleanSubmitter())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(t.Context()) })
	info, err := os.Stat(filepath.Join(out, "l", "f"))
	if err != nil {
		t.Fatal(err)
	}
	prev := beforeFollowOpen
	t.Cleanup(func() { beforeFollowOpen = prev })
	beforeFollowOpen = func() { swapDirForLink(t, root, out) }
	buf := captureLogs(t)
	run := &ongoing{}
	file, skip := c.prepareFile(filepath.Join(root, "l", "f"), IdentityOf(info), run)
	if !skip {
		closeInput(file.input)
		t.Fatal("the follow_symlinks fallback read a file through a monitored root swapped for a link")
	}
	if run.kind == OutcomeFinal || !strings.Contains(buf.String(), "refused") {
		t.Errorf("want a retried refusal with a warning, kind = %v, logs: %s", run.kind, buf.String())
	}
}

func TestSourceOpenPath_viaLinkRefusesAMonitoredRootSwappedForALink(t *testing.T) {
	_, root, _, want := newRootLinkFixture(t, true)
	src := Source{Path: filepath.Join(root, "x"), Root: root, Identity: want, viaLink: true}
	f, err := src.openPath()
	if err == nil {
		closeFileQuietly(t, f)
		t.Fatal("openPath() followed a monitored root swapped for a link")
	}
	if !errors.Is(err, safepath.ErrRootLink) {
		t.Errorf("openPath() error = %v, want ErrRootLink", err)
	}
	src.followRoot = true
	if f, err = src.openPath(); err != nil {
		t.Fatalf("openPath() error = %v, want a root named by the operator followed", err)
	}
	closeFileQuietly(t, f)
}

func TestPrepareFile_operatorScanOfALinkIsStillRead(t *testing.T) {
	target := t.TempDir()
	file := filepath.Join(target, "f")
	if err := os.WriteFile(file, []byte("scanned"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "arg")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, arg := range []string{link, filepath.Join(link, "f")} {
		c, err := NewConnector(Config{WorkDir: t.TempDir()}, nil, cleanSubmitter())
		if err != nil {
			t.Fatal(err)
		}
		c.noteScanRoot(arg)
		got, skip := c.prepareFile(filepath.Join(link, "f"), IdentityOf(info), nil)
		if skip {
			t.Errorf("scan %s: the file below the link named by the operator was skipped", arg)
		} else {
			closeInput(got.input)
		}
		c.Close(t.Context())
	}
}

func closeFileQuietly(t *testing.T, f *os.File) {
	t.Helper()
	if err := f.Close(); err != nil {
		t.Error(err)
	}
}
