//go:build unix

package quarantine

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// pathMoveFixture is a move by name of in/f.bin to out/f.bin.
type pathMoveFixture struct {
	in, out, src string
	m            *pathMove
}

func newPathMove(t *testing.T, content, sha string) pathMoveFixture {
	t.Helper()
	f := pathMoveFixture{in: t.TempDir(), out: t.TempDir()}
	f.src = filepath.Join(f.in, "f.bin")
	writeFile(t, f.src, content, 0o640)
	to := testTarget(t, filepath.Join(f.out, "f.bin"), filepath.Join(f.out, StagingDir))
	f.m = &pathMove{ctx: t.Context(), sha256: sha, src: f.src, from: openTestRoot(t, f.in), oldname: "f.bin", to: to}
	return f
}

func (f pathMoveFixture) run() (string, error) {
	return runPublication(f.m, f.m.to, func(int) (string, bool) { return "", false })
}

// exdevFromSource refuses, as another device would, the links made from the
// source folder; the others are made.
func exdevFromSource(from *os.Root, oldname string, to *os.Root, newname string) error {
	if oldname == "f.bin" {
		return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: syscall.EXDEV}
	}
	return rootLinkOS(from, oldname, to, newname)
}

func TestPathMove_linksThenRemovesTheSource(t *testing.T) {
	f := newPathMove(t, "content", shaHex("content"))
	if _, err := f.run(); err != nil {
		t.Fatal(err)
	}
	if readFile(t, filepath.Join(f.out, "f.bin")) != "content" {
		t.Error("content lost")
	}
	if _, err := os.Lstat(f.src); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("source kept: %v", err)
	}
}

// The source name holds another file once the link is made: the destination
// is not the file that was moved, it is taken back and the other file stays.
func TestPathMove_aSourceReplacedAfterTheLinkTakesTheDestinationBack(t *testing.T) {
	f := newPathMove(t, "content", shaHex("content"))
	stubLink(t, func(from *os.Root, oldname string, to *os.Root, newname string) error {
		if err := rootLinkOS(from, oldname, to, newname); err != nil {
			return err
		}
		if err := os.Remove(f.src); err != nil {
			t.Error(err)
		}
		writeFile(t, f.src, "other", 0o640)
		return nil
	})
	if _, err := f.run(); !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("error = %v, want ErrSourceChanged", err)
	}
	if _, err := os.Lstat(filepath.Join(f.out, "f.bin")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("destination kept: %v", err)
	}
	if readFile(t, f.src) != "other" {
		t.Error("the file now at the source name was removed")
	}
}

// The folder of the source is swapped for a link to a folder holding a file of
// the same name: the removal acts in the folder that was opened.
func TestPathMove_aSourceFolderSwappedNeverRemovesAFileOfTheSameNameElsewhere(t *testing.T) {
	f := newPathMove(t, "content", shaHex("content"))
	elsewhere := t.TempDir()
	victim := filepath.Join(elsewhere, "f.bin")
	writeFile(t, victim, "victim", 0o640)
	stubLink(t, func(from *os.Root, oldname string, to *os.Root, newname string) error {
		if err := rootLinkOS(from, oldname, to, newname); err != nil {
			return err
		}
		if err := os.Rename(f.in, f.in+".real"); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(elsewhere, f.in); err != nil {
			t.Error(err)
		}
		return nil
	})
	if _, err := f.run(); err != nil {
		t.Fatal(err)
	}
	if readFile(t, victim) != "victim" {
		t.Error("a file of the same name outside the source folder was touched")
	}
	if _, err := os.Lstat(filepath.Join(f.in+".real", "f.bin")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the moved source kept its old name: %v", err)
	}
}

func TestPathMove_aCopyAcrossDevicesIsVerified(t *testing.T) {
	tests := []struct {
		name, sha string
		want      error
	}{
		{"same content", shaHex("content"), nil},
		{"rewritten since the analysis", shaHex("other"), ErrContentChanged},
		{"no hash", "", ErrNoExpectedHash},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newPathMove(t, "content", tt.sha)
			stubLink(t, exdevFromSource)
			_, err := f.run()
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
			if tt.want == nil {
				if readFile(t, filepath.Join(f.out, "f.bin")) != "content" {
					t.Error("copy differs")
				}
				if _, err := os.Lstat(f.src); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("source kept: %v", err)
				}
			} else if _, err := os.Lstat(filepath.Join(f.out, "f.bin")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("destination published: %v", err)
			}
			assertEmptyDir(t, filepath.Join(f.out, StagingDir))
		})
	}
}

// The source changes after its copy was made: the copy is taken back and the
// source kept.
func TestPathMove_aSourceChangedAfterTheCopyKeepsTheSource(t *testing.T) {
	f := newPathMove(t, "content", shaHex("content"))
	stubLink(t, func(from *os.Root, oldname string, to *os.Root, newname string) error {
		if oldname == "f.bin" {
			return &os.LinkError{Op: "link", Err: syscall.EXDEV}
		}
		later := time.Now().Add(time.Hour)
		if err := os.Chtimes(f.src, later, later); err != nil {
			t.Error(err)
		}
		return rootLinkOS(from, oldname, to, newname)
	})
	if _, err := f.run(); !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("error = %v, want ErrSourceChanged", err)
	}
	if _, err := os.Lstat(filepath.Join(f.out, "f.bin")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("copy kept: %v", err)
	}
	if readFile(t, f.src) != "content" {
		t.Error("source lost")
	}
}
