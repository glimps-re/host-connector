//go:build linux

package scanner

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/quarantine"
)

// linkFixture is a move from in to out where a consumer of out, who can write
// there, plants links to outside, a folder the connector must never write.
type linkFixture struct {
	in, out, outside string
	action           *MoveAction
}

func newLinkFixture(t *testing.T, mode MoveMode) linkFixture {
	t.Helper()
	root := t.TempDir()
	f := linkFixture{in: filepath.Join(root, "in"), out: filepath.Join(root, "out"), outside: filepath.Join(root, "outside")}
	for _, d := range []string{f.in, f.out, f.outside} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	if f.action, err = NewMoveActionWithMode(f.out, f.in, mode, 0); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f linkFixture) deposit(t *testing.T, rel, content string) string {
	t.Helper()
	p := filepath.Join(f.in, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (f linkFixture) outsideHolds(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(f.outside)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// dest/sub -> outside, planted before the move: the file is refused for good
// and stays in the input, nothing is created outside.
func TestMoveAction_aLinkInTheDestinationTreeIsNeverFollowed(t *testing.T) {
	cases := []struct {
		name    string
		mode    MoveMode
		content string
		malware bool
	}{
		{"copy", MoveModeCopy, "clean content", false},
		{"rename", MoveModeRename, "clean content", false},
		{"empty file", MoveModeCopy, "", false},
		{"lock report of a detection", MoveModeCopy, "malware", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newLinkFixture(t, tc.mode)
			p := f.deposit(t, filepath.Join("sub", "f.bin"), tc.content)
			if err := os.Symlink(f.outside, filepath.Join(f.out, "sub")); err != nil {
				t.Fatal(err)
			}
			report := &datamodel.Report{}
			err := f.action.Handle(t.Context(), testSource(t, p), datamodel.Result{Malware: tc.malware}, report)
			if !errors.Is(err, errPermanentAction) {
				t.Fatalf("Handle() error = %v, want a permanent failure", err)
			}
			if got := f.outsideHolds(t); len(got) != 0 {
				t.Errorf("the connector wrote through the link: %v", got)
			}
			if _, err := os.Lstat(p); err != nil {
				t.Errorf("the file must stay in the input: %v", err)
			}
			if !tc.malware && report.Error != "the destination folder is a link: not moved" {
				t.Errorf("report error = %q", report.Error)
			}
		})
	}
}

// The destination itself replaced by a link after the connector started.
func TestMoveAction_aDestinationSwappedForALinkIsRefused(t *testing.T) {
	f := newLinkFixture(t, MoveModeCopy)
	p := f.deposit(t, "f.bin", "clean content")
	if err := os.Rename(f.out, f.out+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f.outside, f.out); err != nil {
		t.Fatal(err)
	}
	if err := f.action.Handle(t.Context(), testSource(t, p), datamodel.Result{}, &datamodel.Report{}); err == nil {
		t.Fatal("Handle() succeeded through a link")
	}
	if got := f.outsideHolds(t); len(got) != 0 {
		t.Errorf("the connector wrote through the link: %v", got)
	}
}

// The folder of the destination is swapped for a link while the move runs
// (between two names tried): the file is published in the folder that was
// opened, never outside.
func TestMoveAction_aFolderSwappedDuringTheMoveDoesNotRedirectThePublication(t *testing.T) {
	for _, mode := range []MoveMode{MoveModeCopy, MoveModeRename} {
		t.Run(string(mode), func(t *testing.T) {
			f := newLinkFixture(t, mode)
			p := f.deposit(t, filepath.Join("sub", "f.bin"), "clean content")
			fixed := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
			if err := os.MkdirAll(filepath.Join(f.out, "sub"), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.out, "sub", "f.bin"), []byte("taken"), 0o600); err != nil {
				t.Fatal(err)
			}
			var once sync.Once
			prev := now
			now = func() time.Time {
				once.Do(func() {
					if err := os.Rename(filepath.Join(f.out, "sub"), filepath.Join(f.out, "sub.real")); err != nil {
						t.Error(err)
					}
					if err := os.Symlink(f.outside, filepath.Join(f.out, "sub")); err != nil {
						t.Error(err)
					}
				})
				return fixed
			}
			t.Cleanup(func() { now = prev })

			if err := f.action.Handle(t.Context(), testSource(t, p), datamodel.Result{}, &datamodel.Report{}); err != nil {
				t.Fatalf("Handle() error = %v", err)
			}
			if got := f.outsideHolds(t); len(got) != 0 {
				t.Errorf("the connector wrote through the link: %v", got)
			}
			conflict := filepath.Join(f.out, "sub.real", quarantine.ConflictName("f.bin", fixed, 0))
			if b, err := os.ReadFile(filepath.Clean(conflict)); err != nil || string(b) != "clean content" {
				t.Errorf("published file = %q, %v; want it in the folder that was opened", b, err)
			}
		})
	}
}

// A transit folder a consumer made unsafe (here a link) only stops the moves
// that copy: a rename never opens it.
func TestMoveAction_anUnsafeTransitFolderOnlyStopsTheCopies(t *testing.T) {
	cases := []struct {
		mode    MoveMode
		content string
		moved   bool
	}{
		{MoveModeRename, "clean content", true},
		{MoveModeCopy, "", true},
		{MoveModeCopy, "clean content", false},
	}
	for _, tc := range cases {
		t.Run(string(tc.mode)+"/"+tc.content, func(t *testing.T) {
			f := newLinkFixture(t, tc.mode)
			if err := os.Symlink(f.outside, filepath.Join(f.out, quarantine.StagingDir)); err != nil {
				t.Fatal(err)
			}
			p := f.deposit(t, "f.bin", tc.content)
			err := f.action.Handle(t.Context(), testSource(t, p), datamodel.Result{}, &datamodel.Report{})
			if tc.moved && err != nil {
				t.Fatalf("Handle() error = %v", err)
			}
			if !tc.moved && !errors.Is(err, errPermanentAction) {
				t.Fatalf("Handle() error = %v, want a permanent failure", err)
			}
			if got := f.outsideHolds(t); len(got) != 0 {
				t.Errorf("the connector wrote through the link: %v", got)
			}
		})
	}
}
