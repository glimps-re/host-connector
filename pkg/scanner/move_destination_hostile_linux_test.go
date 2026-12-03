//go:build linux

package scanner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/quarantine"
)

var hostileModes = []struct {
	name    string
	mode    MoveMode
	content string
	malware bool
}{
	{"copy", MoveModeCopy, "clean content", false},
	{"rename", MoveModeRename, "clean content", false},
	{"empty file", MoveModeCopy, "", false},
	{"lock report", MoveModeCopy, "malware", true},
}

func (f linkFixture) assertNothingOutside(t *testing.T) {
	t.Helper()
	if got := f.outsideHolds(t); len(got) != 0 {
		t.Errorf("the connector wrote through the link: %v", got)
	}
}

func assertExists(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); err != nil {
		t.Errorf("%s must still exist: %v", p, err)
	}
}

// A link (or a file) planted at any depth of a deep destination tree mirrored
// from the source: the file is refused for good, stays in the input, and
// nothing is created where the link points.
func TestMoveAction_aLinkAtAnyDepthOfADeepTreeIsRefused(t *testing.T) {
	const depth = 6
	parts := make([]string, depth, depth+1)
	for i := range parts {
		parts[i] = fmt.Sprintf("d%d", i)
	}
	rel := filepath.Join(append(parts, "f.bin")...)
	for level := 1; level <= depth; level++ {
		for _, plant := range []string{"symlink", "file"} {
			for _, tc := range hostileModes {
				t.Run(fmt.Sprintf("%s/level%d/%s", tc.name, level, plant), func(t *testing.T) {
					f := newLinkFixture(t, tc.mode)
					p := f.deposit(t, rel, tc.content)
					above := filepath.Join(append([]string{f.out}, parts[:level-1]...)...)
					if err := os.MkdirAll(above, 0o750); err != nil {
						t.Fatal(err)
					}
					at := filepath.Join(above, parts[level-1])
					if plant == "symlink" {
						if err := os.Symlink(f.outside, at); err != nil {
							t.Fatal(err)
						}
					} else if err := os.WriteFile(at, []byte("not a folder"), 0o600); err != nil {
						t.Fatal(err)
					}
					report := &datamodel.Report{}
					err := f.action.Handle(t.Context(), testSource(t, p), datamodel.Result{Malware: tc.malware}, report)
					if !errors.Is(err, errPermanentAction) {
						t.Fatalf("Handle() error = %v, want a permanent failure", err)
					}
					f.assertNothingOutside(t)
					assertExists(t, p)
					if plant == "symlink" && !tc.malware && report.Error != "the destination folder is a link: not moved" {
						t.Errorf("report error = %q", report.Error)
					}
				})
			}
		}
	}
}

// The folder of the file is swapped for a link to outside right after it was
// opened, at every depth: the publication goes to the folder that was opened.
func TestMoveAction_aFolderSwappedAfterItWasOpenedDoesNotRedirect(t *testing.T) {
	const depth = 4
	parts := make([]string, depth, depth+1)
	for i := range parts {
		parts[i] = fmt.Sprintf("d%d", i)
	}
	rel := filepath.Join(append(parts, "f.bin")...)
	for level := 1; level <= depth; level++ {
		for _, tc := range hostileModes {
			t.Run(fmt.Sprintf("%s/level%d", tc.name, level), func(t *testing.T) {
				f := newLinkFixture(t, tc.mode)
				p := f.deposit(t, rel, tc.content)
				swapped := filepath.Join(append([]string{f.out}, parts[:level]...)...)
				prev := openDirAt
				t.Cleanup(func() { openDirAt = prev })
				openDirAt = func(parent *os.Root, rel string, create bool, mode os.FileMode) (*os.Root, error) {
					r, err := prev(parent, rel, create, mode)
					if err == nil {
						if e := os.Rename(swapped, swapped+".real"); e != nil {
							t.Error(e)
						}
						if e := os.Symlink(f.outside, swapped); e != nil {
							t.Error(e)
						}
					}
					return r, err
				}
				if err := f.action.Handle(t.Context(), testSource(t, p), datamodel.Result{Malware: tc.malware}, &datamodel.Report{}); err != nil {
					t.Fatalf("Handle() error = %v", err)
				}
				f.assertNothingOutside(t)
				opened := filepath.Join(append(append([]string{f.out}, parts[:level-1]...), parts[level-1]+".real")...)
				opened = filepath.Join(append([]string{opened}, parts[level:]...)...)
				entries, err := os.ReadDir(opened)
				if err != nil || len(entries) != 1 {
					t.Errorf("the folder that was opened holds %v (%v), want the published file", entries, err)
				}
			})
		}
	}
}

// A consumer plants, at the name the file or its lock report will get, a hard
// link or a symbolic link to a file outside: it is never written, a conflict
// name is used.
func TestMoveAction_aNamePlantedAtTheDestinationIsNeverWritten(t *testing.T) {
	fixed := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	prev := now
	now = func() time.Time { return fixed }
	t.Cleanup(func() { now = prev })
	for _, kind := range []string{"hard link", "symlink"} {
		for _, tc := range hostileModes {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				f := newLinkFixture(t, tc.mode)
				victim := filepath.Join(f.outside, "victim")
				if err := os.WriteFile(victim, []byte("victim"), 0o600); err != nil {
					t.Fatal(err)
				}
				p := f.deposit(t, filepath.Join("sub", "f.bin"), tc.content)
				if err := os.Mkdir(filepath.Join(f.out, "sub"), 0o750); err != nil {
					t.Fatal(err)
				}
				name := "f.bin"
				if tc.malware {
					name = quarantine.FitName("", "f.bin", "-lockreport"+fixed.Format("020106_1504")+".json")
				}
				planted := filepath.Join(f.out, "sub", name)
				var err error
				if kind == "hard link" {
					err = os.Link(victim, planted)
				} else {
					err = os.Symlink(victim, planted)
				}
				if err != nil {
					t.Fatal(err)
				}
				report := &datamodel.Report{}
				if err := f.action.Handle(t.Context(), testSource(t, p), datamodel.Result{Malware: tc.malware}, report); err != nil {
					t.Fatalf("Handle() error = %v", err)
				}
				if b, err := os.ReadFile(filepath.Clean(victim)); err != nil || string(b) != "victim" {
					t.Errorf("victim = %q, %v: the connector wrote through the planted name", b, err)
				}
				if got := f.outsideHolds(t); len(got) != 1 {
					t.Errorf("outside holds %v, want only the victim", got)
				}
				conflict := filepath.Join(f.out, "sub", quarantine.ConflictName(name, fixed, 0))
				assertExists(t, conflict)
				if !tc.malware && report.MovedTo != conflict {
					t.Errorf("MovedTo = %q, want %q", report.MovedTo, conflict)
				}
			})
		}
	}
}

// D-182: the missing part of move.destination is created at each move; when a
// consumer deletes it and plants a link in its place, it is refused like any
// link of the tree.
func TestMoveAction_aMissingDestinationRecreatedAsALinkIsRefused(t *testing.T) {
	root := t.TempDir()
	in, outside := filepath.Join(root, "in"), filepath.Join(root, "outside")
	for _, d := range []string{in, outside} {
		if err := os.Mkdir(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	dest := filepath.Join(root, "new", "deeper")
	action, err := NewMoveActionWithMode(dest, in, MoveModeCopy, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := linkFixture{in: in, out: dest, outside: outside, action: action}
	p := f.deposit(t, "a.bin", "clean")
	if err := action.Handle(t.Context(), testSource(t, p), datamodel.Result{}, &datamodel.Report{}); err != nil {
		t.Fatalf("first move: %v", err)
	}
	assertExists(t, filepath.Join(dest, "a.bin"))
	if err := os.RemoveAll(filepath.Join(root, "new")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "new")); err != nil {
		t.Fatal(err)
	}
	p = f.deposit(t, "b.bin", "clean")
	if err := action.Handle(t.Context(), testSource(t, p), datamodel.Result{}, &datamodel.Report{}); !errors.Is(err, errPermanentAction) {
		t.Fatalf("Handle() error = %v, want a permanent failure", err)
	}
	f.assertNothingOutside(t)
	assertExists(t, p)
}

// The transit folder replaced by a consumer with a link to outside: the copy is
// refused for good, nothing is written outside.
func TestMoveAction_aTransitFolderPlantedAsALinkIsRefused(t *testing.T) {
	f := newLinkFixture(t, MoveModeCopy)
	if err := os.Symlink(f.outside, filepath.Join(f.out, quarantine.StagingDir)); err != nil {
		t.Fatal(err)
	}
	p := f.deposit(t, "f.bin", "clean content")
	err := f.action.Handle(t.Context(), testSource(t, p), datamodel.Result{}, &datamodel.Report{})
	if !errors.Is(err, errPermanentAction) || !errors.Is(err, quarantine.ErrStagingUnsafe) {
		t.Fatalf("Handle() error = %v, want a permanent ErrStagingUnsafe", err)
	}
	f.assertNothingOutside(t)
	assertExists(t, p)
}

// Names that are legitimate but hostile to tools (control characters, invalid
// UTF-8, shell metacharacters, 255 bytes) are mirrored as they are, inside the
// destination.
func TestMoveAction_weirdNamesStayInsideTheDestination(t *testing.T) {
	names := []string{
		"-rf \n\t;$(id)`*?[x]",
		"\xff\xfe\x01invalid utf8",
		"...",
		"..hidden",
		strings.Repeat("n", 255),
	}
	for _, mode := range []MoveMode{MoveModeCopy, MoveModeRename} {
		for i, name := range names {
			t.Run(fmt.Sprintf("%s/%d", mode, i), func(t *testing.T) {
				f := newLinkFixture(t, mode)
				rel := filepath.Join(name, name)
				if len(name) == 255 {
					rel = filepath.Join("sub", name)
				}
				p := f.deposit(t, rel, "clean content")
				report := &datamodel.Report{}
				if err := f.action.Handle(t.Context(), testSource(t, p), datamodel.Result{}, report); err != nil {
					t.Fatalf("Handle() error = %v", err)
				}
				if want := filepath.Join(f.out, rel); report.MovedTo != want {
					t.Errorf("MovedTo = %q, want %q", report.MovedTo, want)
				}
				assertExists(t, filepath.Join(f.out, rel))
				f.assertNothingOutside(t)
			})
		}
	}
}

// Many files moved at once into the same new folder, two of them under the same
// name (two sources mirrored into one destination), with a hostile hard link
// already at that name: every file lands, none is overwritten, the victim is
// untouched. Run with -race.
func TestMoveAction_concurrentMovesIntoTheSameFolder(t *testing.T) {
	for _, mode := range []MoveMode{MoveModeCopy, MoveModeRename} {
		t.Run(string(mode), func(t *testing.T) {
			root := t.TempDir()
			out, outside := filepath.Join(root, "out"), filepath.Join(root, "outside")
			for _, d := range []string{out, outside} {
				if err := os.Mkdir(d, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			victim := filepath.Join(outside, "victim")
			if err := os.WriteFile(victim, []byte("victim"), 0o600); err != nil {
				t.Fatal(err)
			}
			const sources, perSource = 3, 8
			type job struct {
				action  *MoveAction
				src     Source
				content string
			}
			jobs := make([]job, 0, sources*perSource)
			for s := range sources {
				in := filepath.Join(root, fmt.Sprintf("in%d", s))
				action, err := NewMoveActionWithMode(out, in, mode, 0)
				if err != nil {
					t.Fatal(err)
				}
				f := linkFixture{in: in, out: out, outside: outside, action: action}
				for i := range perSource {
					name := fmt.Sprintf("f%d.bin", i)
					if i == 0 {
						name = "same.bin"
					}
					content := fmt.Sprintf("source %d file %d", s, i)
					p := f.deposit(t, filepath.Join("sub", name), content)
					jobs = append(jobs, job{action, testSource(t, p), content})
				}
			}
			reports := make([]*datamodel.Report, len(jobs))
			errs := make([]error, len(jobs))
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i, j := range jobs {
				reports[i] = &datamodel.Report{}
				wg.Go(func() {
					<-start
					errs[i] = j.action.Handle(t.Context(), j.src, datamodel.Result{}, reports[i])
				})
			}
			// The hostile name is planted while the folder may be created.
			sub := filepath.Join(out, "sub")
			close(start)
			for range 1000 {
				if err := os.Link(victim, filepath.Join(sub, "same.bin")); err == nil || errors.Is(err, os.ErrExist) {
					break
				} else if !errors.Is(err, syscall.ENOENT) {
					t.Fatal(err)
				}
			}
			wg.Wait()
			seen := map[string]bool{}
			for i, j := range jobs {
				if errs[i] != nil {
					t.Errorf("Handle(%s) error = %v", j.src.Path, errs[i])
					continue
				}
				got := reports[i].MovedTo
				if seen[got] {
					t.Errorf("two files reported at %q", got)
				}
				seen[got] = true
				if b, err := os.ReadFile(filepath.Clean(got)); err != nil || string(b) != j.content {
					t.Errorf("%s = %q, %v; want %q", got, b, err, j.content)
				}
			}
			if b, err := os.ReadFile(filepath.Clean(victim)); err != nil || string(b) != "victim" {
				t.Errorf("victim = %q, %v", b, err)
			}
		})
	}
}
