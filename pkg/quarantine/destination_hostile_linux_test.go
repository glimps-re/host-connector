//go:build linux

package quarantine

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// hostileDest is a destination folder where a consumer, who can write there,
// planted names pointing to victim, a file outside the destination the
// connector must never write, truncate nor remove.
type hostileDest struct {
	out, staging, outside, victim string
}

const victimContent = "victim content"

// groupReadable is the mode of a folder its group can list.
const groupReadable os.FileMode = 0o750

func newHostileDest(t *testing.T) hostileDest {
	t.Helper()
	root := t.TempDir()
	h := hostileDest{out: filepath.Join(root, "out"), outside: filepath.Join(root, "outside")}
	for _, d := range []string{h.out, h.outside} {
		if err := os.Mkdir(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	h.staging = filepath.Join(h.out, StagingDir)
	h.victim = filepath.Join(h.outside, "victim.bin")
	writeFile(t, h.victim, victimContent, 0o600)
	return h
}

func (h hostileDest) dst(name string) string { return filepath.Join(h.out, name) }

// assertVictimIntact checks the outside file kept its content and its number of
// names (links), and that nothing else appeared outside.
func (h hostileDest) assertVictimIntact(t *testing.T, wantLinks uint64) {
	t.Helper()
	if got := readFile(t, h.victim); got != victimContent {
		t.Errorf("victim content = %q, the connector wrote outside the destination", got)
	}
	if got := nlink(t, h.victim); got != wantLinks {
		t.Errorf("victim has %d names, want %d", got, wantLinks)
	}
	if got := treeOf(t, h.outside); len(got) != 1 {
		t.Errorf("outside holds %v, want only the victim", got)
	}
}

func lstat(t *testing.T, path string) fs.FileInfo {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

// The temporary file of a session report is replaced, by whoever can write in
// the folder, with a hard link to a file outside before it is published: the
// outside file is never published under the report name.
func TestPublishResolvingConflicts_aTemporaryFileSwappedForAHardLinkIsRefused(t *testing.T) {
	h := newHostileDest(t)
	tmp := filepath.Join(h.out, reportTmp)
	writeFile(t, tmp, "report", 0o600)
	created := lstat(t, tmp)
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(h.victim, tmp); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishResolvingConflicts(openTestRoot(t, h.out), reportTmp, created, "Report-Session-x.json", testNow, 3); !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("error = %v, want ErrSourceChanged", err)
	}
	h.assertVictimIntact(t, 2)
	if got := treeOf(t, h.out); len(got) != 1 {
		t.Errorf("destination = %v, want only the planted temporary name", got)
	}
}

func nlink(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("no Stat_t")
	}
	return widen(st.Nlink)
}

// mover runs one kind of move of a file holding content to to.
type mover struct {
	name string
	run  func(t *testing.T, content string, to Target, maxConflicts int) (string, error)
}

func moveDescriptor(t *testing.T, content string, to Target, maxConflicts int) (string, error) {
	src := filepath.Join(t.TempDir(), "in.bin")
	writeFile(t, src, content, 0o640)
	return MoveResolvingConflicts(t.Context(), verifiedSource(t, src), to, testNow, maxConflicts)
}

func moveCopy(t *testing.T, content string, to Target, maxConflicts int) (string, error) {
	f := newCopyFixture(t, content, 0o600)
	return MoveVerifiedCopy(t.Context(), f.src, func() error { return os.Remove(f.srcPath) }, to, shaHex(content), testNow, maxConflicts)
}

var hostileMovers = []mover{
	{"descriptor link", moveDescriptor},
	{"descriptor, link refused: staged copy", func(t *testing.T, content string, to Target, maxConflicts int) (string, error) {
		prev := linkFD
		t.Cleanup(func() { linkFD = prev })
		linkFD = func(*os.File, *os.Root, string) error { return syscall.EXDEV }
		return moveDescriptor(t, content, to, maxConflicts)
	}},
	{"verified copy", moveCopy},
	{"verified copy, rename fallback", func(t *testing.T, content string, to Target, maxConflicts int) (string, error) {
		stubLink(t, refuseLinks)
		return moveCopy(t, content, to, maxConflicts)
	}},
	{"verified copy, rename fallback without renameat2", func(t *testing.T, content string, to Target, maxConflicts int) (string, error) {
		stubLink(t, refuseLinks)
		prev := atomicRename
		t.Cleanup(func() { atomicRename = prev })
		atomicRename = func(*os.Root, string, *os.Root, string) (bool, error) { return false, nil }
		return moveCopy(t, content, to, maxConflicts)
	}},
	{"empty file", func(_ *testing.T, _ string, to Target, maxConflicts int) (string, error) {
		return MoveEmpty(nil, "empty", 0o644, to, testNow, maxConflicts)
	}},
	{"session report publication", func(t *testing.T, content string, to Target, maxConflicts int) (string, error) {
		dir := to.Dir.Name()
		writeFile(t, filepath.Join(dir, reportTmp), content, 0o600)
		name, err := PublishResolvingConflicts(to.Dir, reportTmp, lstat(t, filepath.Join(dir, reportTmp)), to.Name, testNow, maxConflicts)
		if err != nil {
			return "", err
		}
		return filepath.Join(dir, name), nil
	}},
}

// reportTmp is the temporary name a session report is written under.
const reportTmp = ".tmp-report"

// target is the Target of name in h.out, name kept as is (not cleaned).
func (h hostileDest) target(t *testing.T, name string) Target {
	t.Helper()
	to := testTarget(t, h.dst("x"), h.staging)
	to.Name, to.Path = name, h.out+string(filepath.Separator)+name
	return to
}

func contentFor(m mover) string {
	if m.name == "empty file" {
		return ""
	}
	return "analyzed content of " + m.name
}

// A consumer plants, at the name the file will get, a hard link to a file
// outside the destination: the move takes a conflict name and never opens,
// truncates, appends to or replaces the planted name.
func TestPublication_aHardLinkPlantedAtTheNameIsNeverWritten(t *testing.T) {
	for _, m := range hostileMovers {
		t.Run(m.name, func(t *testing.T) {
			h := newHostileDest(t)
			dst := h.dst("f.bin")
			if err := os.Link(h.victim, dst); err != nil {
				t.Fatal(err)
			}
			content := contentFor(m)
			got, err := m.run(t, content, h.target(t, "f.bin"), 3)
			if err != nil {
				t.Fatalf("move error = %v", err)
			}
			if want := h.dst(ConflictName("f.bin", testNow(), 0)); got != want {
				t.Errorf("moved to %q, want %q", got, want)
			}
			if readFile(t, got) != content {
				t.Errorf("published content = %q", readFile(t, got))
			}
			h.assertVictimIntact(t, 2)
			if readFile(t, dst) != victimContent {
				t.Error("the planted name was rewritten")
			}
		})
	}
}

// A symbolic link at the name, to the victim or dangling to a name outside: the
// link is a taken name like any other, never followed.
func TestPublication_aSymlinkPlantedAtTheNameIsNeverFollowed(t *testing.T) {
	for _, dangling := range []bool{false, true} {
		for _, m := range hostileMovers {
			t.Run(fmt.Sprintf("%s/dangling=%v", m.name, dangling), func(t *testing.T) {
				h := newHostileDest(t)
				dst := h.dst("f.bin")
				target := h.victim
				if dangling {
					target = filepath.Join(h.outside, "created-through-link")
				}
				if err := os.Symlink(target, dst); err != nil {
					t.Fatal(err)
				}
				if _, err := m.run(t, contentFor(m), h.target(t, "f.bin"), 3); err != nil {
					t.Fatalf("move error = %v", err)
				}
				h.assertVictimIntact(t, 1)
				if fi, err := os.Lstat(dst); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
					t.Errorf("the planted link was replaced: %v", err)
				}
			})
		}
	}
}

// Every name taken by hostile entries: the move fails with ErrDestinationExists
// and leaves nothing behind (no file, no transit copy).
func TestPublication_allNamesTakenLeavesNothingBehind(t *testing.T) {
	for _, m := range hostileMovers {
		if m.name == "session report publication" {
			continue // the caller removes its temporary file
		}
		t.Run(m.name, func(t *testing.T) {
			h := newHostileDest(t)
			dst := h.dst("f.bin")
			if err := os.Link(h.victim, dst); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(h.victim, h.dst(ConflictName("f.bin", testNow(), 0))); err != nil {
				t.Fatal(err)
			}
			_, err := m.run(t, contentFor(m), h.target(t, "f.bin"), 1)
			if !errors.Is(err, ErrDestinationExists) {
				t.Fatalf("error = %v, want ErrDestinationExists", err)
			}
			h.assertVictimIntact(t, 2)
			for _, e := range treeOf(t, h.out) {
				if e != "f.bin" && e != ConflictName("f.bin", testNow(), 0) && e != StagingDir {
					t.Errorf("left behind in the destination: %s", e)
				}
			}
		})
	}
}

// The publication fails after the name was given (the folder cannot be made
// durable) and a consumer replaced the published name meanwhile with a hard
// link to the victim: the rollback removes nothing that is not ours (D-183).
func TestRollback_aNameReplacedByAHardLinkToOutsideIsKept(t *testing.T) {
	for _, m := range hostileMovers {
		if m.name == "descriptor link" {
			continue // a linked descriptor needs no sync: see the removal case below
		}
		t.Run(m.name, func(t *testing.T) {
			h := newHostileDest(t)
			dst := h.dst("f.bin")
			prev := syncDir
			t.Cleanup(func() { syncDir = prev })
			syncDir = func(*os.Root) error {
				if err := os.Remove(dst); err != nil {
					t.Error(err)
				}
				if err := os.Link(h.victim, dst); err != nil {
					t.Error(err)
				}
				return syscall.EIO
			}
			if _, err := m.run(t, contentFor(m), h.target(t, "f.bin"), 0); !errors.Is(err, syscall.EIO) {
				t.Fatalf("error = %v, want the sync failure", err)
			}
			h.assertVictimIntact(t, 2)
			if readFile(t, dst) != victimContent {
				t.Error("the name planted by the consumer was removed or rewritten")
			}
			assertNoTransitLeft(t, h)
		})
	}
}

// The source cannot be removed after a descriptor link: the published name is
// taken back, the pre-existing hostile entries are not touched.
func TestRollback_aFailedRemovalTakesBackOnlyOurName(t *testing.T) {
	h := newHostileDest(t)
	if err := os.Link(h.victim, h.dst("f.bin")); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "in.bin")
	writeFile(t, src, "analyzed", 0o640)
	ms := verifiedSource(t, src)
	ms.Remove = func() error { return syscall.EACCES }
	_, err := MoveResolvingConflicts(t.Context(), ms, testTarget(t, h.dst("f.bin"), h.staging), testNow, 3)
	if !errors.Is(err, ErrSourceNotRemovable) {
		t.Fatalf("error = %v, want ErrSourceNotRemovable", err)
	}
	h.assertVictimIntact(t, 2)
	if got := treeOf(t, h.out); len(got) != 2 {
		t.Errorf("destination = %v, want only the planted name and the transit folder", got)
	}
	if readFile(t, src) != "analyzed" {
		t.Error("the source was lost")
	}
}

func assertNoTransitLeft(t *testing.T, h hostileDest) {
	t.Helper()
	if _, err := os.Stat(h.staging); err == nil {
		assertEmptyDir(t, h.staging)
	}
}

// Names that are not one component are refused before anything is created;
// names the system refuses (NUL, too long) fail without leaving anything; any
// other byte sequence is a legitimate name, published as is.
func TestPublication_hostileNames(t *testing.T) {
	weird := "-x \n\t\xff\xfe;$(id)`'\"*?[]\\é"
	tests := []struct {
		name    string
		target  string
		wantErr error // nil: must succeed with exactly that name
		anyErr  bool
	}{
		{"dot dot", "..", ErrBadTarget, false},
		{"dot", ".", ErrBadTarget, false},
		{"empty", "", ErrBadTarget, false},
		{"separator", "a/b", ErrBadTarget, false},
		{"escape", "../escape", ErrBadTarget, false},
		{"absolute", "/etc/escape", ErrBadTarget, false},
		{"NUL byte", "a\x00b", nil, true},
		{"256 bytes", strings.Repeat("n", 256), nil, true},
		{"weird bytes", weird, nil, false},
		{"255 bytes", strings.Repeat("n", 255), nil, false},
		{"leading dots", "...", nil, false},
	}
	for _, m := range hostileMovers {
		for _, tt := range tests {
			t.Run(m.name+"/"+tt.name, func(t *testing.T) {
				h := newHostileDest(t)
				content := contentFor(m)
				got, err := m.run(t, content, h.target(t, tt.target), 0)
				switch {
				case tt.wantErr != nil:
					if !errors.Is(err, tt.wantErr) {
						t.Fatalf("error = %v, want %v", err, tt.wantErr)
					}
				case tt.anyErr:
					if err == nil {
						t.Fatalf("move succeeded as %q, want a refusal", got)
					}
				default:
					if err != nil {
						t.Fatalf("move error = %v", err)
					}
					if filepath.Base(got) != tt.target || filepath.Dir(got) != h.out {
						t.Errorf("moved to %q, want %q in %q", got, tt.target, h.out)
					}
					if readFile(t, got) != content {
						t.Errorf("content = %q", readFile(t, got))
					}
				}
				h.assertVictimIntact(t, 1)
				if parent := treeOf(t, filepath.Dir(h.out)); !onlyExpected(parent, h) {
					t.Errorf("tree around the destination = %q", parent)
				}
				if err != nil {
					for _, e := range treeOf(t, h.out) {
						if e != StagingDir && e != reportTmp {
							t.Errorf("left behind: %q", e)
						}
					}
				}
			})
		}
	}
}

// onlyExpected reports whether the tree holding out and outside holds nothing
// else than them, their content, and the victim: no file escaped next to them.
func onlyExpected(tree []string, h hostileDest) bool {
	for _, e := range tree {
		top, _, _ := strings.Cut(e, string(filepath.Separator))
		if top != filepath.Base(h.out) && top != filepath.Base(h.outside) {
			return false
		}
	}
	return true
}

// Many moves of the same name into the same folder at once, through every way
// of publishing (descriptor link, verified copy, rename fallback, session
// report): nothing is overwritten, every file gets a name of its own with its
// own content, and the transit folder ends empty. Run with -race.
func TestPublication_concurrentMovesIntoTheSameFolder(t *testing.T) {
	h := newHostileDest(t)
	if err := os.Link(h.victim, h.dst("f.bin")); err != nil {
		t.Fatal(err)
	}
	dir := openTestRoot(t, h.out)
	staging, err := OpenStaging(openTestRoot(t, h.out))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = staging.Close() })
	to := Target{Dir: dir, Staging: staging, Name: "f.bin", Path: h.dst("f.bin")}

	const perKind = 6
	type job struct {
		content string
		run     func() (string, error)
	}
	var jobs []job
	for i := range perKind {
		c := fmt.Sprintf("descriptor %d", i)
		src := filepath.Join(t.TempDir(), "in.bin")
		writeFile(t, src, c, 0o640)
		ms := verifiedSource(t, src)
		jobs = append(jobs, job{c, func() (string, error) {
			return MoveResolvingConflicts(t.Context(), ms, to, testNow, 4*perKind)
		}})

		c2 := fmt.Sprintf("copy %d", i)
		f := newCopyFixture(t, c2, 0o600)
		jobs = append(jobs, job{c2, func() (string, error) {
			return MoveVerifiedCopy(t.Context(), f.src, func() error { return os.Remove(f.srcPath) }, to, shaHex(c2), testNow, 4*perKind)
		}})

		c3 := fmt.Sprintf("report %d", i)
		tmp := fmt.Sprintf(".tmp-%d", i)
		writeFile(t, filepath.Join(h.out, tmp), c3, 0o600)
		created := lstat(t, filepath.Join(h.out, tmp))
		jobs = append(jobs, job{c3, func() (string, error) {
			name, err := PublishResolvingConflicts(dir, tmp, created, "f.bin", testNow, 4*perKind)
			return filepath.Join(h.out, name), err
		}})
	}
	results := make([]string, len(jobs))
	errs := make([]error, len(jobs))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, j := range jobs {
		wg.Go(func() {
			<-start
			results[i], errs[i] = j.run()
		})
	}
	close(start)
	wg.Wait()

	seen := map[string]bool{}
	for i, j := range jobs {
		if errs[i] != nil {
			t.Errorf("job %q error = %v", j.content, errs[i])
			continue
		}
		if seen[results[i]] {
			t.Errorf("two moves reported the same name %q", results[i])
		}
		seen[results[i]] = true
		if got := readFile(t, results[i]); got != j.content {
			t.Errorf("%s holds %q, want %q: a move overwrote another", results[i], got, j.content)
		}
	}
	h.assertVictimIntact(t, 2)
	assertEmptyDir(t, h.staging)
}

// The transit folder must be a private folder of ours: anything else a consumer
// can plant there is refused and nothing is created through it.
func TestOpenStaging_hostileEntries(t *testing.T) {
	tests := []struct {
		name  string
		plant func(t *testing.T, staging, outside string)
	}{
		{"regular file", func(t *testing.T, staging, _ string) { writeFile(t, staging, "x", 0o600) }},
		{"named pipe", func(t *testing.T, staging, _ string) {
			if err := syscall.Mkfifo(staging, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"dangling link", func(t *testing.T, staging, outside string) {
			if err := os.Symlink(filepath.Join(outside, "new"), staging); err != nil {
				t.Fatal(err)
			}
		}},
		{"hard link to an outside file", func(t *testing.T, staging, outside string) {
			v := filepath.Join(outside, "file")
			writeFile(t, v, "x", 0o600)
			if err := os.Link(v, staging); err != nil {
				t.Fatal(err)
			}
		}},
		{"folder readable by the group", func(t *testing.T, staging, _ string) {
			if err := os.Mkdir(staging, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(staging, groupReadable); err != nil { //nolint:gosec // G302: the loose mode is the case under test
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHostileDest(t)
			tt.plant(t, h.staging, h.outside)
			before := treeOf(t, h.outside)
			if s, err := OpenStaging(openTestRoot(t, h.out)); !errors.Is(err, ErrStagingUnsafe) {
				if s != nil {
					_ = s.Close()
				}
				t.Fatalf("error = %v, want ErrStagingUnsafe", err)
			}
			if after := treeOf(t, h.outside); len(after) != len(before) {
				t.Errorf("outside = %v, was %v", after, before)
			}
		})
	}
}
