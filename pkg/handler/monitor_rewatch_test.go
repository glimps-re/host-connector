package handler

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/scanner"
)

const testRootCheck = 20 * time.Millisecond

func captureConsole(t *testing.T) *logCapture {
	t.Helper()
	c := &logCapture{ch: make(chan capturedLog, 64)}
	prev := consoleLogger
	consoleLogger = slog.New(c)
	t.Cleanup(func() { consoleLogger = prev })
	return c
}

func (c *logCapture) count(level slog.Level, prefix string) int {
	n := 0
	for _, r := range c.snapshot() {
		if r.level == level && strings.HasPrefix(r.msg, prefix) {
			n++
		}
	}
	return n
}

func (c *logCapture) waitCount(t *testing.T, level slog.Level, prefix string, n int) {
	t.Helper()
	deadline := time.After(logDeadline)
	for c.count(level, prefix) < n {
		select {
		case <-c.ch:
		case <-deadline:
			t.Fatalf("%d line(s) %q expected within %s; got %+v", n, prefix, logDeadline, c.snapshot())
		}
	}
}

type rewatchFixture struct {
	root    string
	m       *Monitor
	logs    *logCapture
	console *logCapture
	scanned chan string
}

// newRewatchFixture watches an empty root with a short root check and a rescan
// period long enough never to run: only the watch and the walks find files.
func newRewatchFixture(t *testing.T) *rewatchFixture {
	t.Helper()
	f := &rewatchFixture{logs: captureLogs(t), console: captureConsole(t), scanned: make(chan string, 64)}
	recordEvents(t)
	f.root = filepath.Join(t.TempDir(), "watched")
	if err := os.Mkdir(f.root, 0o750); err != nil {
		t.Fatal(err)
	}
	m, err := NewMonitor(func(path string, _ scanner.FileIdentity) (bool, error) {
		select {
		case f.scanned <- filepath.Base(path):
		default:
		}
		return true, nil
	}, defaultRootCfg())
	if err != nil {
		t.Fatal(err)
	}
	m.rootCheck = testRootCheck
	t.Cleanup(func() {
		if e := m.Close(); e != nil {
			t.Errorf("Close() error = %v", e)
		}
	})
	m.Start()
	if err := m.Add(f.root); err != nil {
		t.Fatal(err)
	}
	f.m = m
	return f
}

func (f *rewatchFixture) waitScanned(t *testing.T, name string) {
	t.Helper()
	deadline := time.After(logDeadline)
	for {
		select {
		case got := <-f.scanned:
			if got == name {
				return
			}
		case <-deadline:
			t.Fatalf("%s not handed to the analysis within %s", name, logDeadline)
		}
	}
}

func (f *rewatchFixture) removeRoot(t *testing.T) {
	t.Helper()
	if err := os.RemoveAll(f.root); err != nil {
		t.Fatal(err)
	}
	f.console.waitFor(t, func(r capturedLog) bool {
		return r.level == slog.LevelError && strings.HasPrefix(r.msg, watcherErrorMsg+": "+watchedFolderRemovedPrefix+f.root)
	})
}

func (f *rewatchFixture) waitBack(t *testing.T) {
	t.Helper()
	f.console.waitFor(t, func(r capturedLog) bool {
		return r.level == slog.LevelWarn && r.msg == watchedFolderBackMsg+": "+f.root+" is watched again"
	})
}

func (f *rewatchFixture) lost() bool {
	f.m.lostMu.Lock()
	defer f.m.lostMu.Unlock()
	_, ok := f.m.lost[f.root]
	return ok
}

func TestMonitor_removedRootReachesTheConsole(t *testing.T) {
	f := newRewatchFixture(t)
	f.removeRoot(t)
	if got := f.logs.removedLines(); len(got) != 1 || got[0].err != rootRemovedText+f.root {
		t.Errorf("process log lines = %+v, want one naming %s", got, f.root)
	}
}

func TestMonitor_recreatedRootIsWatchedAgain(t *testing.T) {
	f := newRewatchFixture(t)
	f.removeRoot(t)
	writeTestFile(t, filepath.Join(f.root, "sub", "before.txt"))
	f.waitBack(t)
	f.waitScanned(t, "before.txt")
	writeTestFile(t, filepath.Join(f.root, "sub", "after.txt"))
	f.waitScanned(t, "after.txt")
	if f.lost() {
		t.Error("root still lost after it came back")
	}
	if _, ok := f.m.paths.Load(f.root); !ok {
		t.Error("root dropped from the watched paths")
	}
}

func TestMonitor_rootRemovedAgainAfterItCameBackIsReportedAgain(t *testing.T) {
	f := newRewatchFixture(t)
	removed := watcherErrorMsg + ": " + watchedFolderRemovedPrefix + f.root
	for i := 1; i <= 2; i++ {
		if err := os.RemoveAll(f.root); err != nil {
			t.Fatal(err)
		}
		f.console.waitCount(t, slog.LevelError, removed, i)
		if err := os.Mkdir(f.root, 0o750); err != nil {
			t.Fatal(err)
		}
		f.console.waitCount(t, slog.LevelWarn, watchedFolderBackMsg, i)
	}
	if got := len(f.logs.removedLines()); got != 2 {
		t.Errorf("removal lines = %d, want 2 (one per loss)", got)
	}
}

// A root that never comes back, or comes back as a file or a link, is not
// watched; it is checked again, then watched once it is a folder.
func TestMonitor_rootNotBackIsNotWatched(t *testing.T) {
	tests := map[string]func(t *testing.T, root string){
		"never recreated": func(*testing.T, string) {},
		"recreated as a file": func(t *testing.T, root string) {
			if err := os.WriteFile(root, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"recreated as a link to a folder": func(t *testing.T, root string) {
			if err := os.Symlink(t.TempDir(), root); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, recreate := range tests {
		t.Run(name, func(t *testing.T) {
			f := newRewatchFixture(t)
			f.removeRoot(t)
			recreate(t, f.root)
			f.waitChecks(t, 2)
			if got := f.console.count(slog.LevelWarn, watchedFolderBackMsg); got != 0 {
				t.Errorf("back lines = %d, want 0", got)
			}
			if !f.lost() {
				t.Error("root no longer lost, want it checked again")
			}
			if got := len(f.logs.removedLines()); got != 1 {
				t.Errorf("removal lines = %d, want 1", got)
			}
			if err := os.RemoveAll(f.root); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(f.root, 0o750); err != nil {
				t.Fatal(err)
			}
			f.waitBack(t)
		})
	}
}

// waitChecks waits for n checks of the lost roots after the call.
func (f *rewatchFixture) waitChecks(t *testing.T, n uint64) {
	t.Helper()
	want := f.m.rootChecks.Load() + n
	deadline := time.Now().Add(logDeadline)
	for f.m.rootChecks.Load() < want {
		if time.Now().After(deadline) {
			t.Fatalf("lost roots checked %d times, want %d", f.m.rootChecks.Load(), want)
		}
		time.Sleep(testRootCheck / 4)
	}
}

func TestMonitor_renamedRootIsWatchedAgain(t *testing.T) {
	f := newRewatchFixture(t)
	writeTestFile(t, filepath.Join(f.root, "sub", "x.txt"))
	f.waitScanned(t, "x.txt")
	old := f.root + ".old"
	if err := os.Rename(f.root, old); err != nil {
		t.Fatal(err)
	}
	f.console.waitCount(t, slog.LevelError, watcherErrorMsg+": "+watchedFolderRemovedPrefix+f.root, 1)
	f.waitChecks(t, 1)
	writeTestFile(t, filepath.Join(old, "sub", "moved.txt"))
	if err := os.Mkdir(f.root, 0o750); err != nil {
		t.Fatal(err)
	}
	f.waitBack(t)
	writeTestFile(t, filepath.Join(f.root, "after.txt"))
	f.waitScanned(t, "after.txt")
	for len(f.scanned) > 0 {
		if got := <-f.scanned; got == "moved.txt" {
			t.Error("a file of the renamed folder was handed to the analysis")
		}
	}
}

// A root swapped for a link after its walk was queued is not walked: the walk
// would track files out of the tree.
func TestMonitor_eventWalkRefusesALinkRoot(t *testing.T) {
	f := newRewatchFixture(t)
	target := t.TempDir()
	writeTestFile(t, filepath.Join(target, "outside.txt"))
	link := filepath.Join(f.root, "swapped")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, _, files := f.m.walkRoot(link, 0, false); files != 0 {
		t.Errorf("files walked = %d, want 0 through a link root", files)
	}
	if _, ok := f.m.table.Get(filepath.Join(link, "outside.txt")); ok {
		t.Error("a file behind the link is tracked")
	}
}

func TestMonitor_watchRootRefusesALink(t *testing.T) {
	f := newRewatchFixture(t)
	link := filepath.Join(filepath.Dir(f.root), "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if err := f.m.watchRoot(link); err == nil {
		t.Error("watchRoot(link) error = nil, want a refusal")
	}
}

// A root back with a folder it cannot watch is warned once per loss, then
// watched once the folder can be read.
func TestMonitor_rootBackButUnwatchableIsWarnedOnce(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a folder of mode 000")
	}
	f := newRewatchFixture(t)
	f.removeRoot(t)
	locked := filepath.Join(f.root, "locked")
	if err := os.MkdirAll(filepath.Join(locked, "inner"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(locked, ownerRWX); err != nil { //nolint:gosec // G302: restores owner access so t.TempDir can clean it
			t.Error(err)
		}
	})
	const unwatchable = "watched folder is back but cannot be watched: "
	f.console.waitCount(t, slog.LevelWarn, unwatchable, 1)
	f.waitChecks(t, 2)
	if got := f.console.count(slog.LevelWarn, unwatchable); got != 1 {
		t.Errorf("unwatchable lines = %d, want 1 per loss", got)
	}
	if err := os.Chmod(locked, ownerRWX); err != nil { //nolint:gosec // G302: a folder needs its execute bit to be used
		t.Fatal(err)
	}
	f.waitBack(t)
}

func TestMonitor_recoverRootsKeepsOnlyTheMissing(t *testing.T) {
	f := newRewatchFixture(t)
	gone := filepath.Join(filepath.Dir(f.root), "gone")
	f.m.paths.Store(gone, struct{}{})
	f.m.lostMu.Lock()
	f.m.lost[gone] = false
	f.m.lost[f.root] = false
	f.m.lostMu.Unlock()
	if left := f.m.recoverRoots(); left != 1 {
		t.Errorf("recoverRoots() = %d, want 1", left)
	}
	if f.lost() {
		t.Error("existing root still lost")
	}
}

func TestMonitor_watcherErrorsReachTheConsoleBounded(t *testing.T) {
	f := newRewatchFixture(t)
	for i := range 5 {
		select {
		case f.m.watcher.Errors <- fmt.Errorf("overflow %d", i):
		case <-time.After(logDeadline):
			t.Fatal("dispatchEvents does not read the watcher errors")
		}
	}
	f.m.flushDispatch(t, f.logs)
	if got := f.logs.count(slog.LevelError, watcherErrorMsg); got != 6 {
		t.Errorf("process log lines = %d, want 6 (every error and the sentinel)", got)
	}
	if got := f.console.count(slog.LevelError, watcherErrorMsg); got != 1 {
		t.Errorf("console lines = %d, want 1 per minute", got)
	}
	if want := watcherErrorMsg + ": overflow 0"; f.console.snapshot()[0].msg != want {
		t.Errorf("console line = %q, want %q", f.console.snapshot()[0].msg, want)
	}
}

func TestWatcherErrorConsole(t *testing.T) {
	if got, want := watcherErrorConsole("boom", 0), "watcher error: boom"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := watcherErrorConsole("boom", 3); !strings.Contains(got, "3 more watcher error(s)") {
		t.Errorf("got %q, want the muted count", got)
	}
}
