package handler

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/pkg/quarantine"
	"github.com/glimps-re/host-connector/pkg/scanner"
	"github.com/glimps-re/rfsnotify"
)

// fakeWatcher has only the channels the bridge reads: take must not drop
// watches on it (no removed root), and it must never be closed.
func fakeWatcher() *rfsnotify.RWatcher {
	return &rfsnotify.RWatcher{Events: make(chan fsnotify.Event), Errors: make(chan error)}
}

func newBridged(w *rfsnotify.RWatcher, skip func(string) bool, roots ...string) *watchHandoff {
	h := newWatchHandoff(w, skip)
	for _, r := range roots {
		h.roots[r] = rootID(r)
	}
	go h.bridge()
	return h
}

// rootID is the identity of an existing root, already compared once as
// watchRoot records it; nil for a path that does not exist.
func rootID(root string) os.FileInfo {
	info, err := os.Lstat(root)
	if err != nil {
		return nil
	}
	os.SameFile(info, info)
	return info
}

func realWatcher(t *testing.T, roots ...string) *rfsnotify.RWatcher {
	t.Helper()
	w, err := rfsnotify.NewWatcher()
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}
	for _, r := range roots {
		if err := w.AddRecursive(r); err != nil {
			t.Fatalf("AddRecursive(%s): %v", r, err)
		}
	}
	return w
}

func paths(files []carriedFile) []string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, f.path)
	}
	slices.Sort(out)
	return out
}

func noted(h *watchHandoff, path string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.seen[path]
	return ok
}

func isTracked(m *Monitor, path string) bool {
	m.table.mu.Lock()
	defer m.table.mu.Unlock()
	_, ok := m.table.files[path]
	return ok
}

func isPendingWalk(m *Monitor, dir string) bool {
	m.walkMu.Lock()
	defer m.walkMu.Unlock()
	_, ok := m.walkPending[dir]
	return ok
}

func TestHandoffBridge_notesEachPathOnceAndFilters(t *testing.T) {
	logs := captureAttrs(t)
	gone := filepath.Join(t.TempDir(), "gone")
	if err := os.Mkdir(gone, 0o750); err != nil {
		t.Fatal(err)
	}
	w := realWatcher(t, gone)
	t.Cleanup(func() { closeWatcher(w) })
	skip := func(p string) bool { return strings.Contains(p, "workdir") }
	h := newBridged(w, skip, "/r", gone)
	temp := filepath.Join("/r", quarantine.TempPrefix+"x")
	for _, e := range []fsnotify.Event{
		{Name: gone, Op: fsnotify.Remove},
		{Name: "/r/a", Op: fsnotify.Create},
		{Name: "/r/a", Op: fsnotify.Write},
		{Name: "/r/a", Op: fsnotify.Write},
		{Name: "/r/b", Op: fsnotify.Write},
		{Name: "/r/workdir/c", Op: fsnotify.Create},
		{Name: temp, Op: fsnotify.Create},
		{Name: "/r/d", Op: fsnotify.Chmod},
		{Name: "/r/e", Op: fsnotify.Remove},
		{Name: "/r/f", Op: fsnotify.Rename},
	} {
		w.Events <- e
	}
	tk, files, dropped := h.take(maxCarriedBytes)
	if tk == nil || tk.watcher != w {
		t.Fatalf("take returned %+v, want the handed watcher", tk)
	}
	if got, want := paths(files), []string{"/r/a", "/r/b"}; !slices.Equal(got, want) {
		t.Errorf("files = %v, want %v", got, want)
	}
	for _, f := range files {
		if !f.examine {
			t.Errorf("%s not marked examine", f.path)
		}
	}
	if dropped != 0 {
		t.Errorf("dropped = %d, want 0", dropped)
	}
	if _, ok := tk.roots["/r"]; !ok || len(tk.roots) != 1 {
		t.Errorf("roots = %v, want only /r (%s removed)", tk.roots, gone)
	}
	if got := logs.find(slog.LevelWarn, handoffDroppedMsg); len(got) != 0 {
		t.Errorf("unexpected WARN: %+v", got)
	}
	if again, f2, d2 := h.take(maxCarriedBytes); again != nil || f2 != nil || d2 != 0 {
		t.Errorf("second take = %v %v %d, want nothing", again, f2, d2)
	}
}

func TestHandoffBridge_boundedByMaxCarriedBytes(t *testing.T) {
	logs := captureAttrs(t)
	w := fakeWatcher()
	h := newBridged(w, nil, "/r")
	long := strings.Repeat("x", 4000)
	cost := carriedCost("/r/0000-" + long)
	fit := int(maxCarriedBytes / cost)
	sent := fit + 50
	for i := range sent {
		w.Events <- fsnotify.Event{Name: fmt.Sprintf("/r/%04d-%s", i, long), Op: fsnotify.Create}
	}
	_, files, dropped := h.take(maxCarriedBytes)
	if len(files) != fit || dropped != sent-fit {
		t.Errorf("files=%d dropped=%d, want %d and %d", len(files), dropped, fit, sent-fit)
	}
	warns := logs.find(slog.LevelWarn, handoffDroppedMsg)
	if len(warns) != 1 {
		t.Fatalf("got %d WARN, want 1", len(warns))
	}
	if !warns[0].keys["files"] || !warns[0].keys["max_bytes"] {
		t.Errorf("WARN attributes = %v, want files and max_bytes", warns[0].keys)
	}
}

func TestHandoffBridge_takeWithinRoom(t *testing.T) {
	logs := captureAttrs(t)
	w := fakeWatcher()
	h := newBridged(w, nil, "/r")
	w.Events <- fsnotify.Event{Name: "/r/a", Op: fsnotify.Create}
	w.Events <- fsnotify.Event{Name: "/r/b", Op: fsnotify.Create}
	_, files, dropped := h.take(carriedCost("/r/a"))
	if len(files) != 1 || dropped != 1 {
		t.Errorf("files=%d dropped=%d, want 1 and 1", len(files), dropped)
	}
	if len(logs.find(slog.LevelWarn, handoffDroppedMsg)) != 1 {
		t.Error("want one WARN when the room drops a path")
	}
}

func TestHandoffBridge_removedRootLeavesRoots(t *testing.T) {
	base := t.TempDir()
	parent := filepath.Join(base, "parent")
	child := filepath.Join(parent, "child")
	other := filepath.Join(base, "other")
	for _, d := range []string{child, other} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	w := realWatcher(t, parent, other)
	t.Cleanup(func() { closeWatcher(w) })
	h := newBridged(w, nil, parent, child, other)
	w.Events <- fsnotify.Event{Name: child + string(filepath.Separator), Op: fsnotify.Rename}
	w.Events <- fsnotify.Event{Name: filepath.Join(other, "file"), Op: fsnotify.Remove}
	tk, _, _ := h.take(maxCarriedBytes)
	if _, ok := tk.roots[child]; ok || len(tk.roots) != 2 {
		t.Errorf("roots = %v, want %s and %s", tk.roots, parent, other)
	}
	if id, ok := tk.roots[parent]; !ok || id != nil {
		t.Errorf("parent handed as %v, %v: want it kept without identity", id, ok)
	}
	if tk.roots[other] == nil {
		t.Errorf("%s lost its identity", other)
	}
	if !slices.Equal(h.removed, []string{child}) {
		t.Errorf("removed = %v, want [%s]", h.removed, child)
	}
}

func TestMonitorHandOff_eventAfterHandOffIsTaken(t *testing.T) {
	root := t.TempDir()
	m, err := NewMonitor(accept, Config{Watched: []string{root}, ModDelay: sdk.Duration(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Add(root); err != nil {
		t.Fatal(err)
	}
	m.Start()
	h, err := m.handOff()
	if err != nil || h == nil {
		t.Fatalf("handOff = %v, %v", h, err)
	}
	if again, err := m.handOff(); again != nil || err != nil {
		t.Errorf("second handOff = %v, %v, want nil", again, err)
	}
	if err := m.Close(); err != nil {
		t.Errorf("Close after handOff: %v", err)
	}
	file := filepath.Join(root, "late.txt")
	writeTestFile(t, file)
	waitFor(t, "the bridge to note the file", func() bool { return noted(h, file) })
	tk, files, dropped := h.take(maxCarriedBytes)
	t.Cleanup(tk.close)
	if !slices.Contains(paths(files), file) || dropped != 0 {
		t.Errorf("files = %v dropped = %d, want %s", paths(files), dropped, file)
	}
	if _, ok := tk.roots[root]; !ok {
		t.Errorf("roots = %v, want %s", tk.roots, root)
	}
	if isTracked(m, file) {
		t.Error("the closed monitor tracked a file written after handOff")
	}
}

func TestMonitorHandOff_withoutWatcherIsClose(t *testing.T) {
	m, err := NewMonitor(accept, Config{ModDelay: sdk.Duration(time.Hour), DisableWatcher: true, Period: sdk.Duration(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	m.Start()
	h, err := m.handOff()
	if h != nil || err != nil {
		t.Errorf("handOff = %v, %v, want nil, nil", h, err)
	}
	select {
	case <-m.done:
	default:
		t.Error("monitor not closed")
	}
}

func TestMonitorUnfinished_pendingWalksAreExamined(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "new")
	m, err := NewMonitor(accept, Config{ModDelay: sdk.Duration(time.Hour), Watched: []string{root}, DisableWatcher: true, Period: sdk.Duration(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	m.preScanPath(dir)
	files, dropped := m.unfinished(maxCarriedBytes)
	if len(files) != 1 || files[0].path != dir || !files[0].examine || dropped != 0 {
		t.Errorf("unfinished = %+v, %d, want %s to examine", files, dropped, dir)
	}
	files, dropped = m.unfinished(carriedCost(dir) - 1)
	if len(files) != 0 || dropped != 1 {
		t.Errorf("unfinished without room = %+v, %d, want one dropped", files, dropped)
	}
}

// A close that cuts the walk of a folder must leave that folder, and those
// still queued, to unfinished: their files predate the watches, nothing else
// finds them without pre_scan or period. A walk that ended before the close is
// not walked again.
func TestMonitorWalkQueue_walksCutByCloseAreCarried(t *testing.T) {
	tests := []struct {
		name        string
		dirs, files int
		wantCarried bool
	}{
		// The monitor closes at the first file: the second one is never reached.
		{name: "cut", dirs: 2, files: 2, wantCarried: true},
		// The close comes at the last callback: the walk ends uncut.
		{name: "ended before the close", dirs: 1, files: 1, wantCarried: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			var dirs []string
			for d := range tt.dirs {
				dir := filepath.Join(root, fmt.Sprintf("d%d", d))
				dirs = append(dirs, dir)
				for f := range tt.files {
					writeTestFile(t, filepath.Join(dir, fmt.Sprintf("f%d.bin", f)))
				}
			}
			var m *Monitor
			skip := func(path string) bool {
				if filepath.Ext(path) == ".bin" {
					m.closeOnce.Do(m.markClosed)
				}
				return false
			}
			m, err := NewMonitor(accept, Config{ModDelay: sdk.Duration(time.Hour), Watched: []string{root}, DisableWatcher: true, Period: sdk.Duration(time.Hour), Skip: skip})
			if err != nil {
				t.Fatal(err)
			}
			// Close after markClosed only waits: closeOnce already ran.
			t.Cleanup(func() {
				if err := m.Close(); err != nil {
					t.Errorf("Close: %v", err)
				}
			})
			for _, dir := range dirs {
				m.preScanPath(dir)
			}
			m.walkQueue()

			files, dropped := m.unfinished(maxCarriedBytes)
			if dropped != 0 {
				t.Errorf("unfinished dropped %d, want 0", dropped)
			}
			for _, dir := range dirs {
				carried := slices.ContainsFunc(files, func(f carriedFile) bool { return f.path == dir && f.examine })
				if carried != tt.wantCarried {
					t.Errorf("unfinished = %+v: %s carried to examine = %t, want %t", files, dir, carried, tt.wantCarried)
				}
				if pending := isPendingWalk(m, dir); pending != tt.wantCarried {
					t.Errorf("%s pending walk = %t, want %t", dir, pending, tt.wantCarried)
				}
			}
		})
	}
}

func TestMonitorCarry_examine(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "file.txt")
	dir := filepath.Join(root, "dir")
	writeTestFile(t, file)
	writeTestFile(t, filepath.Join(dir, "inner.txt"))
	missing := filepath.Join(root, "missing.txt")
	outside := filepath.Join(t.TempDir(), "outside.txt")
	writeTestFile(t, outside)
	skipped := filepath.Join(root, "skipped.txt")
	writeTestFile(t, skipped)
	m, err := NewMonitor(accept, Config{
		Watched:        []string{root},
		DisableWatcher: true,
		Period:         sdk.Duration(time.Hour),
		ModDelay:       sdk.Duration(time.Hour),
		Skip:           func(p string) bool { return p == skipped },
	})
	if err != nil {
		t.Fatal(err)
	}
	refused := m.carry([]carriedFile{
		{path: file, examine: true},
		{path: dir, examine: true},
		{path: missing, examine: true},
		{path: outside, examine: true},
		{path: skipped, examine: true},
	})
	if refused != 0 {
		t.Errorf("refused = %d", refused)
	}
	if !isTracked(m, file) {
		t.Error("file not tracked")
	}
	if !isPendingWalk(m, dir) {
		t.Error("folder not queued for a walk")
	}
	for _, p := range []string{missing, outside, skipped, dir} {
		if isTracked(m, p) {
			t.Errorf("%s tracked", p)
		}
	}
	if isPendingWalk(m, missing) || m.table.Len() != 1 {
		t.Errorf("table holds %d files, want 1", m.table.Len())
	}
}

// newHandedMonitor hands a watcher placed on roots to a monitor of watched;
// renamed, when set, is a root renamed while the watcher was bridged.
func newHandedMonitor(t *testing.T, roots, watched []string, renamed string) *Monitor {
	t.Helper()
	w := realWatcher(t, roots...)
	h := newBridged(w, nil, roots...)
	if renamed != "" {
		w.Events <- fsnotify.Event{Name: renamed, Op: fsnotify.Rename}
	}
	tk, _, _ := h.take(maxCarriedBytes)
	m, err := NewMonitor(accept, Config{Watched: watched, ModDelay: sdk.Duration(time.Hour), handoff: tk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	for _, r := range watched {
		if err := m.Add(r); err != nil {
			t.Fatalf("Add(%s): %v", r, err)
		}
	}
	m.Start()
	return m
}

func TestNewMonitorHandoff_keptRootIsNotWalkedAgain(t *testing.T) {
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("permission denied cannot be triggered as root or on windows")
	}
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0o750); err != nil {
		t.Fatal(err)
	}
	w := realWatcher(t, root)
	h := newBridged(w, nil, root)
	tk, _, _ := h.take(maxCarriedBytes)
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(locked, ownerRWX); err != nil { //nolint:gosec // G302: restores owner access so t.TempDir can clean it
			t.Error(err)
		}
	})
	fresh, err := NewMonitor(accept, Config{ModDelay: sdk.Duration(time.Hour), Watched: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := fresh.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	if err := fresh.Add(root); err == nil {
		t.Fatal("AddRecursive succeeded on an unreadable folder: the test proves nothing")
	}
	m, err := NewMonitor(accept, Config{Watched: []string{root}, ModDelay: sdk.Duration(time.Hour), handoff: tk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	if err := m.Add(root); err != nil {
		t.Fatalf("Add of a handed root walked the tree again: %v", err)
	}
	m.Start()
	file := filepath.Join(root, "after.txt")
	writeTestFile(t, file)
	waitFor(t, "an event from the handed watches", func() bool { return isTracked(m, file) })
}

func TestNewMonitorHandoff_removedRoots(t *testing.T) {
	base := privateDir(t)
	parent := filepath.Join(base, "parent")
	child := filepath.Join(parent, "child")
	gone := filepath.Join(base, "gone")
	for _, d := range []string{child, gone} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name          string
		roots, keep   []string
		renamed       string
		silent, heard []string // folders whose new files must not / must reach the new monitor
	}{
		{name: "removed root", roots: []string{parent, gone}, keep: []string{parent}, silent: []string{gone}, heard: []string{parent, child}},
		{name: "kept child of a removed parent", roots: []string{parent, child}, keep: []string{child}, silent: []string{parent}, heard: []string{child}},
		{name: "kept parent of a removed child", roots: []string{parent, child}, keep: []string{parent}, heard: []string{parent, child}},
		{name: "enclosing root of a root renamed while bridged", roots: []string{parent, child}, keep: []string{gone}, renamed: child, silent: []string{parent}, heard: []string{gone}},
		{name: "kept enclosing root of a root renamed while bridged", roots: []string{parent, child}, keep: []string{parent}, renamed: child, heard: []string{parent, child}},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newHandedMonitor(t, tt.roots, tt.keep, tt.renamed)
			name := fmt.Sprintf("f%d.txt", i)
			for _, d := range tt.silent {
				writeTestFile(t, filepath.Join(d, name))
			}
			for _, d := range tt.heard {
				file := filepath.Join(d, name)
				writeTestFile(t, file)
				waitFor(t, file+" tracked", func() bool { return isTracked(m, file) })
			}
			for _, d := range tt.silent {
				if file := filepath.Join(d, name); isTracked(m, file) {
					t.Errorf("%s tracked: the removed root is still watched", file)
				}
			}
		})
	}
}

func TestNewMonitorHandoff_closedWhenUnused(t *testing.T) {
	for _, tt := range []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{name: "watcher disabled", cfg: Config{DisableWatcher: true, Period: sdk.Duration(time.Hour), ModDelay: sdk.Duration(time.Hour)}, ok: true},
		{name: "no period", cfg: Config{DisableWatcher: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := realWatcher(t)
			tt.cfg.handoff = &watchTakeover{watcher: w, roots: map[string]os.FileInfo{}}
			m, err := NewMonitor(accept, tt.cfg)
			if (err == nil) != tt.ok {
				t.Fatalf("NewMonitor error = %v", err)
			}
			if m != nil {
				t.Cleanup(func() {
					if err := m.Close(); err != nil {
						t.Errorf("Close: %v", err)
					}
				})
			}
			if err := w.Add(t.TempDir()); !errors.Is(err, rfsnotify.ErrClosed) {
				t.Errorf("handed watcher still open: Add = %v", err)
			}
		})
	}
}

func TestNewMonitorHandoff_handedRootRefusedWhenItIsALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on windows")
	}
	base := t.TempDir()
	root := filepath.Join(base, "root")
	if err := os.Mkdir(root, 0o750); err != nil {
		t.Fatal(err)
	}
	w := realWatcher(t, root)
	tk, _, _ := newBridged(w, nil, root).take(maxCarriedBytes)
	if err := os.Rename(root, filepath.Join(base, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), root); err != nil {
		t.Fatal(err)
	}
	m, err := NewMonitor(accept, Config{ModDelay: sdk.Duration(time.Hour), Watched: []string{root}, handoff: tk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	if err := m.Add(root); err == nil {
		t.Error("a handed root replaced by a link was accepted")
	}
}

func TestWatchHandoffDrop_closesWatcherWithoutGoroutineLeft(t *testing.T) {
	before := runtime.NumGoroutine()
	root := t.TempDir()
	w := realWatcher(t, root)
	h := newBridged(w, nil, root)
	file := filepath.Join(root, "a.txt")
	writeTestFile(t, file)
	waitFor(t, "the bridge to note the file", func() bool { return noted(h, file) })
	files, dropped := h.drop(maxCarriedBytes)
	if !slices.Contains(paths(files), file) || dropped != 0 {
		t.Errorf("drop = %v, %d", paths(files), dropped)
	}
	if err := w.Add(root); !errors.Is(err, rfsnotify.ErrClosed) {
		t.Errorf("watcher still open: Add = %v", err)
	}
	if f2, d2 := h.drop(maxCarriedBytes); f2 != nil || d2 != 0 {
		t.Errorf("second drop = %v, %d", f2, d2)
	}
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the bridge did not end")
	}
	waitFor(t, "the goroutines to end", func() bool { return runtime.NumGoroutine() <= before })
}

func TestWatchHandoffTake_watcherErrorClosesTheWatcher(t *testing.T) {
	logs := captureAttrs(t)
	root := t.TempDir()
	w := realWatcher(t, root)
	h := newBridged(w, nil, root)
	file := filepath.Join(root, "a.txt")
	writeTestFile(t, file)
	waitFor(t, "the bridge to note the file", func() bool { return noted(h, file) })
	w.Errors <- errors.New("queue overflow")
	tk, files, dropped := h.take(maxCarriedBytes)
	if tk != nil {
		t.Errorf("take = %+v, want no watcher after an error", tk)
	}
	if !slices.Equal(paths(files), []string{file}) || dropped != 0 {
		t.Errorf("files = %v dropped = %d, want [%s] and 0", paths(files), dropped, file)
	}
	select {
	case _, ok := <-w.Events:
		if ok {
			t.Error("Events still open")
		}
	case <-time.After(5 * time.Second):
		t.Error("Events not closed")
	}
	if len(logs.find(slog.LevelError, watcherErrorMsg)) != 1 {
		t.Error("watcher error not logged at Error")
	}
	if got := logs.find(slog.LevelWarn, handoffDroppedMsg); len(got) != 1 {
		t.Errorf("got %d WARN, want 1", len(got))
	}
}

// blockedMonitor starts a monitor of root whose callback holds the first file
// submitted until release is closed, so that its goroutines cannot end.
func blockedMonitor(t *testing.T, roots ...string) (m *Monitor, entered, release chan struct{}) {
	t.Helper()
	entered, release = make(chan struct{}, 1), make(chan struct{})
	cb := func(string, scanner.FileIdentity) (bool, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return true, nil
	}
	m, err := NewMonitor(cb, Config{Watched: roots, ModDelay: sdk.Duration(time.Millisecond)})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range roots {
		if err := m.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	m.Start()
	writeTestFile(t, filepath.Join(roots[0], "first.txt"))
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the callback was not called")
	}
	return m, entered, release
}

func TestMonitorHandOff_bridgeReadsWhileTheMonitorEnds(t *testing.T) {
	captureAttrs(t)
	root := t.TempDir()
	m, _, release := blockedMonitor(t, root)
	released := false
	t.Cleanup(func() {
		if !released {
			close(release)
		}
	})
	w := m.startBridge()
	if w == nil {
		t.Fatal("startBridge returned nil")
	}
	const n = 20
	want := make([]string, 0, n)
	for i := range n {
		file := filepath.Join(root, fmt.Sprintf("late-%02d.txt", i))
		writeTestFile(t, file)
		want = append(want, file)
	}
	waitFor(t, "the bridge to note every file while the callback blocks", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return len(w.seen) == n
	})
	close(release)
	released = true
	m.awaitClosed(w)
	tk, files, dropped := w.take(maxCarriedBytes)
	t.Cleanup(tk.close)
	slices.Sort(want)
	if got := paths(files); !slices.Equal(got, want) || dropped != 0 {
		t.Errorf("files = %v dropped = %d, want %v", got, dropped, want)
	}
}

func TestMonitorHandOff_lostRootIsNotHanded(t *testing.T) {
	captureAttrs(t)
	base := t.TempDir()
	kept, lost := filepath.Join(base, "kept"), filepath.Join(base, "lost")
	for _, d := range []string{kept, lost} {
		if err := os.Mkdir(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	m, err := NewMonitor(accept, Config{ModDelay: sdk.Duration(time.Hour), Watched: []string{kept, lost}})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{kept, lost} {
		if err := m.Add(d); err != nil {
			t.Fatal(err)
		}
	}
	m.Start()
	if err := os.Rename(lost, lost+".old"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "dispatchEvents to see the root removed", func() bool {
		m.lostMu.Lock()
		defer m.lostMu.Unlock()
		_, ok := m.lost[lost]
		return ok
	})
	h, err := m.handOff()
	if err != nil {
		t.Fatal(err)
	}
	tk, _, _ := h.take(maxCarriedBytes)
	t.Cleanup(tk.close)
	if _, ok := tk.roots[lost]; ok || len(tk.roots) != 1 {
		t.Errorf("roots = %v, want only %s", tk.roots, kept)
	}
	if !os.SameFile(tk.roots[kept], rootID(kept)) {
		t.Errorf("identity of %s not handed", kept)
	}
}

func TestNewMonitorHandoff_replacedRootIsWatchedAfresh(t *testing.T) {
	captureAttrs(t)
	base := t.TempDir()
	root := filepath.Join(base, "root")
	old := root + ".old"
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	stale := rootID(root)
	w := realWatcher(t, root)
	// No root in the bridge: the rename is read and lost, as on Windows where
	// renaming the root itself gives no event.
	h := newBridged(w, nil)
	if err := os.Rename(root, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0o750); err != nil {
		t.Fatal(err)
	}
	// The watch of sub keeps its old name, and events come in order.
	marker := filepath.Join(root, "sub", "marker.txt")
	writeTestFile(t, filepath.Join(old, "sub", "marker.txt"))
	waitFor(t, "the bridge to read past the rename", func() bool { return noted(h, marker) })
	tk, _, _ := h.take(maxCarriedBytes)
	tk.roots[root] = stale
	m, err := NewMonitor(accept, Config{Watched: []string{root}, ModDelay: sdk.Duration(time.Hour), handoff: tk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	if err := m.Add(root); err != nil {
		t.Fatal(err)
	}
	m.Start()
	ghost := filepath.Join(old, "ghost.txt")
	writeTestFile(t, ghost)
	file := filepath.Join(root, "new.txt")
	writeTestFile(t, file)
	waitFor(t, "a file of the new root tracked", func() bool { return isTracked(m, file) })
	for _, p := range []string{ghost, filepath.Join(root, "ghost.txt")} {
		if isTracked(m, p) {
			t.Errorf("%s tracked: the watches of the moved folder were kept", p)
		}
	}
	m.lostMu.Lock()
	id := m.rootIDs[root]
	m.lostMu.Unlock()
	if !os.SameFile(id, rootID(root)) || os.SameFile(id, stale) {
		t.Error("the identity of the new root is not recorded")
	}
}

func TestNewMonitorHandoff_rootWithoutIdentityIsWalkedAgain(t *testing.T) {
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("permission denied cannot be triggered as root or on windows")
	}
	captureAttrs(t)
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0o750); err != nil {
		t.Fatal(err)
	}
	w := realWatcher(t, root)
	tk, _, _ := newBridged(w, nil, root).take(maxCarriedBytes)
	tk.roots[root] = nil
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(locked, ownerRWX); err != nil { //nolint:gosec // G302: restores owner access so t.TempDir can clean it
			t.Error(err)
		}
	})
	m, err := NewMonitor(accept, Config{Watched: []string{root}, ModDelay: sdk.Duration(time.Hour), handoff: tk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	if err := m.Add(root); err == nil {
		t.Error("Add of a root without identity did not walk the tree again")
	}
}

func TestMonitorHandOff_watcherErrorWhileClosingIsNotTrusted(t *testing.T) {
	captureAttrs(t)
	root := t.TempDir()
	m, _, release := blockedMonitor(t, root)
	w := m.startBridge()
	m.watcher.Errors <- errors.New("queue overflow")
	close(release)
	m.awaitClosed(w)
	tk, _, _ := w.take(maxCarriedBytes)
	if tk != nil {
		tk.close()
		t.Error("a watcher with an error while closing was handed")
	}
}

func TestMonitorDispatchEvents_errorOnceClosedIsRecorded(t *testing.T) {
	captureAttrs(t)
	m, err := NewMonitor(accept, Config{DisableWatcher: true, Period: sdk.Duration(time.Hour), ModDelay: sdk.Duration(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 1)
	m.watcher = &rfsnotify.RWatcher{Events: make(chan fsnotify.Event), Errors: errs}
	close(m.done)
	// done and Errors are both ready: select picks one at random.
	for i := 0; i < 1000 && !m.closingErr.Load(); i++ {
		select {
		case errs <- errors.New("queue overflow"):
		default:
		}
		m.dispatchEvents()
	}
	if !m.closingErr.Load() {
		t.Error("an error read once closed was not recorded")
	}
}

func TestMonitorAwaitClosed_closingErrorDropsTheHandoff(t *testing.T) {
	captureAttrs(t)
	root := t.TempDir()
	m, err := NewMonitor(accept, Config{Watched: []string{root}, ModDelay: sdk.Duration(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Add(root); err != nil {
		t.Fatal(err)
	}
	m.Start()
	w := m.startBridge()
	m.closingErr.Store(true)
	m.awaitClosed(w)
	if tk, _, _ := w.take(maxCarriedBytes); tk != nil {
		tk.close()
		t.Error("handed a watcher that reported an error while its monitor closed")
	}
}

func BenchmarkHandoffBridge_note(b *testing.B) {
	const distinct = 4096
	names := make([]string, distinct)
	for i := range names {
		names[i] = fmt.Sprintf("/watched/owner-%02d/folder/file-%05d.bin", i%32, i)
	}
	h := newWatchHandoff(nil, nil)
	h.roots["/watched"] = nil
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		if i%distinct == 0 {
			h.seen, h.used = make(map[string]struct{}, distinct), 0
		}
		h.note(fsnotify.Event{Name: names[i%distinct], Op: fsnotify.Create | fsnotify.Write})
	}
}
