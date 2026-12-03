package handler

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

const (
	rootRemovedMsg  = watcherErrorMsg
	rootRemovedText = watchedFolderRemovedPrefix
	sentinelText    = "sentinel"
	logDeadline     = 10 * time.Second
)

type capturedLog struct {
	level slog.Level
	msg   string
	err   string
}

type logCapture struct {
	mu      sync.Mutex
	records []capturedLog
	ch      chan capturedLog
}

func (c *logCapture) Enabled(context.Context, slog.Level) bool { return true }
func (c *logCapture) WithAttrs([]slog.Attr) slog.Handler       { return c }
func (c *logCapture) WithGroup(string) slog.Handler            { return c }

func (c *logCapture) Handle(_ context.Context, r slog.Record) error {
	rec := capturedLog{level: r.Level, msg: r.Message}
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "error" {
			rec.err = a.Value.String()
		}
		return true
	})
	c.mu.Lock()
	c.records = append(c.records, rec)
	c.mu.Unlock()
	select {
	case c.ch <- rec:
	default:
	}
	return nil
}

func (c *logCapture) snapshot() []capturedLog {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]capturedLog(nil), c.records...)
}

func (c *logCapture) removedLines() []capturedLog {
	var out []capturedLog
	for _, r := range c.snapshot() {
		if r.msg == rootRemovedMsg && strings.HasPrefix(r.err, rootRemovedText) {
			out = append(out, r)
		}
	}
	return out
}

func captureLogs(t *testing.T) *logCapture {
	t.Helper()
	c := &logCapture{ch: make(chan capturedLog, 64)}
	prev := logger
	logger = slog.New(c)
	t.Cleanup(func() { logger = prev })
	return c
}

func (c *logCapture) waitFor(t *testing.T, match func(capturedLog) bool) {
	t.Helper()
	deadline := time.After(logDeadline)
	if slices.ContainsFunc(c.snapshot(), match) {
		return
	}
	for {
		select {
		case r := <-c.ch:
			if match(r) {
				return
			}
		case <-deadline:
			t.Fatalf("expected log line not seen within %s; got %+v", logDeadline, c.snapshot())
		}
	}
}

// flushDispatch returns once dispatchEvents has handled every event sent before it:
// the single dispatch goroutine logs the sentinel error after them.
func (m *Monitor) flushDispatch(t *testing.T, c *logCapture) {
	t.Helper()
	select {
	case m.watcher.Errors <- &sentinelError{}:
	case <-time.After(logDeadline):
		t.Fatal("dispatchEvents does not read the watcher errors")
	}
	c.waitFor(t, func(r capturedLog) bool { return r.err == sentinelText })
}

type sentinelError struct{}

func (*sentinelError) Error() string { return sentinelText }

func (m *Monitor) sendEvent(t *testing.T, ev fsnotify.Event) {
	t.Helper()
	select {
	case m.watcher.Events <- ev:
	case <-time.After(logDeadline):
		t.Fatalf("dispatchEvents does not read the watcher events (%v)", ev)
	}
}

type rootRemovedFixture struct {
	root    string
	sub     string
	file    string
	m       *Monitor
	logs    *logCapture
	evs     *eventLog
	scanned chan string
}

func startedMonitor(t *testing.T, cfg Config, cb OnNewFileFunc) *Monitor {
	t.Helper()
	m, err := NewMonitor(cb, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := m.Close(); e != nil {
			t.Errorf("Close() error = %v", e)
		}
	})
	m.Start()
	return m
}

func newRootRemovedFixture(t *testing.T, cfg Config) *rootRemovedFixture {
	t.Helper()
	logs := captureLogs(t)
	evs := recordEvents(t)
	root := filepath.Join(rootTempDir(t), "watched")
	sub := filepath.Join(root, "sub")
	file := filepath.Join(sub, "f.txt")
	writeTestFile(t, file)
	scanned := make(chan string, 16)
	m := startedMonitor(t, cfg, func(path string, _ scanner.FileIdentity) (bool, error) {
		select {
		case scanned <- filepath.Base(path):
		default:
		}
		return true, nil
	})
	if err := m.Add(root); err != nil {
		t.Fatal(err)
	}
	return &rootRemovedFixture{root: root, sub: sub, file: file, m: m, logs: logs, evs: evs, scanned: scanned}
}

func defaultRootCfg() Config { return Config{Period: sdk.Duration(time.Hour)} }

func (f *rootRemovedFixture) wantNoStateChange(t *testing.T) {
	t.Helper()
	f.evs.mu.Lock()
	defer f.evs.mu.Unlock()
	if len(f.evs.records) != 0 {
		t.Errorf("connector events = %+v, want none (no Error state)", f.evs.records)
	}
	if _, ok := f.m.paths.Load(f.root); !ok {
		t.Errorf("root %s dropped from the watched paths, want it kept", f.root)
	}
}

func TestMonitor_rootRemovedLogsOneError(t *testing.T) {
	tests := []struct {
		name string
		op   fsnotify.Op
	}{
		{"remove", fsnotify.Remove},
		{"rename", fsnotify.Rename},
		{"remove and rename together", fsnotify.Remove | fsnotify.Rename},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newRootRemovedFixture(t, defaultRootCfg())
			f.m.sendEvent(t, fsnotify.Event{Name: f.root, Op: tt.op})
			f.m.flushDispatch(t, f.logs)
			got := f.logs.removedLines()
			if len(got) != 1 {
				t.Fatalf("removal lines = %+v, want exactly 1", got)
			}
			if got[0].level != slog.LevelError {
				t.Errorf("level = %v, want ERROR", got[0].level)
			}
			if want := rootRemovedText + f.root; got[0].err != want {
				t.Errorf("error = %q, want %q", got[0].err, want)
			}
			f.wantNoStateChange(t)
		})
	}
}

func TestMonitor_rootRemovedPathIsCleaned(t *testing.T) {
	sep := string(filepath.Separator)
	for name, suffix := range map[string]string{"trailing separator": sep, "dot element": sep + "." + sep} {
		t.Run(name, func(t *testing.T) {
			f := newRootRemovedFixture(t, defaultRootCfg())
			f.m.sendEvent(t, fsnotify.Event{Name: f.root + suffix, Op: fsnotify.Remove})
			f.m.flushDispatch(t, f.logs)
			got := f.logs.removedLines()
			if len(got) != 1 || got[0].err != rootRemovedText+f.root {
				t.Errorf("removal lines = %+v, want one naming %s", got, f.root)
			}
		})
	}
}

func TestMonitor_rootRemovedLoggedOncePerRoot(t *testing.T) {
	f := newRootRemovedFixture(t, defaultRootCfg())
	sep := string(filepath.Separator)
	f.m.sendEvent(t, fsnotify.Event{Name: f.root, Op: fsnotify.Rename})
	f.m.sendEvent(t, fsnotify.Event{Name: f.root, Op: fsnotify.Remove})
	f.m.sendEvent(t, fsnotify.Event{Name: f.root + sep, Op: fsnotify.Remove})
	f.m.flushDispatch(t, f.logs)
	if got := f.logs.removedLines(); len(got) != 1 {
		t.Fatalf("removal lines = %+v, want exactly 1 for the life of the monitor", got)
	}
	f.wantNoStateChange(t)
}

func TestMonitor_rootRemovedOncePerRootWhenNested(t *testing.T) {
	f := newRootRemovedFixture(t, defaultRootCfg())
	nested := filepath.Join(f.root, "inner")
	writeTestFile(t, filepath.Join(nested, "g.txt"))
	if err := f.m.Add(nested); err != nil {
		t.Fatal(err)
	}
	for range 50 {
		f.m.sendEvent(t, fsnotify.Event{Name: nested, Op: fsnotify.Remove})
		f.m.sendEvent(t, fsnotify.Event{Name: nested, Op: fsnotify.Create})
	}
	f.m.flushDispatch(t, f.logs)
	got := f.logs.removedLines()
	if len(got) != 1 || got[0].err != rootRemovedText+nested {
		t.Errorf("removal lines = %+v, want exactly one naming %s", got, nested)
	}
}

func TestMonitor_rootRemovedOncePerRootOnDiskLoop(t *testing.T) {
	f := newRootRemovedFixture(t, defaultRootCfg())
	nested := filepath.Join(f.root, "inner")
	writeTestFile(t, filepath.Join(nested, "g.txt"))
	if err := f.m.Add(nested); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if err := os.RemoveAll(nested); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(nested, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.RemoveAll(nested); err != nil {
		t.Fatal(err)
	}
	f.logs.waitFor(t, func(r capturedLog) bool { return r.err == rootRemovedText+nested })
	f.m.flushDispatch(t, f.logs)
	var n int
	for _, r := range f.logs.removedLines() {
		if r.err == rootRemovedText+nested {
			n++
		}
	}
	if n != 1 {
		t.Errorf("lines for %s = %d, want exactly 1", nested, n)
	}
}

func TestMonitor_newMonitorReportsTheRootAgain(t *testing.T) {
	f := newRootRemovedFixture(t, defaultRootCfg())
	f.m.sendEvent(t, fsnotify.Event{Name: f.root, Op: fsnotify.Remove})
	f.m.flushDispatch(t, f.logs)
	m2 := startedMonitor(t, defaultRootCfg(), func(string, scanner.FileIdentity) (bool, error) { return true, nil })
	m2.paths.Store(f.root, struct{}{})
	m2.sendEvent(t, fsnotify.Event{Name: f.root, Op: fsnotify.Remove})
	m2.flushDispatch(t, f.logs)
	if got := f.logs.removedLines(); len(got) != 2 {
		t.Errorf("removal lines = %+v, want 2 (one per monitor)", got)
	}
}

func TestMonitor_rootRemovedSeveralRootsNamesTheRightOne(t *testing.T) {
	f := newRootRemovedFixture(t, defaultRootCfg())
	other := filepath.Join(filepath.Dir(f.root), "other")
	writeTestFile(t, filepath.Join(other, "g.txt"))
	if err := f.m.Add(other); err != nil {
		t.Fatal(err)
	}
	f.m.sendEvent(t, fsnotify.Event{Name: other, Op: fsnotify.Remove})
	f.m.flushDispatch(t, f.logs)
	got := f.logs.removedLines()
	if len(got) != 1 || got[0].err != rootRemovedText+other {
		t.Fatalf("removal lines = %+v, want one naming %s", got, other)
	}
}

func TestMonitor_removalBelowTheRootIsIgnored(t *testing.T) {
	f := newRootRemovedFixture(t, defaultRootCfg())
	events := []fsnotify.Event{
		{Name: f.sub, Op: fsnotify.Remove},
		{Name: f.sub, Op: fsnotify.Rename},
		{Name: f.file, Op: fsnotify.Remove},
		{Name: f.file, Op: fsnotify.Rename},
		{Name: f.root + "-sibling", Op: fsnotify.Remove},
		{Name: filepath.Dir(f.root), Op: fsnotify.Remove},
		{Name: filepath.Join(f.root, "missing", "deep"), Op: fsnotify.Remove},
		{Name: "", Op: fsnotify.Remove},
	}
	for _, ev := range events {
		f.m.sendEvent(t, ev)
	}
	f.m.flushDispatch(t, f.logs)
	if got := f.logs.removedLines(); len(got) != 0 {
		t.Errorf("removal lines = %+v, want none", got)
	}
	f.wantNoStateChange(t)
}

func TestMonitor_otherOperationsOnTheRootAreIgnored(t *testing.T) {
	f := newRootRemovedFixture(t, defaultRootCfg())
	for _, op := range []fsnotify.Op{fsnotify.Chmod, fsnotify.Write, fsnotify.Create} {
		f.m.sendEvent(t, fsnotify.Event{Name: f.root, Op: op})
	}
	f.m.flushDispatch(t, f.logs)
	if got := f.logs.removedLines(); len(got) != 0 {
		t.Errorf("removal lines = %+v, want none", got)
	}
	f.wantNoStateChange(t)
}

func TestMonitor_rootRemovedOnDisk(t *testing.T) {
	f := newRootRemovedFixture(t, defaultRootCfg())
	if err := os.RemoveAll(f.root); err != nil {
		t.Fatal(err)
	}
	f.logs.waitFor(t, func(r capturedLog) bool { return r.err == rootRemovedText+f.root })
	for _, r := range f.logs.removedLines() {
		if r.level != slog.LevelError || r.err != rootRemovedText+f.root {
			t.Errorf("unexpected line %+v", r)
		}
	}
	f.wantNoStateChange(t)
}

func TestMonitor_rootRenamedOnDisk(t *testing.T) {
	f := newRootRemovedFixture(t, defaultRootCfg())
	if err := os.Rename(f.root, f.root+"-moved"); err != nil {
		t.Fatal(err)
	}
	f.logs.waitFor(t, func(r capturedLog) bool { return r.err == rootRemovedText+f.root })
	f.wantNoStateChange(t)
}

func TestMonitor_subFolderRemovedOnDisk(t *testing.T) {
	f := newRootRemovedFixture(t, defaultRootCfg())
	if err := os.RemoveAll(f.sub); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(f.root, "after.txt"))
	deadline := time.After(logDeadline)
	for done := false; !done; {
		select {
		case name := <-f.scanned:
			done = name == "after.txt"
		case <-deadline:
			t.Fatal("event on the root not handled after the sub-folder removal")
		}
	}
	if got := f.logs.removedLines(); len(got) != 0 {
		t.Errorf("removal lines = %+v, want none", got)
	}
	f.wantNoStateChange(t)
}

func TestMonitor_fileRemovedOnDisk(t *testing.T) {
	f := newRootRemovedFixture(t, defaultRootCfg())
	if err := os.Remove(f.file); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.sub, f.sub+"-moved"); err != nil {
		t.Fatal(err)
	}
	f.m.flushDispatch(t, f.logs)
	if got := f.logs.removedLines(); len(got) != 0 {
		t.Errorf("removal lines = %+v, want none", got)
	}
	f.wantNoStateChange(t)
}

func TestMonitor_closeAfterRootRemovedDoesNotPanic(t *testing.T) {
	f := newRootRemovedFixture(t, defaultRootCfg())
	f.m.sendEvent(t, fsnotify.Event{Name: f.root, Op: fsnotify.Remove})
	f.m.flushDispatch(t, f.logs)
	if err := os.RemoveAll(f.root); err != nil {
		t.Fatal(err)
	}
	if err := f.m.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := f.m.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if got := f.logs.removedLines(); len(got) != 1 {
		t.Errorf("removal lines = %+v, want exactly 1", got)
	}
	for _, r := range f.logs.snapshot() {
		if r.level >= slog.LevelError && r.err != sentinelText && !strings.HasPrefix(r.err, rootRemovedText) {
			t.Errorf("unexpected error line after close: %+v", r)
		}
	}
}

func TestMonitor_rootRemovedWithDisabledWatcher(t *testing.T) {
	logs := captureLogs(t)
	evs := recordEvents(t)
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "f.txt"))
	m := startedMonitor(t, Config{DisableWatcher: true, Period: sdk.Duration(time.Hour)}, func(string, scanner.FileIdentity) (bool, error) { return true, nil })
	if err := m.Add(root); err != nil {
		t.Fatal(err)
	}
	// No watcher: there is no event nor log line to await, so the absence is checked after Close.
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if got := logs.removedLines(); len(got) != 0 {
		t.Errorf("removal lines = %+v, want none without a watcher", got)
	}
	evs.mu.Lock()
	defer evs.mu.Unlock()
	if len(evs.records) != 0 {
		t.Errorf("connector events = %+v, want none", evs.records)
	}
	if _, ok := m.paths.Load(root); !ok {
		t.Error("root dropped from the watched paths")
	}
}
