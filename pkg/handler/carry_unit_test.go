package handler

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

func idleMonitor(t *testing.T, cb OnNewFileFunc, cfg Config) *Monitor {
	t.Helper()
	cfg.DisableWatcher, cfg.Period = true, sdk.Duration(time.Hour)
	m, err := NewMonitor(cb, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := m.Close(); e != nil {
			t.Errorf("Close() error = %v", e)
		}
	})
	return m
}

func accept(string, scanner.FileIdentity) (bool, error) { return true, nil }

// submit tracks path as due and pops it: it is in flight.
func submit(t *testing.T, m *Monitor, path string, stamp scanner.FileIdentity, now time.Time) {
	t.Helper()
	m.table.Track(path, stamp, now, now)
	if got, _, ok := m.table.PopDue(now); !ok || got != path {
		t.Fatalf("PopDue() = %q, %v; want %q", got, ok, path)
	}
}

func TestMonitor_unfinishedListsWhatIsNotDone(t *testing.T) {
	root := t.TempDir()
	m := idleMonitor(t, accept, Config{Watched: []string{root}})
	now := time.Now()
	stamp := scanner.FileIdentity{Size: 1}
	at := func(name string) string { return filepath.Join(root, name) }

	submit(t, m, at("final"), stamp, now)
	m.table.Finish(at("final"), finishArgs{Now: now, Submitted: stamp, Current: stamp})
	submit(t, m, at("retry"), stamp, now)
	m.table.Finish(at("retry"), finishArgs{Retry: true, Now: now, Base: time.Minute, Submitted: stamp, Current: stamp})
	submit(t, m, at("inflight"), stamp, now)
	m.table.Track(at("waiting"), stamp, now, now.Add(time.Hour))

	got := map[string]carriedFile{}
	files, dropped := m.unfinished(maxCarriedBytes)
	if dropped != 0 {
		t.Errorf("dropped = %d, want 0", dropped)
	}
	for _, f := range files {
		got[filepath.Base(f.path)] = f
	}
	if len(got) != 3 {
		t.Fatalf("unfinished() = %+v, want waiting, inflight and retry", got)
	}
	if _, ok := got["final"]; ok {
		t.Error("a file processed for good must not be carried")
	}
	if f := got["waiting"]; !f.due.Equal(now.Add(time.Hour)) {
		t.Errorf("waiting due %v, want its stability deadline", f.due)
	}
	if f := got["inflight"]; !f.due.IsZero() {
		t.Errorf("in-flight due %v, want at once", f.due)
	}
	if f := got["retry"]; f.attempts != 1 || !f.due.After(now) {
		t.Errorf("retry = %+v, want its attempt and its retry time", f)
	}
}

func TestMonitor_carryTracksWhatItWatchesWithItsCounters(t *testing.T) {
	root := t.TempDir()
	internal := filepath.Join(root, "work")
	m := idleMonitor(t, accept, Config{Watched: []string{root}, Skip: func(p string) bool { return strings.HasPrefix(p, internal) }})
	now := time.Now()
	later := now.Add(time.Hour)
	stamp := scanner.FileIdentity{Size: 1}
	refused := m.carry([]carriedFile{
		{path: filepath.Join(root, "now"), stamp: stamp, attempts: 3, resource: 2},
		{path: filepath.Join(root, "later"), stamp: stamp, due: later},
		{path: filepath.Join(root, "worn"), stamp: stamp, attempts: 200},
		{path: filepath.Join(internal, "x"), stamp: stamp},
		{path: filepath.Join(t.TempDir(), "elsewhere"), stamp: stamp},
	})
	if refused != 0 {
		t.Errorf("refused = %d, want 0", refused)
	}
	if n := m.table.Len(); n != 3 {
		t.Errorf("%d files tracked, want 3: the internal and unwatched ones are dropped", n)
	}
	f, ok := m.table.Get(filepath.Join(root, "now"))
	if !ok || f.phase != phaseWaiting || f.deadline.After(time.Now()) || f.attempts != 3 || f.resource != 2 {
		t.Errorf("now = %+v, %v; want due at once with its counters", f, ok)
	}
	if f, _ := m.table.Get(filepath.Join(root, "later")); !f.deadline.Equal(later) {
		t.Errorf("later deadline %v, want its retry time %v", f.deadline, later)
	}
	if f, _ := m.table.Get(filepath.Join(root, "worn")); f.attempts >= maxAttempts {
		t.Errorf("attempts = %d: a carried file must keep one attempt", f.attempts)
	}

	small := idleMonitor(t, accept, Config{Watched: []string{root}, MaxTrackedBytes: 1})
	if refused := small.carry([]carriedFile{{path: filepath.Join(root, "a"), stamp: stamp}}); refused != 1 {
		t.Errorf("refused = %d, want 1 for a full table", refused)
	}
}

// The outcome of a file cut by the stop reaches the closed monitor: the file
// stays in flight with its counters untouched, so that the next monitor takes
// it at once. A real failure after the close is counted as usual.
func TestMonitor_anOutcomeAfterClose(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "f")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	stamp := scanner.IdentityOf(info)
	closedWith := func(t *testing.T, kind scanner.OutcomeKind) *Monitor {
		t.Helper()
		m := idleMonitor(t, accept, Config{Watched: []string{root}})
		submit(t, m, path, stamp, time.Now())
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		m.FileDone(scanner.FileOutcome{Location: path, Identity: stamp, Kind: kind})
		return m
	}

	t.Run("cut", func(t *testing.T) {
		m := closedWith(t, scanner.OutcomeResource)
		f, ok := m.table.Get(path)
		if !ok || f.phase != phaseSubmitted || f.attempts != 0 || f.resource != 0 {
			t.Errorf("entry = %+v, %v; want in flight, no failure counted", f, ok)
		}
		files, _ := m.unfinished(maxCarriedBytes)
		if len(files) != 1 || !files[0].due.IsZero() {
			t.Errorf("unfinished() = %+v, want the file due at once", files)
		}
	})
	t.Run("real failure", func(t *testing.T) {
		before := time.Now()
		m := closedWith(t, scanner.OutcomeRetry)
		f, ok := m.table.Get(path)
		base := m.retryBase()
		if !ok || f.attempts != 1 || f.retryAt.Before(before.Add(base*8/10)) || f.retryAt.After(time.Now().Add(base*12/10)) {
			t.Errorf("entry = %+v, %v; want one attempt, retried after about %s", f, ok, base)
		}
	})
}

// A submission stopped because the monitor closes keeps the file, which is
// carried; another error still drops it.
func TestMonitor_aStoppedSubmissionKeepsTheFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "f")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, cbErr := range map[string]error{"stopped": context.Canceled, "other": os.ErrPermission} {
		t.Run(name, func(t *testing.T) {
			m := idleMonitor(t, func(string, scanner.FileIdentity) (bool, error) { return false, cbErr }, Config{Watched: []string{root}})
			m.table.Track(path, scanner.IdentityOf(info), time.Now(), time.Now())
			m.processDue()
			_, kept := m.table.Get(path)
			if want := errors.Is(cbErr, context.Canceled); kept != want {
				t.Errorf("file kept = %v, want %v", kept, want)
			}
		})
	}
}

func TestCarried_costCountsTheOverhead(t *testing.T) {
	if size := unsafe.Sizeof(carriedFile{}); carriedOverhead < size {
		t.Errorf("carriedOverhead = %d, below the size of a carriedFile (%d)", carriedOverhead, size)
	}
	root := t.TempDir()
	m := idleMonitor(t, accept, Config{Watched: []string{root}})
	now := time.Now()
	paths := []string{filepath.Join(root, "a"), filepath.Join(root, "b"), filepath.Join(root, "c")}
	for _, p := range paths {
		m.table.Track(p, scanner.FileIdentity{Size: 1}, now, now)
	}
	files, dropped := m.unfinished(2 * carriedCost(paths[0]))
	if len(files) != 2 || dropped != 1 {
		t.Errorf("unfinished() kept %d and dropped %d, want 2 and 1 within the room", len(files), dropped)
	}
	files, dropped = m.unfinished(carriedCost(paths[0]) - 1)
	if len(files) != 0 || dropped != 3 {
		t.Errorf("unfinished() kept %d and dropped %d: a short path still costs the overhead", len(files), dropped)
	}
}

func TestHandler_keepCarriedDeduplicatesAndWarnsOnce(t *testing.T) {
	logs := captureAttrs(t)
	h := &Handler{}
	if room := h.carriedRoom(); room != maxCarriedBytes {
		t.Errorf("room = %d, want %d when nothing is carried", room, maxCarriedBytes)
	}
	h.keepCarried([]carriedFile{{path: "/in/a"}}, 2)
	if len(h.carried) != 1 {
		t.Fatalf("carried %d files, want 1", len(h.carried))
	}
	if warns := logs.find(slog.LevelWarn, ""); len(warns) != 1 || !warns[0].keys["files"] {
		t.Errorf("warnings = %+v, want one with the count of the files dropped", warns)
	}
	if room := h.carriedRoom(); room != maxCarriedBytes-carriedCost("/in/a") {
		t.Errorf("room = %d, want what the carried file leaves", room)
	}

	h.keepCarried([]carriedFile{{path: "/in/a"}, {path: "/in/b"}}, 0)
	if len(h.carried) != 2 || h.carried[1].path != "/in/b" {
		t.Errorf("carried = %+v, want the known one once and the new one", h.carried)
	}
	if n := len(logs.find(slog.LevelWarn, "")); n != 1 {
		t.Errorf("%d warnings, want none more when nothing is dropped", n)
	}
	h.keepCarried(nil, 0)
	if len(h.carried) != 2 {
		t.Error("nothing to merge must keep what is carried")
	}
	h.carried = []carriedFile{{path: strings.Repeat("x", maxCarriedBytes)}}
	if room := h.carriedRoom(); room != 0 {
		t.Errorf("room = %d, want 0 past the bound", room)
	}
}
