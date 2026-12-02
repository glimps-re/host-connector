package handler

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

const pauseQuiet = 200 * time.Millisecond

func TestPauseGate_transitions(t *testing.T) {
	var g pauseGate
	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	if g.waitCh() != nil {
		t.Fatal("waitCh() != nil on the zero gate")
	}
	if changed, _ := g.set(false, t0); changed {
		t.Error("resume of an open gate reported a change")
	}
	if changed, since := g.set(true, t0); !changed || !since.Equal(t0) {
		t.Errorf("pause = (%t, %v), want (true, %v)", changed, since, t0)
	}
	ch := g.waitCh()
	if ch == nil {
		t.Fatal("waitCh() = nil while paused")
	}
	if changed, _ := g.set(true, t0.Add(time.Minute)); changed {
		t.Error("second pause reported a change")
	}
	if g.waitCh() != ch {
		t.Error("a second pause replaced the channel")
	}
	select {
	case <-ch:
		t.Fatal("channel closed before the resume")
	default:
	}
	t1 := t0.Add(5 * time.Minute)
	changed, since := g.set(false, t1)
	if !changed || !since.Equal(t0) {
		t.Errorf("resume = (%t, %v), want (true, %v): the pause starts at the first Pause", changed, since, t0)
	}
	select {
	case <-ch:
	default:
		t.Fatal("channel not closed at the resume")
	}
	if g.waitCh() != nil {
		t.Error("waitCh() != nil after the resume")
	}
	if got := g.lastResume(); !got.Equal(t1) {
		t.Errorf("lastResume() = %v, want %v", got, t1)
	}
	if changed, _ := g.set(true, t1); !changed || g.waitCh() == ch {
		t.Error("a new pause must give a new channel")
	}
}

func TestPauseGate_remindDue(t *testing.T) {
	var g pauseGate
	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	if due, _ := g.remindDue(t0.Add(time.Hour)); due {
		t.Error("reminder due on an open gate")
	}
	g.set(true, t0)
	tests := []struct {
		at   time.Duration
		want bool
	}{
		{time.Minute, false},
		{pauseRemindEvery - time.Second, false},
		{pauseRemindEvery, true},
		{pauseRemindEvery + time.Minute, false},
		{2 * pauseRemindEvery, true},
	}
	for _, tt := range tests {
		due, since := g.remindDue(t0.Add(tt.at))
		if due != tt.want {
			t.Errorf("remindDue(+%s) = %t, want %t", tt.at, due, tt.want)
		}
		if due && !since.Equal(t0) {
			t.Errorf("remindDue(+%s) since = %v, want %v", tt.at, since, t0)
		}
	}
	g.set(false, t0.Add(3*pauseRemindEvery))
	if due, _ := g.remindDue(t0.Add(time.Hour)); due {
		t.Error("reminder due after the resume")
	}
}

func TestPauseGate_concurrent(t *testing.T) {
	var g pauseGate
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for j := range 500 {
				g.set((i+j)%2 == 0, time.Now())
				if ch := g.waitCh(); ch != nil {
					select {
					case <-ch:
					default:
					}
				}
				g.lastResume()
				g.remindDue(time.Now())
			}
		})
	}
	wg.Wait()
	g.set(false, time.Now())
	if g.waitCh() != nil {
		t.Error("gate paused after the final resume")
	}
}

// pausedMonitor is a started monitor sharing gate, whose callback counts the
// files handed over; onCall, when set, runs inside the callback.
func pausedMonitor(t *testing.T, gate *pauseGate, onCall func(n int64)) (*Monitor, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	m, err := NewMonitor(func(string, scanner.FileIdentity) (bool, error) {
		n := calls.Add(1)
		if onCall != nil {
			onCall(n)
		}
		return true, nil
	}, Config{
		MaxTrackedBytes: 1 << 20,
		ModDelay:        sdk.Duration(time.Millisecond),
		DisableWatcher:  true,
		Period:          sdk.Duration(time.Hour),
		pause:           gate,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := m.Close(); e != nil {
			t.Errorf("Close() error = %v", e)
		}
	})
	m.Start()
	return m, &calls
}

// trackDue tracks n real files of root whose deadline has passed.
func trackDue(t *testing.T, m *Monitor, root string, n int) {
	t.Helper()
	past := time.Now().Add(-time.Minute)
	for i := range n {
		p := filepath.Join(root, fmt.Sprintf("f%d", i))
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if !m.table.Track(p, scanner.IdentityOf(info), past, past) {
			t.Fatalf("setup: %s refused", p)
		}
	}
	m.wakeScan()
}

func waitCalls(t *testing.T, calls *atomic.Int64, want int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < want {
		if time.Now().After(deadline) {
			t.Fatalf("files handed over = %d, want %d", calls.Load(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestMonitor_pausedHandsNothingThenResumes(t *testing.T) {
	var gate pauseGate
	gate.set(true, time.Now())
	m, calls := pausedMonitor(t, &gate, nil)
	const files = 5
	trackDue(t, m, t.TempDir(), files)
	time.Sleep(pauseQuiet)
	if got := calls.Load(); got != 0 {
		t.Fatalf("files handed over while paused = %d, want 0", got)
	}
	if got := m.table.Stall().Waiting; got != files {
		t.Fatalf("waiting files while paused = %d, want %d: they must stay tracked", got, files)
	}
	gate.set(false, time.Now())
	waitCalls(t, calls, files)
	if got := m.table.Stall().Waiting; got != 0 {
		t.Errorf("waiting files after the resume = %d, want 0", got)
	}
}

func TestMonitor_pauseInTheMiddleOfABatch(t *testing.T) {
	var gate pauseGate
	m, calls := pausedMonitor(t, &gate, func(n int64) {
		if n == 1 {
			gate.set(true, time.Now())
		}
	})
	const files = 6
	trackDue(t, m, t.TempDir(), files)
	waitCalls(t, calls, 1)
	time.Sleep(pauseQuiet)
	if got := calls.Load(); got != 1 {
		t.Fatalf("files handed over after the pause = %d, want 1", got)
	}
	if got := m.table.Stall().Waiting; got != files-1 {
		t.Fatalf("waiting files = %d, want %d: the rest of the batch stays tracked", got, files-1)
	}
	gate.set(false, time.Now())
	waitCalls(t, calls, files)
}

func TestMonitor_pausedKeepsTrackingNewFiles(t *testing.T) {
	var gate pauseGate
	gate.set(true, time.Now())
	m, calls := pausedMonitor(t, &gate, nil)
	root := t.TempDir()
	trackDue(t, m, root, 2)
	p := filepath.Join(root, "late")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.discover(p, true, false)
	time.Sleep(pauseQuiet)
	if got := m.table.Stall().Waiting; got != 3 || calls.Load() != 0 {
		t.Fatalf("waiting = %d, handed = %d; want 3 tracked and none handed while paused", got, calls.Load())
	}
	gate.set(false, time.Now())
	waitCalls(t, calls, 3)
}

func TestMonitor_stallMutedWhilePausedAndCountedFromTheResume(t *testing.T) {
	rec := recordEvents(t)
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	since := now.Add(-time.Hour)
	m := starvedMonitor(t, 0, since, since)
	var gate pauseGate
	m.pause = &gate
	gate.set(true, since)
	m.checkStall(now)
	if got := stalledErrors(rec); len(got) != 0 {
		t.Fatalf("stall raised while paused: %q", got)
	}
	resumed := now.Add(time.Minute)
	gate.set(false, resumed)
	m.checkStall(resumed.Add(m.stallWindow() - time.Second))
	if got := stalledErrors(rec); len(got) != 0 {
		t.Fatalf("stall raised within the window after the resume: %q", got)
	}
	m.checkStall(resumed.Add(m.stallWindow()))
	got := stalledErrors(rec)
	if len(got) != 1 {
		t.Fatalf("stall errors = %q, want one once the window after the resume has passed", got)
	}
	want := stallMessage(stallInfo{Waiting: 3, StarvedSince: resumed, NextDeadline: since}, resumed.Add(m.stallWindow()))
	if got[0] != want {
		t.Errorf("stall message = %q, want %q (counted from the resume)", got[0], want)
	}
}

func TestMonitor_stallRaisedBeforeThePauseIsKept(t *testing.T) {
	rec := recordEvents(t)
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	m := starvedMonitor(t, 0, now.Add(-time.Hour), now.Add(-time.Hour))
	var gate pauseGate
	m.pause = &gate
	m.checkStall(now)
	gate.set(true, now)
	m.checkStall(now.Add(time.Hour))
	if !m.stalled || len(rec.find("resolution", HostMonitorStalled)) != 0 {
		t.Error("a pause must neither resolve nor change a raised stall")
	}
}

func TestMonitor_pauseReminder(t *testing.T) {
	logs := captureLogs(t)
	var gate pauseGate
	m, err := NewMonitor(func(string, scanner.FileIdentity) (bool, error) { return true, nil }, Config{
		ModDelay:       sdk.Duration(time.Millisecond),
		DisableWatcher: true,
		Period:         sdk.Duration(time.Hour),
		pause:          &gate,
	})
	if err != nil {
		t.Fatal(err)
	}
	m.stallTick = 10 * time.Millisecond
	t.Cleanup(func() {
		if e := m.Close(); e != nil {
			t.Errorf("Close() error = %v", e)
		}
	})
	gate.set(true, time.Now().Add(-pauseRemindEvery))
	m.Start()
	logs.waitFor(t, func(r capturedLog) bool { return r.level == slog.LevelError && r.msg == pausedMsg })
	time.Sleep(pauseQuiet)
	if got := logs.count(slog.LevelError, pausedMsg); got != 1 {
		t.Errorf("reminders = %d, want 1 per %s", got, pauseRemindEvery)
	}
}

func TestHandler_PauseResumeLogsOnTransitionsOnly(t *testing.T) {
	logs := captureLogs(t)
	console := captureConsole(t)
	h := new(Handler)
	h.Pause()
	h.Pause()
	if got := logs.count(slog.LevelError, pausedMsg); got != 1 {
		t.Errorf("pause ERROR lines = %d, want 1", got)
	}
	if h.pause.waitCh() == nil {
		t.Fatal("Pause() did not close the gate")
	}
	h.Resume()
	h.Resume()
	if got := logs.count(slog.LevelInfo, resumedMsg); got != 1 {
		t.Errorf("resume INFO lines = %d, want 1", got)
	}
	if got := console.count(slog.LevelInfo, resumedMsg); got != 1 {
		t.Errorf("resume console logs = %d, want 1", got)
	}
	if h.pause.waitCh() != nil {
		t.Error("Resume() did not open the gate")
	}
}

func TestHandler_PauseResumeOnANilHandler(t *testing.T) {
	var h *Handler
	h.Pause()
	h.Resume()
}

func TestHandler_PauseResumeConcurrent(t *testing.T) {
	captureLogs(t)
	captureConsole(t)
	h := new(Handler)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 200 {
				if (i+j)%2 == 0 {
					h.Pause()
				} else {
					h.Resume()
				}
			}
		})
	}
	wg.Wait()
	h.Resume()
	if h.pause.waitCh() != nil {
		t.Error("gate paused after the final Resume")
	}
}

func TestHandler_pauseSurvivesAReconfiguration(t *testing.T) {
	captureLogs(t)
	captureConsole(t)
	dir := t.TempDir()
	h := newRunningHandler(t, validConf(t, dir))
	h.Pause()
	t.Cleanup(h.Resume)
	if err := h.Configure(t.Context(), rawConf(t, validConf(t, dir))); err != nil {
		t.Fatalf("Configure() error = %v", err)
	}
	m, ok := h.monitor.(*Monitor)
	if !ok {
		t.Fatalf("monitor is %T", h.monitor)
	}
	if m.pause != &h.pause {
		t.Fatal("the monitor does not share the gate of the handler")
	}
	if m.pause.waitCh() == nil {
		t.Error("the new monitor is not paused")
	}
}
