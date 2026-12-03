package cli

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"
)

// consoleRun is one scripted run of the fake start: it lasts d on the fake
// clock; an accepted run first fires the accepted timer and blocks until
// refused(false) releases it.
type consoleRun struct {
	d        time.Duration
	accepted bool
}

func quick(d time.Duration) consoleRun    { return consoleRun{d: d} }
func accepted(d time.Duration) consoleRun { return consoleRun{d: d, accepted: true} }

// fakeConsole drives superviseConsole on a fake clock; the run after the last
// scripted one cancels the context.
type fakeConsole struct {
	t       *testing.T
	cancel  context.CancelFunc
	clock   time.Time
	runs    []consoleRun
	starts  int
	waits   []time.Duration
	refused []bool
	fire    chan time.Time
	release chan struct{}
}

func newFakeConsole(t *testing.T, runs ...consoleRun) (*fakeConsole, context.Context) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	return &fakeConsole{
		t: t, cancel: cancel, clock: time.Unix(0, 0), runs: runs,
		fire: make(chan time.Time), release: make(chan struct{}),
	}, ctx
}

func (f *fakeConsole) start(context.Context) {
	i := f.starts
	f.starts++
	if i >= len(f.runs) {
		f.cancel()
		return
	}
	r := f.runs[i]
	if r.accepted {
		f.fire <- time.Time{}
		<-f.release
	}
	f.clock = f.clock.Add(r.d)
}

func (f *fakeConsole) onRefused(r bool) {
	f.refused = append(f.refused, r)
	if !r {
		f.release <- struct{}{}
	}
}

func (f *fakeConsole) run(ctx context.Context, b consoleBackoff) {
	superviseConsole(ctx, f.start, b, f.onRefused)
}

func (f *fakeConsole) backoff() consoleBackoff {
	b := defaultConsoleBackoff()
	b.now = func() time.Time { return f.clock }
	b.after = func(time.Duration) <-chan time.Time { return f.fire }
	b.wait = func(_ context.Context, d time.Duration) bool {
		f.waits = append(f.waits, d)
		f.clock = f.clock.Add(d)
		return true
	}
	b.jitter = func(d time.Duration) time.Duration { return d }
	return b
}

func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	saved := logger
	logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	t.Cleanup(func() { logger = saved })
	return &buf
}

func countLevel(logs *bytes.Buffer, level string) int {
	return strings.Count(logs.String(), "level="+level+" ")
}

func TestSuperviseConsole_earlyReturnsGrowTheDelayUpToTheCap(t *testing.T) {
	logs := captureLogs(t)
	f, ctx := newFakeConsole(t, quick(0), quick(0), quick(0), quick(0), quick(0), quick(0), quick(0))
	f.run(ctx, f.backoff())

	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute, time.Minute}
	if !slices.Equal(f.waits, want) {
		t.Errorf("waits = %v, want %v", f.waits, want)
	}
	if f.starts != 8 {
		t.Errorf("starts = %d, want 8", f.starts)
	}
	if !slices.Equal(f.refused, []bool{true}) {
		t.Errorf("refused = %v, want [true]", f.refused)
	}
	if n := countLevel(logs, "WARN"); n != 1 {
		t.Errorf("WARN logs = %d, want 1 for one refusal:\n%s", n, logs)
	}
	if n := countLevel(logs, "DEBUG"); n != 6 {
		t.Errorf("DEBUG logs = %d, want 6", n)
	}
}

func TestSuperviseConsole_aHealthyRunResetsTheDelayAndTheError(t *testing.T) {
	logs := captureLogs(t)
	f, ctx := newFakeConsole(t, quick(time.Second), quick(time.Second), accepted(consoleHealthyRun), quick(time.Second))
	f.run(ctx, f.backoff())

	want := []time.Duration{5 * time.Second, 10 * time.Second, 5 * time.Second, 10 * time.Second}
	if !slices.Equal(f.waits, want) {
		t.Errorf("waits = %v, want %v", f.waits, want)
	}
	if !slices.Equal(f.refused, []bool{true, false, true}) {
		t.Errorf("refused = %v, want [true false true]", f.refused)
	}
	if n := countLevel(logs, "WARN"); n != 2 {
		t.Errorf("WARN logs = %d, want 2 for two refusals:\n%s", n, logs)
	}
}

func TestSuperviseConsole_anAcceptedRunShorterThanHealthyKeepsGrowingTheDelay(t *testing.T) {
	logs := captureLogs(t)
	f, ctx := newFakeConsole(t, quick(0), accepted(consoleHealthyRun-time.Second))
	f.run(ctx, f.backoff())

	want := []time.Duration{5 * time.Second, 10 * time.Second}
	if !slices.Equal(f.waits, want) {
		t.Errorf("waits = %v, want %v", f.waits, want)
	}
	if !slices.Equal(f.refused, []bool{true, false, true}) {
		t.Errorf("refused = %v, want [true false true]", f.refused)
	}
	if n := countLevel(logs, "WARN"); n != 2 {
		t.Errorf("WARN logs = %d, want 2:\n%s", n, logs)
	}
}

func TestSuperviseConsole_aRefusedRunReportsNoAcceptance(t *testing.T) {
	captureLogs(t)
	f, ctx := newFakeConsole(t, quick(0), quick(consoleAccepted-time.Second))
	f.run(ctx, f.backoff())

	if !slices.Equal(f.refused, []bool{true}) {
		t.Errorf("refused = %v, want [true]", f.refused)
	}
}

func TestSuperviseConsole_stopsWithoutWaitingWhenTheContextEndsDuringARun(t *testing.T) {
	logs := captureLogs(t)
	f, ctx := newFakeConsole(t)
	f.run(ctx, f.backoff())

	if f.starts != 1 || len(f.waits) != 0 {
		t.Errorf("starts = %d, waits = %v, want 1 start and no wait", f.starts, f.waits)
	}
	if logs.Len() != 0 {
		t.Errorf("a stop must not log a refusal:\n%s", logs)
	}
	if len(f.refused) != 0 {
		t.Errorf("refused = %v, want no transition on a stop", f.refused)
	}
}

func TestSuperviseConsole_noAcceptanceWhenTheContextEndsDuringARefusedRun(t *testing.T) {
	captureLogs(t)
	f, ctx := newFakeConsole(t, quick(0))
	start := func(c context.Context) {
		if f.starts == 1 {
			f.starts++
			f.cancel()
			f.fire <- time.Time{}
			return
		}
		f.start(c)
	}
	superviseConsole(ctx, start, f.backoff(), f.onRefused)

	if !slices.Equal(f.refused, []bool{true}) {
		t.Errorf("refused = %v, want [true]", f.refused)
	}
}

func TestSuperviseConsole_stopsWhenTheContextEndsDuringTheWait(t *testing.T) {
	captureLogs(t)
	f, ctx := newFakeConsole(t, quick(0), quick(0))
	b := f.backoff()
	b.wait = func(context.Context, time.Duration) bool {
		f.cancel()
		return false
	}
	f.run(ctx, b)

	if f.starts != 1 {
		t.Errorf("starts = %d, want 1", f.starts)
	}
	if !slices.Equal(f.refused, []bool{true}) {
		t.Errorf("refused = %v, want [true]", f.refused)
	}
}

func TestSuperviseConsole_aNilRefusedIsAllowed(t *testing.T) {
	captureLogs(t)
	f, ctx := newFakeConsole(t, quick(0))
	superviseConsole(ctx, f.start, f.backoff(), nil)

	if f.starts != 2 {
		t.Errorf("starts = %d, want 2", f.starts)
	}
}

func TestSuperviseConsole_waitsWithTheJitteredDelay(t *testing.T) {
	captureLogs(t)
	f, ctx := newFakeConsole(t, quick(0))
	b := f.backoff()
	b.jitter = func(d time.Duration) time.Duration { return d + time.Second }
	f.run(ctx, b)

	if !slices.Equal(f.waits, []time.Duration{6 * time.Second}) {
		t.Errorf("waits = %v, want [6s]", f.waits)
	}
}

func TestConsoleBackoff_withDefaults(t *testing.T) {
	b := consoleBackoff{}.withDefaults()
	if b.min != consoleRetryMin || b.max != consoleRetryMax || b.healthy != consoleHealthyRun || b.accepted != consoleAccepted {
		t.Errorf("durations = %v %v %v %v, want the defaults", b.min, b.max, b.healthy, b.accepted)
	}
	if b.now == nil || b.after == nil || b.wait == nil || b.jitter == nil {
		t.Error("a function field was left nil")
	}
	if b := (consoleBackoff{min: time.Minute, max: time.Second}).withDefaults(); b.max != time.Minute {
		t.Errorf("max = %v, want it raised to min", b.max)
	}
}

func TestJitterDelay_staysWithinTwentyPercent(t *testing.T) {
	const d = 10 * time.Second
	lo, hi := 8*time.Second, 12*time.Second
	for range 1000 {
		if got := jitterDelay(d); got < lo || got > hi {
			t.Fatalf("jitterDelay(%v) = %v, want within [%v, %v]", d, got, lo, hi)
		}
	}
}

func TestWaitContext(t *testing.T) {
	if !waitContext(t.Context(), 0) {
		t.Error("an elapsed wait reported a cancelled context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if waitContext(ctx, time.Hour) {
		t.Error("a cancelled context did not end the wait")
	}
}
