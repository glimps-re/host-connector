package handler

import (
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

const stallResolutionMsg = "files are handed to analysis again"

func newStallMonitor(t *testing.T, modDelay time.Duration) *Monitor {
	t.Helper()
	m, err := NewMonitor(func(string, scanner.FileIdentity) (bool, error) { return true, nil }, Config{
		MaxTrackedBytes: 1 << 20,
		ModDelay:        sdk.Duration(modDelay),
		DisableWatcher:  true,
		Period:          sdk.Duration(time.Hour),
		Watched:         []string{"/in"},
	})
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

func starve(m *Monitor, since time.Time) {
	m.table.mu.Lock()
	m.table.starvedSince = since
	m.table.mu.Unlock()
}

// starvedMonitor holds waiting entries, the earliest one due at deadline, and
// has been starved since since.
func starvedMonitor(t *testing.T, modDelay time.Duration, since, deadline time.Time) *Monitor {
	t.Helper()
	m := newStallMonitor(t, modDelay)
	for i := range 3 {
		if !m.table.Track(tp("a", i), scanner.FileIdentity{}, since, deadline.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("setup: entry %d refused", i)
		}
	}
	starve(m, since)
	return m
}

func stalledErrors(rec *eventLog) []string {
	recs := rec.find("error", HostMonitorStalled)
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		out = append(out, r.msg)
	}
	return out
}

func TestHostMonitorStalled_key(t *testing.T) {
	if HostMonitorStalled != "host-monitor-stalled" {
		t.Errorf("HostMonitorStalled = %q, want %q", HostMonitorStalled, "host-monitor-stalled")
	}
}

func TestMonitor_stallWindow(t *testing.T) {
	tests := []struct {
		delay time.Duration
		want  time.Duration
	}{
		{0, time.Minute},
		{time.Millisecond, time.Minute},
		{10 * time.Second, time.Minute},
		{20 * time.Second, time.Minute},
		{21 * time.Second, 63 * time.Second},
		{30 * time.Second, 90 * time.Second},
		{time.Hour, 3 * time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.delay.String(), func(t *testing.T) {
			if got := newStallMonitor(t, tt.delay).stallWindow(); got != tt.want {
				t.Errorf("stallWindow() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestMonitor_stallThresholdFollowsTheWindow(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	tests := []struct {
		name    string
		delay   time.Duration
		age     time.Duration
		stalled bool
	}{
		{"floor, just under", time.Millisecond, time.Minute - time.Second, false},
		{"floor, exactly", time.Millisecond, time.Minute, true},
		{"floor, over", time.Millisecond, time.Minute + time.Second, true},
		{"3 delays, under the floor age", 30 * time.Second, time.Minute + 29*time.Second, false},
		{"3 delays, exactly", 30 * time.Second, 90 * time.Second, true},
		{"3 delays, hour", time.Hour, 3*time.Hour - time.Second, false},
		{"3 delays, hour, over", time.Hour, 3*time.Hour + time.Second, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := recordEvents(t)
			m := starvedMonitor(t, tt.delay, now.Add(-tt.age), now.Add(time.Hour))
			m.checkStall(now)
			got := len(stalledErrors(rec)) == 1
			if got != tt.stalled {
				t.Errorf("alert = %t after %v of starvation with a %v delay, want %t", got, tt.age, tt.delay, tt.stalled)
			}
		})
	}
}

func TestMonitor_stallMessages(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	window := time.Minute
	since := now.Add(-window - time.Second)
	tests := []struct {
		name     string
		deadline time.Time
		want     string
	}{
		{
			name:     "earliest deadline passed: the pipeline takes nothing",
			deadline: now.Add(-time.Second),
			want:     "3 file(s) wait for analysis and none was handed to it for 1m1s although files are refused or evicted: the analysis does not take files (check the workers and the detect service)",
		},
		{
			name:     "earliest deadline ahead: evictions before the delay",
			deadline: now.Add(time.Minute),
			want:     "3 file(s) wait for analysis and none was handed to it for 1m1s: files are evicted from the monitoring table before their modification_delay; increase monitoring.max_tracked_memory",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := recordEvents(t)
			logs := captureLogs(t)
			m := starvedMonitor(t, time.Millisecond, since, tt.deadline)
			m.checkStall(now)
			got := stalledErrors(rec)
			if len(got) != 1 || got[0] != tt.want {
				t.Fatalf("events = %q, want [%q]", got, tt.want)
			}
			var errLines int
			for _, l := range logs.snapshot() {
				if l.msg == tt.want {
					if l.level != slog.LevelError {
						t.Errorf("logged at %v, want Error", l.level)
					}
					errLines++
				}
			}
			if errLines != 1 {
				t.Errorf("log lines with the message = %d, want 1", errLines)
			}
		})
	}
}

func TestMonitor_stallMessageRoundsTheDuration(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	rec := recordEvents(t)
	m := starvedMonitor(t, time.Millisecond, now.Add(-5*time.Minute-400*time.Millisecond), now.Add(time.Hour))
	m.checkStall(now)
	got := stalledErrors(rec)
	if len(got) != 1 || !strings.Contains(got[0], "for 5m0s:") {
		t.Errorf("events = %q, want a duration rounded to the second (5m0s)", got)
	}
}

func TestMonitor_stallEventsAreRaisedOnTransitionsOnly(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	rec := recordEvents(t)
	logs := captureLogs(t)
	m := starvedMonitor(t, time.Millisecond, now.Add(-2*time.Minute), now.Add(time.Hour))

	m.checkStall(now)
	if got := len(stalledErrors(rec)); got != 1 {
		t.Fatalf("errors after the first check = %d, want 1", got)
	}
	for i := 1; i <= 5; i++ {
		m.checkStall(now.Add(time.Duration(i) * 2 * time.Minute))
	}
	if got := len(stalledErrors(rec)); got != 1 {
		t.Errorf("errors while still stalled = %d, want 1 (true -> true pushes nothing)", got)
	}
	if got := len(rec.find("resolution", HostMonitorStalled)); got != 0 {
		t.Errorf("resolutions while stalled = %d, want 0", got)
	}

	if _, _, ok := m.table.PopDue(now.Add(2 * time.Hour)); !ok {
		t.Fatal("an entry is due")
	}
	m.checkStall(now.Add(20 * time.Minute))
	res := rec.find("resolution", HostMonitorStalled)
	if len(res) != 1 || res[0].msg != stallResolutionMsg {
		t.Fatalf("resolutions = %+v, want one %q", res, stallResolutionMsg)
	}
	for i := 1; i <= 5; i++ {
		m.checkStall(now.Add(20*time.Minute + time.Duration(i)*2*time.Minute))
	}
	if got := len(rec.find("resolution", HostMonitorStalled)); got != 1 {
		t.Errorf("resolutions after more healthy checks = %d, want 1 (false -> false pushes nothing)", got)
	}
	if got := len(stalledErrors(rec)); got != 1 {
		t.Errorf("errors = %d, want 1", got)
	}
	for _, l := range logs.snapshot() {
		if l.msg == stallResolutionMsg && l.level != slog.LevelInfo {
			t.Errorf("resolution logged at %v, want Info", l.level)
		}
	}
}

func TestMonitor_stallCanRaiseAgainAfterItsResolution(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	rec := recordEvents(t)
	m := starvedMonitor(t, time.Millisecond, now.Add(-2*time.Minute), now.Add(time.Hour))
	m.checkStall(now)
	if _, _, ok := m.table.PopDue(now.Add(2 * time.Hour)); !ok {
		t.Fatal("an entry is due")
	}
	m.checkStall(now.Add(2 * time.Minute))
	starve(m, now.Add(3*time.Minute))
	m.checkStall(now.Add(6 * time.Minute))
	if got := len(stalledErrors(rec)); got != 2 {
		t.Errorf("errors = %d, want a second alert after the resolution", got)
	}
}

func TestMonitor_noStallWithoutWaitingFiles(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	rec := recordEvents(t)
	m := newStallMonitor(t, time.Millisecond)
	starve(m, now.Add(-time.Hour))
	m.checkStall(now)
	if got := len(rec.find("error", HostMonitorStalled)); got != 0 {
		t.Errorf("errors = %d for a table without waiting entry, want 0", got)
	}
}

func TestMonitor_noStallWithoutRefusalNorEviction(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	rec := recordEvents(t)
	m := starvedMonitor(t, time.Millisecond, now.Add(-time.Hour), now.Add(-time.Minute))
	starve(m, time.Time{})
	m.checkStall(now)
	if got := len(rec.find("error", HostMonitorStalled)); got != 0 {
		t.Errorf("errors = %d for files due and no refusal, want 0", got)
	}
}

func TestMonitor_stallBigFileRewrittenWithoutPressureRaisesNothing(t *testing.T) {
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	const modDelay = 30 * time.Second
	rec := recordEvents(t)
	m := newStallMonitor(t, modDelay)
	window := m.stallWindow()
	path := tp("a", 1)
	end := start.Add(3 * window)
	for i, at := 0, start; !at.After(end); i, at = i+1, at.Add(5*time.Second) {
		if !m.table.Track(path, scanner.FileIdentity{Size: int64(i + 1)}, at, at.Add(modDelay)) {
			t.Fatalf("rewrite %d refused", i)
		}
		m.checkStall(at)
	}
	m.checkStall(end.Add(minReportInterval))
	if got := len(rec.find("error", HostMonitorStalled)); got != 0 {
		t.Errorf("errors = %d after a file rewritten during 3 windows, want 0", got)
	}
}

// A callback that never returns: files wait past their deadline, the table is
// full and drops keep coming.
func TestMonitor_blockedPipelineRaisesOneAlertThenOneResolution(t *testing.T) {
	rec := recordEvents(t)
	root := t.TempDir()
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	cb := func(string, scanner.FileIdentity) (bool, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return true, nil
	}
	m, err := NewMonitor(cb, Config{
		MaxTrackedBytes: 4000,
		ModDelay:        sdk.Duration(time.Millisecond),
		DisableWatcher:  true,
		Period:          sdk.Duration(time.Hour),
		Watched:         []string{root},
	})
	if err != nil {
		t.Fatal(err)
	}
	var released bool
	unblock := func() {
		if !released {
			released = true
			close(release)
		}
	}
	t.Cleanup(func() {
		unblock()
		if e := m.Close(); e != nil {
			t.Errorf("Close() error = %v", e)
		}
	})
	m.Start()

	drop := func(i int) {
		p := filepath.Join(root, "alice", fmt.Sprintf("file%03d.bin", i))
		writeTestFile(t, p)
		m.discover(p, true, false)
	}
	drop(0)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the callback was never reached")
	}
	n := 1
	for ; n < 500 && m.table.Stall().StarvedSince.IsZero(); n++ {
		drop(n)
	}
	info := m.table.Stall()
	if info.StarvedSince.IsZero() || info.Waiting == 0 {
		t.Fatalf("setup: the table was never refused (Stall() = %+v after %d drops)", info, n)
	}
	waitStall(t, 5*time.Second, "the earliest deadline to pass", func() bool { return m.table.Stall().NextDeadline.Before(time.Now()) })

	base := time.Now()
	m.checkStall(base.Add(2 * time.Minute))
	errs := stalledErrors(rec)
	if len(errs) != 1 || !strings.Contains(errs[0], "the analysis does not take files") {
		t.Fatalf("alerts = %q, want one advising that the analysis does not take files", errs)
	}
	for i := 2; i <= 6; i++ {
		drop(n + i)
		m.checkStall(base.Add(time.Duration(2*i) * time.Minute))
	}
	if got := len(stalledErrors(rec)); got != 1 {
		t.Errorf("alerts = %d while the pipeline stays blocked, want 1", got)
	}
	if got := len(rec.find("resolution", HostMonitorStalled)); got != 0 {
		t.Errorf("resolutions = %d while blocked, want 0", got)
	}

	unblock()
	waitStall(t, 5*time.Second, "the table to hand its files to analysis", func() bool {
		return m.table.Stall().StarvedSince.IsZero()
	})
	m.checkStall(base.Add(time.Hour))
	m.checkStall(base.Add(2 * time.Hour))
	if got := len(rec.find("resolution", HostMonitorStalled)); got != 1 {
		t.Errorf("resolutions = %d after the callback was released, want 1", got)
	}
	if got := len(stalledErrors(rec)); got != 1 {
		t.Errorf("alerts = %d, want still 1", got)
	}
}

func waitStall(t *testing.T, limit time.Duration, what string, cond func() bool) {
	t.Helper()
	end := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(end) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestMonitor_stallResolutionTextFollowsWhatWaits(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	tests := []struct {
		name  string
		pops  int
		want  string
		other string
	}{
		{"files still wait", 1, stallResolutionMsg, "no file waits"},
		{"nothing waits any more", 3, "no file waits for analysis any more", "handed to analysis again"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := recordEvents(t)
			m := starvedMonitor(t, time.Millisecond, now.Add(-2*time.Minute), now.Add(time.Hour))
			m.checkStall(now)
			for range tt.pops {
				if _, _, ok := m.table.PopDue(now.Add(2 * time.Hour)); !ok {
					t.Fatal("an entry is due")
				}
			}
			m.checkStall(now.Add(time.Minute))
			res := rec.find("resolution", HostMonitorStalled)
			if len(res) != 1 || res[0].msg != tt.want {
				t.Fatalf("resolutions = %+v, want one %q", res, tt.want)
			}
		})
	}
}

func TestMonitor_closePushesTheResolutionOfAStalledTable(t *testing.T) {
	now := time.Now()
	rec := recordEvents(t)
	m := starvedMonitor(t, time.Millisecond, now.Add(-2*time.Minute), now.Add(time.Hour))
	m.checkStall(now)
	if got := len(stalledErrors(rec)); got != 1 {
		t.Fatalf("setup: alerts = %d, want 1", got)
	}
	m.Start()
	if err := m.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	res := rec.find("resolution", HostMonitorStalled)
	if len(res) != 1 {
		t.Fatalf("resolutions after Close = %d, want exactly 1", len(res))
	}
	if want := "the monitor stopped: files are no longer watched for a stall"; res[0].msg != want {
		t.Errorf("resolution at Close = %q, want %q", res[0].msg, want)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	if got := len(rec.find("resolution", HostMonitorStalled)); got != 1 {
		t.Errorf("resolutions after a second Close = %d, want still 1", got)
	}
}

func TestMonitor_closeOfAHealthyMonitorPushesNothing(t *testing.T) {
	rec := recordEvents(t)
	m := newStallMonitor(t, time.Millisecond)
	m.stallTick = 5 * time.Millisecond
	m.Start()
	time.Sleep(30 * time.Millisecond)
	if err := m.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if got := len(rec.find("resolution", HostMonitorStalled)) + len(stalledErrors(rec)); got != 0 {
		t.Errorf("events = %d for a monitor that never stalled, want 0", got)
	}
}

func TestMonitor_closeReturnsPromptlyAndPushesNothingAfterwards(t *testing.T) {
	rec := recordEvents(t)
	m := newStallMonitor(t, time.Millisecond)
	m.stallTick = 5 * time.Millisecond
	m.Start()
	start := time.Now()
	if err := m.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("Close() took %v, want less than 1s", d)
	}
	starve(m, time.Now().Add(-time.Hour))
	m.table.Track(tp("a", 1), scanner.FileIdentity{}, time.Now(), time.Now().Add(time.Hour))
	time.Sleep(50 * time.Millisecond)
	if got := len(stalledErrors(rec)); got != 0 {
		t.Errorf("alerts after Close = %d, want 0: the watcher must be stopped", got)
	}
}

// The timings are shortened through stallTick and stallMin; the logic is the
// one of production, run by Start.
func TestMonitor_blockedPipelineIsReportedByTheRunningMonitor(t *testing.T) {
	rec := recordEvents(t)
	root := t.TempDir()
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	cb := func(string, scanner.FileIdentity) (bool, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return true, nil
	}
	m, err := NewMonitor(cb, Config{
		MaxTrackedBytes: 4000,
		ModDelay:        sdk.Duration(time.Millisecond),
		DisableWatcher:  true,
		Period:          sdk.Duration(time.Hour),
		Watched:         []string{root},
	})
	if err != nil {
		t.Fatal(err)
	}
	m.stallTick = 20 * time.Millisecond
	m.stallMin = 100 * time.Millisecond
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(func() {
		unblock()
		if e := m.Close(); e != nil {
			t.Errorf("Close() error = %v", e)
		}
	})
	m.Start()

	end := time.Now().Add(10 * time.Second)
	for i := 0; len(stalledErrors(rec)) == 0; i++ {
		if time.Now().After(end) {
			t.Fatal("no alert after 10s of blocked pipeline and continuous drops")
		}
		p := filepath.Join(root, "alice", fmt.Sprintf("file%06d.bin", i))
		writeTestFile(t, p)
		m.discover(p, true, false)
		if i == 0 {
			<-entered
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := stalledErrors(rec); len(got) != 1 || !strings.Contains(got[0], "the analysis does not take files") {
		t.Fatalf("alerts = %q, want one advising that the analysis does not take files", got)
	}
	time.Sleep(10 * m.stallTick)
	if got := len(stalledErrors(rec)); got != 1 {
		t.Errorf("alerts = %d while the pipeline stays blocked, want 1", got)
	}
	unblock()
	waitStall(t, 10*time.Second, "the resolution", func() bool {
		return len(rec.find("resolution", HostMonitorStalled)) > 0
	})
	time.Sleep(10 * m.stallTick)
	if got := len(rec.find("resolution", HostMonitorStalled)); got != 1 {
		t.Errorf("resolutions = %d, want 1", got)
	}
	if got := len(stalledErrors(rec)); got != 1 {
		t.Errorf("alerts = %d, want 1", got)
	}
	start := time.Now()
	if err := m.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("Close() took %v, want less than 1s", d)
	}
	n := len(rec.find("resolution", HostMonitorStalled)) + len(stalledErrors(rec))
	time.Sleep(10 * m.stallTick)
	if got := len(rec.find("resolution", HostMonitorStalled)) + len(stalledErrors(rec)); got != n {
		t.Errorf("events after Close = %d, want %d", got, n)
	}
}
