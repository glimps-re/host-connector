package handler

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

func TestTableFullMessage(t *testing.T) {
	tests := []struct {
		name      string
		rep       pressureReport
		maxBytes  int64
		move      bool
		filesSeen int
		want      []string
		reject    []string
	}{
		{
			name:      "move gives the INPUT advice with the number of done files",
			rep:       pressureReport{Files: 2000, DoneFiles: 1234, Used: mib},
			maxBytes:  mib,
			move:      true,
			filesSeen: 6000,
			want:      []string{"left in INPUT", "(1234 files)", "remove them from INPUT"},
			reject:    []string{"MiB", "increase"},
		},
		{
			name:      "move without walk gives the same advice",
			rep:       pressureReport{Files: 10, DoneFiles: 7, Used: 100},
			maxBytes:  mib,
			move:      true,
			filesSeen: -1,
			want:      []string{"left in INPUT", "(7 files)", "remove them from INPUT"},
			reject:    []string{"MiB"},
		},
		{
			name:      "worked case: 1 MiB for 2000 entries and 6000 files is 4 MiB",
			rep:       pressureReport{Files: 2000, DoneFiles: 2000, Used: mib},
			maxBytes:  mib,
			filesSeen: 6000,
			want:      []string{"6000 files", "about 4 MiB", "monitoring.max_tracked_memory"},
			reject:    []string{"left in INPUT"},
		},
		{
			name:      "the 5/4 margin is applied before the rounding up",
			rep:       pressureReport{Files: 2000, DoneFiles: 2000, Used: mib},
			maxBytes:  mib,
			filesSeen: 4000,
			want:      []string{"4000 files", "about 3 MiB"},
		},
		{
			name:      "an exact multiple is not rounded up twice",
			rep:       pressureReport{Files: 1000, DoneFiles: 1000, Used: mib},
			maxBytes:  mib,
			filesSeen: 4000,
			want:      []string{"4000 files", "about 5 MiB"},
		},
		{
			name:      "never less than the current bound plus 1 MiB",
			rep:       pressureReport{Files: 2000, DoneFiles: 2000, Used: mib},
			maxBytes:  8 * mib,
			filesSeen: 6000,
			want:      []string{"about 9 MiB"},
		},
		{
			name:      "a bound that is not a whole number of MiB is rounded up before the margin",
			rep:       pressureReport{Files: 2000, DoneFiles: 2000, Used: mib},
			maxBytes:  8*mib + 1,
			filesSeen: 6000,
			want:      []string{"about 10 MiB"},
		},
		{
			name:      "walk size unknown gives the advice without a number",
			rep:       pressureReport{Files: 2000, DoneFiles: 2000, Used: mib},
			maxBytes:  mib,
			filesSeen: -1,
			want:      []string{"too small", "increase monitoring.max_tracked_memory"},
			reject:    []string{"MiB", "about", "left in INPUT"},
		},
		{
			name:      "no file seen by the walk gives the advice without a number",
			rep:       pressureReport{Files: 2000, DoneFiles: 2000, Used: mib},
			maxBytes:  mib,
			filesSeen: 0,
			want:      []string{"too small", "increase monitoring.max_tracked_memory"},
			reject:    []string{"MiB", "about"},
		},
		{
			name:      "walk size equal to the tracked files gives no number",
			rep:       pressureReport{Files: 2000, DoneFiles: 2000, Used: mib},
			maxBytes:  mib,
			filesSeen: 2000,
			want:      []string{"too small", "increase monitoring.max_tracked_memory"},
			reject:    []string{"MiB", "about"},
		},
		{
			name:      "walk size under the tracked files gives no number",
			rep:       pressureReport{Files: 2000, DoneFiles: 2000, Used: mib},
			maxBytes:  mib,
			filesSeen: 1500,
			want:      []string{"too small", "increase monitoring.max_tracked_memory"},
			reject:    []string{"MiB", "about"},
		},
		{
			name:      "an empty table does not divide by zero",
			rep:       pressureReport{},
			maxBytes:  mib,
			filesSeen: 100,
			want:      []string{"too small", "increase monitoring.max_tracked_memory"},
			reject:    []string{"MiB", "about", "NaN", "Inf"},
		},
		{
			name:      "a very large share stays a positive number",
			rep:       pressureReport{Files: 1000, DoneFiles: 1000, Used: 500 * 1000},
			maxBytes:  mib,
			filesSeen: 1_000_000_000,
			want:      []string{"1000000000 files", "about 596047 MiB"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tableFullMessage(tt.rep, tt.maxBytes, tt.move, tt.filesSeen)
			for _, w := range tt.want {
				if !strings.Contains(got, w) {
					t.Errorf("message %q does not contain %q", got, w)
				}
			}
			for _, r := range tt.reject {
				if strings.Contains(got, r) {
					t.Errorf("message %q contains %q", got, r)
				}
			}
			if strings.ContainsAny(got, "\n") || strings.Contains(got, "%!") {
				t.Errorf("message %q is not a clean single line", got)
			}
		})
	}
}

// fillWithDone makes the table of m hold only done entries: the first rescan
// fills it, every tracked file is processed, and the next rescan finds the
// files that did not fit.
func tableFullConfig(root string, move bool) Config {
	return Config{
		MaxTrackedBytes: 4000,
		ModDelay:        sdk.Duration(time.Millisecond),
		DisableWatcher:  true,
		Period:          sdk.Duration(time.Hour),
		Watched:         []string{root},
		moveProcessed:   move,
	}
}

func finishAll(m *Monitor) {
	for {
		p, _, ok := m.table.PopDue(time.Now().Add(time.Hour))
		if !ok {
			return
		}
		m.table.Done(p, time.Time{}, 1)
	}
}

func fillWithDone(t *testing.T, m *Monitor, root string) {
	t.Helper()
	m.paths.Store(root, struct{}{})
	m.rescan()
	finishAll(m)
}

func writeOwnerFiles(t *testing.T, root string, owners []string, perOwner int) {
	t.Helper()
	for _, o := range owners {
		for i := range perOwner {
			writeTestFile(t, filepath.Join(root, o, fmt.Sprintf("f%02d.bin", i)))
		}
	}
}

func tableFullErrors(rec *eventLog) []string {
	recs := rec.find("error", HostMonitorTableFull)
	msgs := make([]string, 0, len(recs))
	for _, r := range recs {
		msgs = append(msgs, r.msg)
	}
	return msgs
}

var doneCountRE = regexp.MustCompile(`\((\d+) files\)`)

func TestMonitor_tableFullEventFollowsTheMoveAndTheWalk(t *testing.T) {
	const perOwner = 30
	owners := []string{"alice", "bob", "carol", "dave"}
	tests := []struct {
		name   string
		move   bool
		owners []string
		want   []string
		reject []string
	}{
		{
			name:   "four equal owners without move: the size advice with the walk count",
			owners: owners,
			want:   []string{fmt.Sprintf("too small for the %d files monitored", len(owners)*perOwner), "about 2 MiB"},
			reject: []string{"left in INPUT"},
		},
		{
			name:   "four equal owners with move: the INPUT advice",
			move:   true,
			owners: owners,
			want:   []string{"full of processed files left in INPUT", "remove them from INPUT"},
			reject: []string{"MiB", "increase"},
		},
		{
			name:   "one owner without move",
			owners: owners[:1],
			want:   []string{fmt.Sprintf("too small for the %d files monitored", perOwner), "about 2 MiB"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := recordEvents(t)
			root := t.TempDir()
			writeOwnerFiles(t, root, tt.owners, perOwner)
			m := newBareMonitor(t, func(string, scanner.FileIdentity) (bool, error) { return true, nil }, tableFullConfig(root, tt.move))
			fillWithDone(t, m, root)
			m.rescan()
			msgs := tableFullErrors(rec)
			if len(msgs) != 1 {
				t.Fatalf("table-full events = %q, want exactly one", msgs)
			}
			for _, w := range tt.want {
				if !strings.Contains(msgs[0], w) {
					t.Errorf("message %q does not contain %q", msgs[0], w)
				}
			}
			for _, r := range tt.reject {
				if strings.Contains(msgs[0], r) {
					t.Errorf("message %q contains %q", msgs[0], r)
				}
			}
			count := doneCountRE.FindStringSubmatch(msgs[0])
			if (count != nil) != tt.move {
				t.Fatalf("message %q: the number of done files is expected with move only", msgs[0])
			}
			if count != nil {
				if n, err := strconv.Atoi(count[1]); err != nil || n <= 0 {
					t.Errorf("message %q: the number of done files must be positive", msgs[0])
				}
			}
		})
	}
}

func TestMonitor_tableFullEventOutsideARescanHasNoSizeAdvice(t *testing.T) {
	recordEvents(t)
	root := t.TempDir()
	owners := []string{"alice", "bob"}
	writeOwnerFiles(t, root, owners, 30)
	m := newBareMonitor(t, func(string, scanner.FileIdentity) (bool, error) { return true, nil }, tableFullConfig(root, false))
	fillWithDone(t, m, root)
	for _, o := range owners {
		for i := range 30 {
			m.discover(filepath.Join(root, o, fmt.Sprintf("f%02d.bin", i)), false, false)
		}
	}
	m.repMu.Lock()
	notes := m.collectPressure(time.Now(), -1)
	m.repMu.Unlock()
	for _, n := range notes {
		if n.key != HostMonitorTableFull || n.resolution {
			continue
		}
		if strings.Contains(n.msg, "MiB") || strings.Contains(n.msg, "(") {
			t.Errorf("message %q carries a number the event path cannot know", n.msg)
		}
		if !strings.Contains(n.msg, "increase monitoring.max_tracked_memory") {
			t.Errorf("message %q lacks the size advice", n.msg)
		}
		return
	}
	t.Fatalf("notes = %+v, want a table-full event", notes)
}

// Serial: recordEvents replaces the event handler of the package.
func TestMonitor_tableFullResolutionIsSentOnceWhenTheTableEmpties(t *testing.T) {
	rec := recordEvents(t)
	root := t.TempDir()
	writeOwnerFiles(t, root, []string{"alice", "bob"}, 30)
	m := newBareMonitor(t, func(string, scanner.FileIdentity) (bool, error) { return true, nil }, tableFullConfig(root, false))
	fillWithDone(t, m, root)
	m.rescan()
	if got := len(tableFullErrors(rec)); got != 1 {
		t.Fatalf("table-full events = %d, want 1", got)
	}
	m.rescan()
	m.rescan()
	if got := len(rec.find("resolution", HostMonitorTableFull)); got != 1 {
		t.Errorf("table-full resolutions = %d after quiet rescans, want 1", got)
	}
	if got := len(tableFullErrors(rec)); got != 1 {
		t.Errorf("table-full events = %d, want the event not repeated", got)
	}
}

func TestMonitor_tableFullOfFilesLeftInInputByFourEqualOwnersRaisesAnEvent(t *testing.T) {
	rec := recordEvents(t)
	root := t.TempDir()
	writeOwnerFiles(t, root, []string{"alice", "bob", "carol", "dave"}, 30)
	om := newOutcomeMonitor(t, Config{
		MaxTrackedBytes: 4000,
		ModDelay:        sdk.Duration(time.Millisecond),
		DisableWatcher:  true,
		Period:          sdk.Duration(10 * time.Millisecond),
		Watched:         []string{root},
	}, final)
	om.Start()
	if err := om.Add(root); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the table-full event", func() bool {
		return len(rec.find("error", HostMonitorTableFull)) > 0
	})
}

func TestApply_theTableFullAdviceFollowsActionsMove(t *testing.T) {
	for _, move := range []bool{false, true} {
		t.Run(fmt.Sprintf("move %t", move), func(t *testing.T) {
			recordEvents(t)
			conf := validConf(t, t.TempDir())
			conf.Actions.Move = move
			h := newRunningHandler(t, conf)
			m, ok := h.monitor.(*Monitor)
			if !ok {
				t.Fatalf("monitor is a %T, want *Monitor", h.monitor)
			}
			if m.move != move {
				t.Errorf("monitor move = %t, want %t as in actions.move", m.move, move)
			}
		})
	}
}

// A table that stays full of processed files is told at every report: the
// operator keeps seeing it until it ends, then one resolution closes it.
func TestMonitor_tableFullIsRaisedAgainWhileTheTableStaysFull(t *testing.T) {
	rec := recordEvents(t)
	root := t.TempDir()
	writeOwnerFiles(t, root, []string{"alice", "bob"}, 30)
	m := newBareMonitor(t, func(string, scanner.FileIdentity) (bool, error) { return true, nil }, tableFullConfig(root, false))
	fillWithDone(t, m, root)
	m.rescan()
	finishAll(m)
	m.rescan()
	if got := len(tableFullErrors(rec)); got != 2 {
		t.Fatalf("table-full events = %d after two reports of a full table, want 2", got)
	}
	m.repMu.Lock()
	full := m.tableFull
	m.repMu.Unlock()
	if !full {
		t.Error("tableFull = false while the table is still full")
	}
	if got := len(rec.find("resolution", HostMonitorTableFull)); got != 0 {
		t.Fatalf("resolutions = %d while the table is full, want 0", got)
	}
	m.rescan()
	if got := len(rec.find("resolution", HostMonitorTableFull)); got != 1 {
		t.Errorf("resolutions = %d after a report without refusal or done eviction, want 1", got)
	}
}

func TestApply_theTableFullAdviceFollowsAReconfigurationOfActionsMove(t *testing.T) {
	recordEvents(t)
	conf := validConf(t, t.TempDir())
	h := newRunningHandler(t, conf)
	for _, move := range []bool{true, false} {
		conf.Actions.Move = move
		if err := h.Configure(t.Context(), rawConf(t, conf)); err != nil {
			t.Fatalf("Configure(move %t) error = %v", move, err)
		}
		h.mu.RLock()
		m, ok := h.monitor.(*Monitor)
		h.mu.RUnlock()
		if !ok {
			t.Fatalf("monitor is a %T, want *Monitor", h.monitor)
		}
		if m.move != move {
			t.Errorf("monitor move = %t after the reconfiguration, want %t", m.move, move)
		}
	}
}
