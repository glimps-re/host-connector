//go:build linux

package handler

import (
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

type ctimeInfo struct {
	fs.FileInfo
	sys any
}

func (c ctimeInfo) Sys() any { return c.sys }

// ctimeSource is the change time the fake stat reports; the zero value makes
// Sys() nil, like a platform that has none.
type ctimeSource struct{ ns atomic.Int64 }

func (c *ctimeSource) set(t time.Time) {
	if t.IsZero() {
		c.ns.Store(0)
		return
	}
	c.ns.Store(t.UnixNano())
}

func (c *ctimeSource) stat(path string) (fs.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	ns := c.ns.Load()
	if ns == 0 {
		return ctimeInfo{FileInfo: info}, nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return info, nil
	}
	cp := *st
	cp.Ctim = syscall.NsecToTimespec(ns)
	return ctimeInfo{FileInfo: info, sys: &cp}, nil
}

func newCtimeMonitor(t *testing.T, delay time.Duration, ct *ctimeSource) (*Monitor, func() map[string]seenFile) {
	t.Helper()
	m, seen := newIdentityMonitor(t, Config{PreScan: true, ModDelay: sdk.Duration(delay), DisableWatcher: true, Period: sdk.Duration(time.Hour)})
	m.stat = ct.stat
	return m, seen
}

func TestMonitor_changeTimeDecidesTheDeadlineAtDiscovery(t *testing.T) {
	const delay = 10 * time.Second
	tests := []struct {
		name      string
		ctimeAge  time.Duration
		noCtime   bool
		wantFast  bool
		fileMtime time.Time
	}{
		{name: "old change time", ctimeAge: time.Hour, wantFast: true},
		{name: "old change time, old modification time", ctimeAge: time.Hour, wantFast: true, fileMtime: time.Now().Add(-time.Hour)},
		{name: "just inside the margin", ctimeAge: delay + ctimeSkewMargin - 5*time.Second},
		{name: "recent change time", ctimeAge: time.Second},
		{name: "recent change time, old modification time (cp -p)", ctimeAge: time.Second, fileMtime: time.Now().Add(-24 * time.Hour)},
		{name: "change time in the future", ctimeAge: -time.Hour},
		{name: "no change time", noCtime: true},
		{name: "no change time, old modification time", noCtime: true, fileMtime: time.Now().Add(-24 * time.Hour)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			file := filepath.Join(root, "f.bin")
			writeTestFile(t, file)
			if !tt.fileMtime.IsZero() {
				if err := os.Chtimes(file, tt.fileMtime, tt.fileMtime); err != nil {
					t.Fatal(err)
				}
			}
			ct := &ctimeSource{}
			if !tt.noCtime {
				ct.set(time.Now().Add(-tt.ctimeAge))
			}
			m, seen := newCtimeMonitor(t, delay, ct)
			m.Start()
			start := time.Now()
			if err := m.Add(root); err != nil {
				t.Fatal(err)
			}
			if tt.wantFast {
				waitFor(t, "a file whose change time is old to be handed over", func() bool { return len(seen()) == 1 })
				if got := seen()[file].at.Sub(start); got >= time.Second {
					t.Errorf("handed over after %v, want under 1s: its change time proves it stable", got)
				}
				return
			}
			var tracked trackedFile
			waitFor(t, "the file to be tracked", func() bool {
				var ok bool
				tracked, ok = m.table.Get(file)
				return ok
			})
			if tracked.deadline.Before(start.Add(delay)) {
				t.Errorf("deadline %v is %v after the start, want at least the delay %v", tracked.deadline, tracked.deadline.Sub(start), delay)
			}
			time.Sleep(300 * time.Millisecond)
			if n := len(seen()); n != 0 {
				t.Errorf("handed over %d times before the delay", n)
			}
		})
	}
}

func TestMonitor_changedFileWithARecentChangeTimeWaitsTheDelayAtProcessDue(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "f.bin")
	writeTestFile(t, file)
	const delay = 600 * time.Millisecond
	ct := &ctimeSource{}
	ct.set(time.Now())
	m, seen := newCtimeMonitor(t, delay, ct)
	m.Start()
	if err := m.Add(root); err != nil {
		t.Fatal(err)
	}
	var tracked trackedFile
	waitFor(t, "the file to be tracked", func() bool {
		var ok bool
		tracked, ok = m.table.Get(file)
		return ok
	})
	first := tracked.deadline
	ct.set(time.Now().Add(time.Nanosecond))
	waitFor(t, "the changed file to be tracked again", func() bool {
		tf, ok := m.table.Get(file)
		return ok && tf.deadline.After(first)
	})
	waitFor(t, "the file to be handed over", func() bool { return len(seen()) == 1 })
	if got := seen()[file].at.Sub(first); got < delay-50*time.Millisecond {
		t.Errorf("handed over %v after the first deadline, want at least %v: a changed file restarts the delay", got, delay)
	}
}

func TestMonitor_changedFileWithAnOldChangeTimeIsHandedOverAtProcessDue(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "f.bin")
	writeTestFile(t, file)
	const delay = 2 * time.Second
	ct := &ctimeSource{}
	ct.set(time.Now())
	m, seen := newCtimeMonitor(t, delay, ct)
	m.Start()
	start := time.Now()
	if err := m.Add(root); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the file to be tracked", func() bool { _, ok := m.table.Get(file); return ok })
	ct.set(time.Now().Add(-time.Hour))
	waitFor(t, "the file to be handed over", func() bool { return len(seen()) == 1 })
	if got := seen()[file].at.Sub(start); got >= delay+delay/2 {
		t.Errorf("handed over %v after the start, want about the first deadline %v: a change time that proves stability must not wait a second delay", got, delay)
	}
}

func TestMonitor_fileDoneWaitsTheDelayForAFileChangedWhileSubmitted(t *testing.T) {
	const delay = 10 * time.Second
	tests := []struct {
		name     string
		ctimeAge time.Duration
		wantWait bool
	}{
		{name: "recent change time", ctimeAge: time.Second, wantWait: true},
		{name: "change time in the future", ctimeAge: -time.Hour, wantWait: true},
		{name: "old change time", ctimeAge: time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			file := filepath.Join(root, "f.bin")
			writeTestFile(t, file)
			ct := &ctimeSource{}
			ct.set(time.Now().Add(-time.Hour))
			m, seen := newCtimeMonitor(t, delay, ct)
			m.Start()
			if err := m.Add(root); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "the file to be handed over", func() bool { return len(seen()) == 1 })
			submitted := seen()[file].id

			ct.set(time.Now().Add(-tt.ctimeAge))
			before := time.Now()
			m.FileDone(scanner.FileOutcome{Location: file, Kind: scanner.OutcomeFinal, Identity: submitted})
			tf, ok := m.table.Get(file)
			if !ok {
				t.Fatal("the changed file is no longer tracked")
			}
			if tt.wantWait {
				if tf.deadline.Before(before.Add(delay)) {
					t.Errorf("deadline %v is %v after FileDone, want at least %v", tf.deadline, tf.deadline.Sub(before), delay)
				}
				return
			}
			if tf.deadline.After(before.Add(time.Second)) {
				t.Errorf("deadline %v is %v after FileDone, want about now: its change time proves it stable", tf.deadline, tf.deadline.Sub(before))
			}
			info, err := ct.stat(file)
			if err != nil {
				t.Fatal(err)
			}
			want := scanner.IdentityOf(info)
			waitFor(t, "the reopened file to be handed over again with its new identity", func() bool { return seen()[file].id.Equal(want) })
			if got := seen()[file].at.Sub(before); got >= time.Second {
				t.Errorf("handed over again %v after FileDone, want under 1s", got)
			}
		})
	}
}
