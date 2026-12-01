package handler

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

// noWorkPending tells that no entry waits for its deadline or is being analyzed.
func noWorkPending(tab *fileTable) bool {
	tab.mu.Lock()
	defer tab.mu.Unlock()
	for _, f := range tab.files {
		if f.phase == phaseWaiting || f.phase == phaseSubmitted {
			return false
		}
	}
	return true
}

// checkCursorBytes verifies that the memory counted for the cursors is the sum
// of their cost and stays within the budget.
func checkCursorBytes(t *testing.T, tab *fileTable) {
	t.Helper()
	var sum int64
	for owner := range tab.cursors {
		sum += cursorCost(owner)
	}
	if sum != tab.cursorBytes {
		t.Fatalf("cursorBytes = %d, the cursors cost %d", tab.cursorBytes, sum)
	}
	if tab.cursorBytes > tab.cursorBudget {
		t.Fatalf("cursorBytes = %d, over the budget %d", tab.cursorBytes, tab.cursorBudget)
	}
}

// A share of 120 files in a table of 40 entries, rescans driven by the test:
// every file is submitted in a bounded number of rescans, and a file created
// meanwhile is submitted by its event, without waiting for the rotation.
func TestMonitor_shareThreeTimesTheTableIsAnalyzedByRotation(t *testing.T) {
	root := t.TempDir()
	const (
		capacity = 40
		files    = 120
	)
	paths := make([]string, files)
	for i := range paths {
		paths[i] = filepath.Join(root, "share", fmt.Sprintf("f%03d.bin", i))
		writeTestFile(t, paths[i])
	}
	limit := ownerCost(filepath.Join(root, "share")) + capacity*fileCost(paths[0])
	om := newOutcomeMonitor(t, Config{
		MaxTrackedBytes: limit,
		ModDelay:        sdk.Duration(time.Millisecond),
		Period:          sdk.Duration(time.Hour),
		Watched:         []string{root},
	}, final)
	om.Start()
	if err := om.Add(root); err != nil {
		t.Fatal(err)
	}
	covered := func() bool {
		for _, p := range paths {
			if om.count(p) == 0 {
				return false
			}
		}
		return true
	}
	const maxRescans = 2 * (files/capacity + 1)
	rescans := 0
	for ; !covered(); rescans++ {
		if rescans >= maxRescans {
			t.Fatalf("after %d rescans some files were never submitted", rescans)
		}
		om.rescan()
		waitFor(t, "the analysis of the tracked files", func() bool { return noWorkPending(om.table) })
	}

	fresh := filepath.Join(root, "share", "new.bin")
	writeTestFile(t, fresh)
	waitFor(t, "the new file, submitted by its event", func() bool { return om.count(fresh) > 0 })
}

// Before its resume point a rescan must not evict, for the files it meets, the
// done entries of their own owner: they belong to the files after the point,
// which the previous rescans could not admit. Past the point, and at the next
// rescan, which starts again from the first file, they may.
func TestMonitor_rescanLeavesTheDoneEntriesToTheFilesAfterItsResumePoint(t *testing.T) {
	root := t.TempDir()
	const (
		capacity = 6
		files    = 12
	)
	paths := make([]string, files)
	for i := range paths {
		paths[i] = filepath.Join(root, "share", fmt.Sprintf("f%02d.bin", i))
		writeTestFile(t, paths[i])
	}
	m := newBareMonitor(t, func(string, scanner.FileIdentity) (bool, error) { return true, nil }, Config{
		MaxTrackedBytes: ownerCost(filepath.Join(root, "share")) + capacity*fileCost(paths[0]),
		ModDelay:        sdk.Duration(time.Hour),
		DisableWatcher:  true,
		Period:          sdk.Duration(time.Hour),
		Watched:         []string{root},
	})
	if err := m.Add(root); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, p := range paths[capacity:] {
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		m.table.Track(p, scanner.IdentityOf(info), now, now)
	}
	if got := finishDue(m.table, now, nil); got != capacity {
		t.Fatalf("setup: %d entries finished, want %d", got, capacity)
	}
	setResume(m.table, filepath.Join(root, "share"), paths[capacity])
	checkConsistency(t, m.table)
	checkCursorBytes(t, m.table)

	m.rescan()
	checkConsistency(t, m.table)
	checkCursorBytes(t, m.table)
	for _, p := range paths[:capacity] {
		if _, ok := m.table.Get(p); ok {
			t.Errorf("%s, met before the resume point, was admitted by evicting a done entry of its owner", p)
		}
	}
	for _, p := range paths[capacity:] {
		if _, ok := m.table.Get(p); !ok {
			t.Errorf("%s, after the resume point, lost its entry", p)
		}
	}

	m.rescan()
	checkConsistency(t, m.table)
	checkCursorBytes(t, m.table)
	if _, ok := m.table.Get(paths[0]); !ok {
		t.Error("the next rescan starts again from the first file: it must be admitted")
	}
}

// Events and the analysis run while a rescan walks: only the rescan goroutine
// may touch the cursors, whatever the others do (run with -race).
func TestMonitor_eventsAndAnalysisDuringRescansLeaveTheCursorsAlone(t *testing.T) {
	root := t.TempDir()
	const (
		capacity = 10
		files    = 40
	)
	for i := range files {
		writeTestFile(t, filepath.Join(root, "share", fmt.Sprintf("f%03d.bin", i)))
	}
	om := newOutcomeMonitor(t, Config{
		MaxTrackedBytes: ownerCost(filepath.Join(root, "share")) + capacity*fileCost(filepath.Join(root, "share", "f000.bin")),
		ModDelay:        sdk.Duration(time.Millisecond),
		Period:          sdk.Duration(time.Hour),
		Watched:         []string{root},
	}, final)
	om.Start()
	if err := om.Add(root); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
				if err := os.WriteFile(filepath.Join(root, "share", fmt.Sprintf("e%04d.bin", i)), []byte("content"), 0o600); err != nil {
					t.Errorf("could not write file, error: %v", err)
					return
				}
			}
		}
	})
	var once sync.Once
	stopWriter := func() {
		once.Do(func() {
			close(stop)
			wg.Wait()
		})
	}
	defer stopWriter()
	for range 30 {
		om.rescan()
		time.Sleep(5 * time.Millisecond)
	}
	stopWriter()
	checkConsistency(t, om.table)
	checkCursorBytes(t, om.table)
}
