//go:build linux

package handler

import (
	"fmt"
	"hash/maphash"
	"path/filepath"
	"testing"
	"time"
)

func TestStateMonitor_shareLargerThanTheTableIsAnalyzedOnce(t *testing.T) {
	r := newStateRig(t)
	r.fake = newFakeBinding()
	const capacity, files, rescans = 30, 90, 5
	probe := filepath.Join(r.owner, "f00")
	r.maxBytes = capacity*fileCost(probe) + ownerCost(r.owner)
	paths := r.writeN(files)
	r.start([32]byte{}, 0)
	for i := range rescans {
		r.round()
		if i == 0 && len(r.counts) == 0 {
			t.Fatal("nothing analyzed by the first rescan")
		}
	}
	r.assertCounts(1, paths...)
	if len(r.fake.rows) != files {
		t.Errorf("the store holds %d rows, want %d", len(r.fake.rows), files)
	}
	if rep := r.mon.table.TakePressure(); rep.DoneEvicted != 0 {
		t.Errorf("%d done entries counted as lost, want 0 in database mode", rep.DoneEvicted)
	}
}

func TestStateMonitor_reanalysisFollowsReanalyzePeriod(t *testing.T) {
	r := newStateRig(t)
	r.fake = newFakeBinding()
	const (
		period = 10 * time.Hour
		files  = 20
		rounds = 60
	)
	paths := r.writeN(files)
	r.start([32]byte{}, period)
	for range rounds {
		r.round()
	}
	spread := map[time.Duration]bool{}
	for _, p := range paths {
		times := r.at[p]
		if len(times) < 4 {
			t.Fatalf("%s analyzed %d times in %d rescans, want about one per period", filepath.Base(p), len(times), rounds)
		}
		for i := 1; i < len(times); i++ {
			gap := times[i].Sub(times[i-1])
			spread[gap] = true
			if gap < period*8/10 || gap > period+r.step {
				t.Errorf("%s: analyzed again after %v, want within [%v, %v]", filepath.Base(p), gap, period*8/10, period+r.step)
			}
		}
	}
	if len(spread) < 2 {
		t.Errorf("every reanalysis came after the same delay %v: the due dates are not spread", spread)
	}
}

func TestStateMonitor_withoutReanalyzePeriodAFileIsAnalyzedOnce(t *testing.T) {
	r := newStateRig(t)
	r.fake = newFakeBinding()
	paths := r.writeN(10)
	r.start([32]byte{}, 0)
	for range 30 {
		r.round()
	}
	r.assertCounts(1, paths...)
}

func TestReanalyzeDue_cappedPeriodNeverDueEarly(t *testing.T) {
	seed := maphash.MakeSeed()
	analyzed := time.Unix(1_000_000, 0)
	for i := range 10_000 {
		p := fmt.Sprintf("/in/u%d/file%d", i%13, i)
		if reanalyzeDue(analyzed, analyzed.Add(time.Hour), maxReanalyzePeriod, p, seed) {
			t.Fatalf("%s is due one hour after its analysis with a period of %v", p, maxReanalyzePeriod)
		}
	}
}

func TestFileTable_requeueOfAStoredEntryTouchesNeitherTheStoreNorTheDoneList(t *testing.T) {
	now := time.Unix(5000, 0)
	later := now.Add(48 * time.Hour)
	sink := newLogSink()
	limit := 3*fileCost(tp("a", 1)) + ownerCost("/in/a")
	tab := newStateTable(limit, sink, 0)
	changing, other, third, fourth := tp("a", 1), tp("a", 2), tp("a", 3), tp("a", 4)
	completeFinal(t, tab, changing, ident(1), now)
	completeFinal(t, tab, other, ident(2), now)
	if len(sink.rows) != 2 {
		t.Fatalf("setup: %d rows, want 2", len(sink.rows))
	}
	events := len(sink.events)

	if !tab.Track(changing, ident(11), now, now) {
		t.Fatal("the changed file was refused")
	}
	clock := later
	for i := range 3 {
		got, _, ok := tab.PopDue(clock)
		if !ok || got != changing {
			t.Fatalf("PopDue() = %q, %t, want %q", got, ok, changing)
		}
		_, reopened := tab.Finish(changing, finishArgs{Now: clock, Base: time.Minute, Submitted: ident(11 + i), Current: ident(12 + i)})
		if !reopened {
			t.Fatalf("Finish %d did not reopen the entry", i)
		}
		clock = clock.Add(48 * time.Hour)
	}
	if got, _, ok := tab.PopDue(clock); !ok || got != changing {
		t.Fatalf("PopDue() = %q, %t, want %q", got, ok, changing)
	}
	tab.Requeue(changing, ident(30), clock, clock)
	later = clock

	if got := sink.events[events:]; len(got) != 0 {
		t.Errorf("reopening and requeuing a stored entry wrote %+v", got)
	}
	if f, ok := tab.Get(changing); !ok || f.phase != phaseWaiting {
		t.Fatalf("entry = %+v, %t; want a waiting entry", f, ok)
	}
	if phaseSet(tab, phaseDone)[changing] {
		t.Error("a waiting entry is in the done list")
	}

	if !tab.Track(third, ident(3), later, later.Add(time.Hour)) || !tab.Track(fourth, ident(4), later, later.Add(time.Hour)) {
		t.Fatal("a stored done entry must make room")
	}
	if _, ok := tab.Get(other); ok {
		t.Error("the other stored done entry was kept: it must be evicted before the entry being analyzed")
	}
	if _, ok := tab.Get(changing); !ok {
		t.Error("the entry being analyzed was evicted before a stored done entry")
	}
	if got := sink.events[events:]; len(got) != 0 {
		t.Errorf("an eviction wrote %+v", got)
	}
	if rep := tab.TakePressure(); rep.DoneEvicted != 0 || rep.Refused != 0 {
		t.Errorf("pressure = %+v", rep)
	}
	checkConsistency(t, tab)
}
