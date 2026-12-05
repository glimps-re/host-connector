package handler

import (
	"fmt"
	"hash/maphash"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/internal/monitorstate"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

type sinkEvent struct {
	op   string
	path string
	rec  monitorstate.Record
}

// logSink records the calls in order and answers lookups like the store.
type logSink struct {
	events []sinkEvent
	rows   map[string]monitorstate.Record
}

func newLogSink() *logSink { return &logSink{rows: map[string]monitorstate.Record{}} }

func (s *logSink) Put(path string, r monitorstate.Record) {
	s.events = append(s.events, sinkEvent{"put", path, r})
	s.rows[path] = r
}

func (s *logSink) Delete(path string) {
	s.events = append(s.events, sinkEvent{"delete", path, monitorstate.Record{}})
	delete(s.rows, path)
}

func (s *logSink) count(op, path string) int {
	n := 0
	for _, e := range s.events {
		if e.op == op && e.path == path {
			n++
		}
	}
	return n
}

func ident(n int) scanner.FileIdentity {
	ino := uint64(max(n, 0)) + 1
	return scanner.FileIdentity{
		Dev: 7, Ino: ino, Size: int64(n + 10),
		ModTime: time.Unix(1_000_000, int64(n)), ChangeTime: time.Unix(2_000_000, int64(n)),
	}
}

func newStateTable(limit int64, sink stateSink, period time.Duration) *fileTable {
	tab := newTestTable(limit, 25)
	tab.setState(sink, period, maphash.MakeSeed())
	return tab
}

func trackAndSubmit(t *testing.T, tab *fileTable, path string, id scanner.FileIdentity, now time.Time) {
	t.Helper()
	if !tab.Track(path, id, now, now) {
		t.Fatalf("Track(%s) refused", path)
	}
	if got, _, ok := tab.PopDue(now); !ok || got != path {
		t.Fatalf("PopDue() = %q, %t, want %q", got, ok, path)
	}
}

func finishAt(tab *fileTable, path string, id scanner.FileIdentity, now time.Time, retry bool) (gaveUp, reopened bool) {
	return tab.Finish(path, finishArgs{Retry: retry, Now: now, Base: time.Minute, Submitted: id, Current: id})
}

func completeFinal(t *testing.T, tab *fileTable, path string, id scanner.FileIdentity, now time.Time) {
	t.Helper()
	trackAndSubmit(t, tab, path, id, now)
	finishAt(tab, path, id, now, false)
}

func phaseSet(tab *fileTable, phase filePhase) map[string]bool {
	tab.mu.Lock()
	defer tab.mu.Unlock()
	out := map[string]bool{}
	for p, f := range tab.files {
		if f.phase == phase {
			out[p] = true
		}
	}
	return out
}

func starvedSince(tab *fileTable) time.Time {
	tab.mu.Lock()
	defer tab.mu.Unlock()
	return tab.starvedSince
}

func TestFileTableProperties_stateMode(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	if testing.Short() {
		seed = 1
	}
	t.Logf("seed %d", seed)
	rng := &prng{state: seed}
	for round := range 40 {
		runStateRound(t, rng)
		if t.Failed() {
			t.Fatalf("failed in round %d (seed %d)", round, seed)
		}
	}
}

func runStateRound(t *testing.T, rng *prng) {
	t.Helper()
	nOwners := 2 + rng.IntN(49)
	now := time.Unix(1000, 0)
	maxBytes := int64(4000 + rng.IntN(60000))
	sink := newLogSink()
	tab := newStateTable(maxBytes, sink, 0)
	var live []string
	for step := range 400 {
		switch op := rng.IntN(10); {
		case op < 6:
			owner := fmt.Sprintf("o%02d", rng.IntN(nOwners))
			path := "/in/" + owner + "/" + strings.Repeat("x", 10+rng.IntN(300)) + strconv.Itoa(step)
			beforeSnap := snapshot(tab)
			beforeDone := phaseSet(tab, phaseDone)
			var added int64
			if tab.Track(path, ident(step), now, now.Add(time.Duration(rng.IntN(100))*time.Second)) {
				added = fileCost(path)
			}
			checkStateEvictions(t, beforeSnap, tab, "/in/"+owner, added)
			for p := range beforeDone {
				if _, ok := tab.Get(p); !ok && sink.count("put", p) == 0 {
					t.Fatalf("done entry %s left the table without a Put", p)
				}
			}
			if rep := tab.TakePressure(); rep.DoneEvicted != 0 || rep.FullOfDone {
				t.Fatalf("pressure in database mode: %+v", rep)
			}
			live = append(live, path)
		case op < 8:
			if p, _, ok := tab.PopDue(now.Add(time.Duration(rng.IntN(120)) * time.Second)); ok {
				if rng.IntN(2) == 0 {
					tab.Done(p, time.Time{}, 1)
				} else {
					tab.Done(p, now.Add(time.Hour), 1)
				}
			}
		case op < 9 && len(live) > 0:
			tab.Forget(live[rng.IntN(len(live))])
		default:
			tab.BeginRescan()
			tab.EndRescan(nil, false)
		}
		if used := tab.Used(); used > maxBytes {
			t.Fatalf("used %d exceeds the bound %d", used, maxBytes)
		}
		checkConsistency(t, tab)
	}
}

// checkStateEvictions is checkEvictions for the database mode: V6' replaces
// V6, V3 only covers the waiting entries.
func checkStateEvictions(t *testing.T, before map[string]ownerSnap, tab *fileTable, incoming string, added int64) {
	t.Helper()
	after := snapshot(tab)
	var incomingBytes int64
	if _, ok := before[incoming]; ok {
		incomingBytes = after[incoming].bytes - added
	}
	tab.mu.Lock()
	doneLeft := tab.doneFiles
	tab.mu.Unlock()
	for name, b := range before {
		a := after[name]
		evictedWaiting := 0
		for p := range b.waiting {
			if !a.waiting[p] {
				evictedWaiting++
			}
		}
		if b.oldestWaiter != "" && !a.waiting[b.oldestWaiter] {
			t.Fatalf("P1: owner %s lost its oldest waiting entry", name)
		}
		if evictedWaiting == 0 {
			continue
		}
		if name == incoming {
			t.Fatalf("V7: owner %s evicted %d of its own waiting entries to admit a file", name, evictedWaiting)
		}
		if doneLeft > 0 {
			t.Fatalf("V6': a waiting entry of %s was evicted while %d done entries remain", name, doneLeft)
		}
		if b.bytes < incomingBytes {
			t.Fatalf("V3: owner %s (%d bytes) lost a waiting entry for a larger incoming owner (%d bytes)", name, b.bytes, incomingBytes)
		}
		if evictedWaiting == 1 && b.newestWaiter != "" && a.waiting[b.newestWaiter] {
			t.Fatalf("P2: owner %s lost a waiting entry that was not its newest", name)
		}
	}
}

func TestFileTable_stateModeFullOfDoneAcross48Owners(t *testing.T) {
	const owners, perOwner = 48, 5
	now := time.Unix(5000, 0)
	path := func(o, n int) string { return fmt.Sprintf("/in/o%02d/f%04d", o, n) }
	entry := fileCost(path(0, 0))
	ownerC := ownerCost("/in/o00")
	limit := int64(owners) * (ownerC + perOwner*entry)
	sink := newLogSink()
	tab := newStateTable(limit, sink, 0)
	for o := range owners {
		for n := range perOwner {
			if o == owners-1 && n == perOwner-1 {
				if !tab.Track(path(o, n), ident(o*perOwner+n), now, now.Add(time.Hour)) {
					t.Fatal("setup: waiting entry refused")
				}
				continue
			}
			completeFinal(t, tab, path(o, n), ident(o*perOwner+n), now)
		}
	}
	if tab.Used() != limit {
		t.Fatalf("setup: used %d, want a full table (%d)", tab.Used(), limit)
	}
	initial := phaseSet(tab, phaseDone)
	if len(initial) != owners*perOwner-1 {
		t.Fatalf("setup: %d done entries", len(initial))
	}
	waiting := phaseSet(tab, phaseWaiting)
	if len(waiting) != 1 {
		t.Fatalf("setup: %d waiting entries", len(waiting))
	}
	for i := 0; len(phaseSet(tab, phaseDone)) > 0; i++ {
		p := path(i%owners, 1000+i)
		if !tab.Track(p, ident(5000+i), now, now.Add(time.Hour)) {
			t.Fatalf("admission %d refused with %d done entries left", i, len(phaseSet(tab, phaseDone)))
		}
		waiting[p] = true
		for w := range waiting {
			if _, ok := tab.Get(w); !ok && len(phaseSet(tab, phaseDone)) > 0 {
				t.Fatalf("waiting entry %s evicted while %d done entries remain", w, len(phaseSet(tab, phaseDone)))
			}
		}
		if i > 10*owners*perOwner {
			t.Fatal("the done entries never run out")
		}
	}
	rep := tab.TakePressure()
	if rep.DoneEvicted != 0 || rep.FullOfDone || rep.Refused != 0 {
		t.Errorf("pressure = %+v", rep)
	}
	for p := range initial {
		if _, ok := tab.Get(p); ok {
			continue
		}
		if sink.count("put", p) == 0 {
			t.Errorf("evicted done entry %s never got a Put", p)
		}
		if sink.count("delete", p) != 0 {
			t.Errorf("evicted done entry %s was deleted from the store", p)
		}
	}
	checkConsistency(t, tab)
}

func TestFileTable_sinkOrder(t *testing.T) {
	now := time.Unix(5000, 0)
	t.Run("complete puts once", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(1<<20, sink, 0)
		p := tp("a", 1)
		completeFinal(t, tab, p, ident(1), now)
		if len(sink.events) != 1 || sink.events[0].op != "put" || sink.events[0].path != p {
			t.Fatalf("events = %+v", sink.events)
		}
		r := sink.events[0].rec
		if r.Analyzed != now.Unix() || r.RetryAt != 0 || !recordMatches(r, ident(1)) {
			t.Errorf("record = %+v", r)
		}
	})
	t.Run("a retry stores its delay and counters", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(1<<20, sink, 0)
		p := tp("a", 1)
		trackAndSubmit(t, tab, p, ident(1), now)
		finishAt(tab, p, ident(1), now, true)
		if len(sink.events) != 1 {
			t.Fatalf("events = %+v", sink.events)
		}
		if r := sink.events[0].rec; r.RetryAt <= now.Unix() || r.Attempts != 1 {
			t.Errorf("record = %+v", r)
		}
	})
	t.Run("forget deletes the row of a tracked outcome only", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(1<<20, sink, 0)
		done, waiting, submitted := tp("a", 1), tp("a", 2), tp("a", 3)
		completeFinal(t, tab, done, ident(1), now)
		trackAndSubmit(t, tab, submitted, ident(3), now)
		tab.Track(waiting, ident(2), now, now.Add(time.Hour))
		n := len(sink.events)
		for _, p := range []string{waiting, submitted, "/in/zz/unknown"} {
			tab.Forget(p)
		}
		if len(sink.events) != n {
			t.Errorf("Forget of an entry without outcome wrote: %+v", sink.events[n:])
		}
		tab.Forget(done)
		if sink.count("delete", done) != 1 {
			t.Errorf("events = %+v", sink.events)
		}
		if _, ok := sink.rows[done]; ok {
			t.Error("row still there")
		}
	})
	t.Run("purge deletes", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(1<<20, sink, 0)
		gone, kept := tp("a", 1), tp("a", 2)
		completeFinal(t, tab, gone, ident(1), now)
		completeFinal(t, tab, kept, ident(2), now)
		tab.BeginRescan()
		tab.Touch(kept, now)
		tab.EndRescan(nil, false)
		if sink.count("delete", gone) != 1 || sink.count("delete", kept) != 0 {
			t.Errorf("events = %+v", sink.events)
		}
	})
	t.Run("purge of a never analysed entry does not delete", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(1<<20, sink, 0)
		waiting, submitted := tp("a", 1), tp("a", 2)
		trackAndSubmit(t, tab, submitted, ident(2), now)
		tab.Track(waiting, ident(1), now, now.Add(time.Hour))
		tab.BeginRescan()
		tab.EndRescan(nil, false)
		if _, ok := tab.Get(waiting); ok {
			t.Fatal("setup: the waiting entry must be purged")
		}
		if len(sink.events) != 0 {
			t.Errorf("events = %+v", sink.events)
		}
	})
	t.Run("a protected path is not deleted", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(1<<20, sink, 0)
		p := tp("a", 1)
		completeFinal(t, tab, p, ident(1), now)
		tab.BeginRescan()
		tab.EndRescan([]string{"/in/a"}, false)
		if sink.count("delete", p) != 0 {
			t.Errorf("events = %+v", sink.events)
		}
	})
	t.Run("eviction writes nothing", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(2*fileCost(tp("a", 1))+ownerCost("/in/a"), sink, 0)
		completeFinal(t, tab, tp("a", 1), ident(1), now)
		completeFinal(t, tab, tp("a", 2), ident(2), now)
		n := len(sink.events)
		if !tab.Track(tp("a", 3), ident(3), now, now) {
			t.Fatal("refused")
		}
		if _, ok := tab.Get(tp("a", 1)); ok {
			t.Fatal("the oldest done entry must be evicted")
		}
		if len(sink.events) != n {
			t.Errorf("an eviction wrote: %+v", sink.events[n:])
		}
	})
	t.Run("waiting eviction writes nothing", func(t *testing.T) {
		sink := newLogSink()
		limit := 3*fileCost(tp("a", 1)) + ownerCost("/in/a") + fileCost(tp("b", 1)) + ownerCost("/in/b")
		tab := newStateTable(limit, sink, 0)
		for i := range 3 {
			if !tab.Track(tp("a", i), ident(i), now, now.Add(time.Hour)) {
				t.Fatal("setup")
			}
		}
		if !tab.Track(tp("b", 1), ident(9), now, now.Add(time.Hour)) {
			t.Fatal("setup")
		}
		if !tab.Track(tp("b", 2), ident(10), now, now.Add(time.Hour)) {
			t.Fatal("refused")
		}
		if _, ok := tab.Get(tp("a", 2)); ok {
			t.Fatal("the newest waiting entry of the largest owner must be evicted")
		}
		if len(sink.events) != 0 {
			t.Errorf("an eviction wrote: %+v", sink.events)
		}
	})
	t.Run("no change time, no Put", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(1<<20, sink, 0)
		id := ident(1)
		id.ChangeTime = time.Time{}
		completeFinal(t, tab, tp("a", 1), id, now)
		if len(sink.events) != 0 {
			t.Errorf("events = %+v", sink.events)
		}
	})
	t.Run("a changed file is not recorded", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(1<<20, sink, 0)
		p := tp("a", 1)
		trackAndSubmit(t, tab, p, ident(1), now)
		_, reopened := tab.Finish(p, finishArgs{Now: now, Base: time.Minute, Submitted: ident(1), Current: ident(2), Deadline: now})
		if !reopened || len(sink.events) != 0 {
			t.Errorf("reopened = %t, events = %+v", reopened, sink.events)
		}
	})
	t.Run("recall writes nothing", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(1<<20, sink, 0)
		if !tab.Recall(tp("a", 1), ident(1), recordFor(ident(1), now), now) {
			t.Fatal("Recall refused")
		}
		if len(sink.events) != 0 {
			t.Errorf("events = %+v", sink.events)
		}
	})
}

func recordFor(id scanner.FileIdentity, analyzed time.Time) monitorstate.Record {
	r, _ := recordOf(id, analyzed, time.Time{}, 0, 0)
	return r
}

func TestFileTable_recall(t *testing.T) {
	now := time.Unix(5000, 0)
	t.Run("room: tracked as a final done entry", func(t *testing.T) {
		tab := newStateTable(1<<20, newLogSink(), 0)
		p := tp("a", 1)
		if !tab.Recall(p, ident(1), recordFor(ident(1), now), now) {
			t.Fatal("refused")
		}
		f, ok := tab.Get(p)
		if !ok || f.phase != phaseDone || !f.retryAt.IsZero() || f.analyzed != now.Unix() || !f.stamp.Equal(ident(1)) {
			t.Errorf("entry = %+v, %t", f, ok)
		}
		if tab.Owners() != 1 || tab.Len() != 1 {
			t.Errorf("owners = %d, len = %d", tab.Owners(), tab.Len())
		}
		checkConsistency(t, tab)
		if _, _, ok := tab.PopDue(now.Add(time.Hour)); ok {
			t.Error("a recalled entry must not be due")
		}
	})
	t.Run("a row with a retry date keeps its counters", func(t *testing.T) {
		tab := newStateTable(1<<20, newLogSink(), 0)
		p := tp("a", 1)
		r, _ := recordOf(ident(1), now, now.Add(time.Hour), 4, 2)
		if !tab.Recall(p, ident(1), r, now) {
			t.Fatal("refused")
		}
		f, _ := tab.Get(p)
		if f.phase != phaseDone || f.retryAt.Unix() != now.Add(time.Hour).Unix() || f.attempts != 4 || f.resource != 2 {
			t.Errorf("entry = %+v", f)
		}
		tab.mu.Lock()
		o := tab.owners["/in/a"]
		retries, finals := o.doneRetry.n, o.doneFinal.n
		tab.mu.Unlock()
		if retries != 1 || finals != 0 {
			t.Errorf("retry list %d, final list %d", retries, finals)
		}
		if got := tab.Touch(p, now.Add(30*time.Minute)); got != touchDone {
			t.Errorf("Touch before the retry = %d", got)
		}
		if got := tab.Touch(p, now.Add(time.Hour)); got != touchReopened {
			t.Errorf("Touch at the retry = %d", got)
		}
		if f, _ := tab.Get(p); f.attempts != 4 || f.phase != phaseWaiting {
			t.Errorf("entry = %+v", f)
		}
		checkConsistency(t, tab)
	})
	t.Run("full: false, nothing evicted, no pressure", func(t *testing.T) {
		sink := newLogSink()
		limit := 2*fileCost(tp("a", 1)) + ownerCost("/in/a")
		tab := newStateTable(limit, sink, 0)
		completeFinal(t, tab, tp("a", 1), ident(1), now)
		completeFinal(t, tab, tp("a", 2), ident(2), now)
		if !tab.Track(tp("a", 3), ident(3), now, now.Add(time.Hour)) {
			t.Fatal("setup")
		}
		tab.TakePressure()
		starved := starvedSince(tab)
		before := tab.Len()
		events := len(sink.events)
		if tab.Recall(tp("a", 9), ident(9), recordFor(ident(9), now), now) {
			t.Fatal("Recall must report false when full")
		}
		if tab.Len() != before {
			t.Errorf("len %d -> %d: Recall evicted", before, tab.Len())
		}
		if rep := tab.TakePressure(); rep.Refused != 0 || rep.DoneEvicted != 0 || len(rep.Owners) != 0 || rep.Others != 0 || rep.FullOfDone {
			t.Errorf("pressure = %+v", rep)
		}
		after := starvedSince(tab)
		if !after.Equal(starved) {
			t.Errorf("starvedSince %v -> %v", starved, after)
		}
		if len(sink.events) != events {
			t.Error("Recall wrote")
		}
	})
	t.Run("full with starvation running: starvedSince unchanged", func(t *testing.T) {
		limit := fileCost(tp("a", 1)) + ownerCost("/in/a")
		tab := newStateTable(limit, newLogSink(), 0)
		if !tab.Track(tp("a", 1), ident(1), now, now.Add(time.Hour)) {
			t.Fatal("setup")
		}
		tab.Track(tp("a", 2), ident(2), now.Add(time.Minute), now.Add(time.Hour))
		starved := starvedSince(tab)
		if starved.IsZero() {
			t.Fatal("setup: the refusal must start the clock")
		}
		if tab.Recall(tp("a", 9), ident(9), recordFor(ident(9), now.Add(time.Hour)), now) {
			t.Error("must be false")
		}
		after := starvedSince(tab)
		if !after.Equal(starved) {
			t.Errorf("starvedSince %v -> %v", starved, after)
		}
	})
	t.Run("a record that does not match the identity is refused", func(t *testing.T) {
		tab := newStateTable(1<<20, newLogSink(), 0)
		noCtime := recordFor(ident(1), now)
		noCtime.ChangeTime = 0
		for name, r := range map[string]monitorstate.Record{
			"other file": recordFor(ident(2), now),
			"no ctime":   noCtime,
		} {
			if tab.Recall(tp("a", 1), ident(1), r, now) {
				t.Errorf("%s: Recall accepted it", name)
			}
		}
		if tab.Len() != 0 || tab.Owners() != 0 {
			t.Errorf("len = %d, owners = %d", tab.Len(), tab.Owners())
		}
		if rep := tab.TakePressure(); rep.Refused != 0 || len(rep.Owners) != 0 {
			t.Errorf("pressure = %+v", rep)
		}
	})
	t.Run("room for the file but not for its owner", func(t *testing.T) {
		tab := newStateTable(fileCost(tp("a", 1))+ownerCost("/in/a")+fileCost(tp("b", 1)), newLogSink(), 0)
		completeFinal(t, tab, tp("a", 1), ident(1), now)
		if tab.Recall(tp("b", 1), ident(2), recordFor(ident(2), now), now) || tab.Owners() != 1 {
			t.Error("the cost of the new owner must count")
		}
	})
	t.Run("already tracked: unchanged", func(t *testing.T) {
		tab := newStateTable(1<<20, newLogSink(), 0)
		p := tp("a", 1)
		tab.Track(p, ident(1), now, now.Add(time.Hour))
		before, _ := tab.Get(p)
		r, _ := recordOf(ident(5), now, now.Add(time.Hour), 3, 1)
		if !tab.Recall(p, ident(5), r, now) {
			t.Error("a tracked path is tracked after the call")
		}
		after, _ := tab.Get(p)
		if after.phase != phaseWaiting || !after.stamp.Equal(before.stamp) || after.attempts != 0 || tab.Len() != 1 {
			t.Errorf("entry = %+v", after)
		}
		checkConsistency(t, tab)
	})
}

func TestFileTable_resumeKeepsCountersAcrossEviction(t *testing.T) {
	now := time.Unix(5000, 0)
	sink := newLogSink()
	p := tp("a", 1)
	limit := fileCost(p) + ownerCost("/in/a") + fileCost(p)
	tab := newStateTable(limit, sink, 0)
	at := now
	for i := range maxAttempts - 1 {
		if i > 0 {
			if got := tab.Touch(p, at); got != touchReopened {
				t.Fatalf("attempt %d: Touch = %d", i, got)
			}
		}
		trackAndSubmit(t, tab, p, ident(1), at)
		if gaveUp, _ := finishAt(tab, p, ident(1), at, true); gaveUp {
			t.Fatalf("given up at attempt %d", i)
		}
		at = at.Add(2 * time.Hour)
	}
	row := sink.rows[p]
	if row.Attempts != maxAttempts-1 {
		t.Fatalf("stored attempts = %d", row.Attempts)
	}
	for i := range 3 {
		completeFinal(t, tab, tp("a", 10+i), ident(10+i), at)
	}
	if _, ok := tab.Get(p); ok {
		t.Fatal("setup: the entry must have been evicted")
	}
	if !tab.Resume(p, ident(1), at, at, false, row.Attempts, row.Resource) {
		t.Fatal("Resume refused")
	}
	if f, _ := tab.Get(p); f.attempts != maxAttempts-1 || f.phase != phaseWaiting {
		t.Fatalf("entry = %+v", f)
	}
	if got, _, ok := tab.PopDue(at); !ok || got != p {
		t.Fatalf("PopDue() = %q, %t", got, ok)
	}
	if gaveUp, _ := finishAt(tab, p, ident(1), at, true); !gaveUp {
		t.Error("the 8th failure after an eviction and a resume must give up")
	}
}

func TestFileTable_resumeKeepsResource(t *testing.T) {
	now := time.Unix(5000, 0)
	tab := newStateTable(1<<20, newLogSink(), 0)
	p := tp("a", 1)
	if !tab.Resume(p, ident(1), now, now, true, 2, 5) {
		t.Fatal("refused")
	}
	if f, _ := tab.Get(p); f.attempts != 2 || f.resource != 5 {
		t.Errorf("entry = %+v", f)
	}
	checkConsistency(t, tab)
}

func TestReanalyzeDue_bounds(t *testing.T) {
	seed := maphash.MakeSeed()
	analyzed := time.Unix(1_000_000, 0)
	const period = 1000 * time.Second
	if reanalyzeDue(analyzed, analyzed.Add(100*period), 0, "/x", seed) || reanalyzeDue(analyzed, analyzed.Add(100*period), -time.Hour, "/x", seed) {
		t.Error("period <= 0 means never")
	}
	if reanalyzeDue(analyzed, analyzed.Add(-time.Hour), period, "/x", seed) {
		t.Error("due before it was analyzed")
	}
	lo, hi := time.Duration(math.MaxInt64), time.Duration(0)
	for i := range 3000 {
		p := fmt.Sprintf("/in/u%d/file%d", i%7, i)
		if reanalyzeDue(analyzed, analyzed.Add(period*79/100), period, p, seed) {
			t.Fatalf("%s due before 80%% of the period", p)
		}
		if !reanalyzeDue(analyzed, analyzed.Add(period), period, p, seed) {
			t.Fatalf("%s not due at the period", p)
		}
		if !reanalyzeDue(analyzed, analyzed.Add(period+time.Hour), period, p, seed) {
			t.Fatalf("%s not due after the period", p)
		}
		first := reanalyzeDue(analyzed, analyzed.Add(period*9/10), period, p, seed)
		if first != reanalyzeDue(analyzed, analyzed.Add(period*9/10), period, p, seed) {
			t.Fatalf("%s: not deterministic", p)
		}
		d := time.Duration(bisect(int64(period)*8/10, int64(period), func(x int64) bool {
			return reanalyzeDue(analyzed, analyzed.Add(time.Duration(x)), period, p, seed)
		}))
		lo, hi = min(lo, d), max(hi, d)
	}
	if lo >= period*81/100 || hi <= period*99/100 {
		t.Errorf("due dates span [%v, %v]: the spread must cover the 80%%-100%% window", lo, hi)
	}
	other := maphash.MakeSeed()
	differs := false
	for i := range 200 {
		p := fmt.Sprintf("/f%d", i)
		at := analyzed.Add(period * 9 / 10)
		if reanalyzeDue(analyzed, at, period, p, seed) != reanalyzeDue(analyzed, at, period, p, other) {
			differs = true
			break
		}
	}
	if !differs {
		t.Error("the seed has no effect")
	}
}

func bisect(lo, hi int64, pred func(int64) bool) int64 {
	for lo < hi {
		mid := lo + (hi-lo)/2
		if pred(mid) {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo
}

func TestFileTable_touchReanalysis(t *testing.T) {
	t0 := time.Unix(10_000, 0)
	const period = 10 * time.Hour
	t.Run("final reopened after the period, counters reset", func(t *testing.T) {
		tab := newStateTable(1<<20, newLogSink(), period)
		p := tp("a", 1)
		trackAndSubmit(t, tab, p, ident(1), t0)
		tab.mu.Lock()
		tab.files[p].attempts, tab.files[p].resource = 3, 2
		tab.mu.Unlock()
		finishAt(tab, p, ident(1), t0, false)
		if got := tab.Touch(p, t0.Add(period*79/100)); got != touchDone {
			t.Fatalf("Touch before 80%% = %d", got)
		}
		now := t0.Add(period)
		if got := tab.Touch(p, now); got != touchReopened {
			t.Fatalf("Touch at the period = %d", got)
		}
		f, _ := tab.Get(p)
		if f.phase != phaseWaiting || f.attempts != 0 || f.resource != 0 || !f.retryAt.IsZero() {
			t.Errorf("entry = %+v", f)
		}
		if got, _, ok := tab.PopDue(now); !ok || got != p {
			t.Errorf("PopDue() = %q, %t: a reopened entry is due at once", got, ok)
		}
		checkConsistency(t, tab)
	})
	t.Run("given up after 8 failures: also reanalysed", func(t *testing.T) {
		tab := newStateTable(1<<20, newLogSink(), period)
		p := tp("a", 1)
		at := t0
		for i := range maxAttempts {
			if i > 0 {
				tab.Touch(p, at)
			}
			trackAndSubmit(t, tab, p, ident(1), at)
			finishAt(tab, p, ident(1), at, true)
			at = at.Add(2 * time.Hour)
		}
		last := at.Add(-2 * time.Hour)
		if f, _ := tab.Get(p); f.attempts != maxAttempts || !f.retryAt.IsZero() {
			t.Fatalf("setup: %+v", f)
		}
		if got := tab.Touch(p, last.Add(period)); got != touchReopened {
			t.Fatalf("Touch = %d", got)
		}
		if f, _ := tab.Get(p); f.attempts != 0 {
			t.Errorf("attempts = %d", f.attempts)
		}
	})
	t.Run("a retry is never reopened by the period", func(t *testing.T) {
		const short = 20 * time.Minute
		tab := newStateTable(1<<20, newLogSink(), short)
		p := tp("a", 1)
		trackAndSubmit(t, tab, p, ident(1), t0)
		tab.Finish(p, finishArgs{Retry: true, Now: t0, Base: time.Hour, Submitted: ident(1), Current: ident(1)})
		f, _ := tab.Get(p)
		if f.retryAt.Sub(t0) < 2*short {
			t.Fatalf("setup: retry in %v", f.retryAt.Sub(t0))
		}
		if got := tab.Touch(p, t0.Add(short+time.Minute)); got != touchDone {
			t.Errorf("Touch after the period = %d, want touchDone: the retry date rules", got)
		}
		if got := tab.Touch(p, f.retryAt); got != touchReopened {
			t.Fatalf("Touch at the retry date = %d", got)
		}
		if g, _ := tab.Get(p); g.attempts != 1 {
			t.Errorf("a retry must keep its attempts, got %d", g.attempts)
		}
	})
	t.Run("period 0 never reopens", func(t *testing.T) {
		tab := newStateTable(1<<20, newLogSink(), 0)
		p := tp("a", 1)
		completeFinal(t, tab, p, ident(1), t0)
		if got := tab.Touch(p, t0.Add(1000*period)); got != touchDone {
			t.Errorf("Touch = %d", got)
		}
	})
	t.Run("without a store the period still reopens a final", func(t *testing.T) {
		tab := newTestTable(1<<20, 25)
		tab.setState(nil, period, maphash.MakeSeed())
		p := tp("a", 1)
		trackAndSubmit(t, tab, p, ident(1), t0)
		tab.mu.Lock()
		tab.files[p].attempts, tab.files[p].resource = 3, 2
		tab.mu.Unlock()
		finishAt(tab, p, ident(1), t0, false)
		if got := tab.Touch(p, t0.Add(period)); got != touchReopened {
			t.Fatalf("Touch = %d", got)
		}
		if f, _ := tab.Get(p); f.phase != phaseWaiting || f.attempts != 0 || f.resource != 0 {
			t.Errorf("entry = %+v", f)
		}
		checkConsistency(t, tab)
	})
	t.Run("a plain table (no period) never reopens", func(t *testing.T) {
		tab := newTestTable(1<<20, 25)
		p := tp("a", 1)
		completeFinal(t, tab, p, ident(1), t0)
		if got := tab.Touch(p, t0.Add(1000*period)); got != touchDone {
			t.Errorf("Touch = %d", got)
		}
	})
	t.Run("an analysis date in the future comes due within one period", func(t *testing.T) {
		tab := newStateTable(1<<20, newLogSink(), period)
		p := tp("a", 1)
		now := time.Now()
		r, _ := recordOf(ident(1), now.Add(365*24*time.Hour), time.Time{}, 0, 0)
		if !tab.Recall(p, ident(1), r, now) {
			t.Fatal("refused")
		}
		if got := tab.Touch(p, now.Add(period+time.Minute)); got != touchReopened {
			t.Errorf("Touch one period later = %d", got)
		}
	})
	t.Run("waiting and unknown", func(t *testing.T) {
		tab := newStateTable(1<<20, newLogSink(), period)
		p := tp("a", 1)
		tab.Track(p, ident(1), t0, t0.Add(time.Hour))
		if got := tab.Touch(p, t0.Add(100*period)); got != touchSeen {
			t.Errorf("waiting: %d", got)
		}
		if got := tab.Touch("/in/zz/x", t0); got != touchUnknown {
			t.Errorf("unknown: %d", got)
		}
	})
}

func TestRecordMatches_identity(t *testing.T) {
	id := ident(3)
	r := recordFor(id, time.Unix(5000, 0))
	if !recordMatches(r, id) {
		t.Fatal("same identity must match")
	}
	dev := id
	dev.Dev++
	if !recordMatches(r, dev) {
		t.Error("the device is not part of the identity (D-111)")
	}
	for name, mut := range map[string]func(*scanner.FileIdentity){
		"inode":                  func(i *scanner.FileIdentity) { i.Ino++ },
		"size":                   func(i *scanner.FileIdentity) { i.Size++ },
		"mtime by 1 ns":          func(i *scanner.FileIdentity) { i.ModTime = i.ModTime.Add(time.Nanosecond) },
		"ctime by 1 ns":          func(i *scanner.FileIdentity) { i.ChangeTime = i.ChangeTime.Add(time.Nanosecond) },
		"cp -p: new ctime":       func(i *scanner.FileIdentity) { i.ChangeTime = i.ChangeTime.Add(time.Hour) },
		"no ctime":               func(i *scanner.FileIdentity) { i.ChangeTime = time.Time{} },
		"mtime out of range":     func(i *scanner.FileIdentity) { i.ModTime = time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC) },
		"ctime out of range":     func(i *scanner.FileIdentity) { i.ChangeTime = time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC) },
		"zero mtime (year 1)":    func(i *scanner.FileIdentity) { i.ModTime = time.Time{} },
		"mtime one ns too large": func(i *scanner.FileIdentity) { i.ModTime = time.Unix(0, math.MaxInt64).Add(time.Nanosecond) },
	} {
		other := id
		mut(&other)
		if recordMatches(r, other) {
			t.Errorf("%s: must not match", name)
		}
	}
	zero := r
	zero.ChangeTime = 0
	noCtime := id
	noCtime.ChangeTime = time.Time{}
	if recordMatches(zero, noCtime) || recordMatches(zero, id) {
		t.Error("a row without ctime never matches")
	}
}

func TestRecordOf_bounds(t *testing.T) {
	now := time.Unix(5000, 0)
	edge := ident(1)
	edge.ModTime, edge.ChangeTime = time.Unix(0, math.MaxInt64), time.Unix(0, math.MinInt64)
	if r, ok := recordOf(edge, now, time.Time{}, 0, 0); !ok || !recordMatches(r, edge) {
		t.Errorf("the int64 nanosecond bounds are representable: %+v, %t", r, ok)
	}
	for name, mut := range map[string]func(*scanner.FileIdentity){
		"mtime above":  func(i *scanner.FileIdentity) { i.ModTime = time.Unix(0, math.MaxInt64).Add(time.Nanosecond) },
		"mtime below":  func(i *scanner.FileIdentity) { i.ModTime = time.Unix(0, math.MinInt64).Add(-time.Nanosecond) },
		"ctime above":  func(i *scanner.FileIdentity) { i.ChangeTime = time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC) },
		"ctime below":  func(i *scanner.FileIdentity) { i.ChangeTime = time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC) },
		"no ctime":     func(i *scanner.FileIdentity) { i.ChangeTime = time.Time{} },
		"ctime = 1970": func(i *scanner.FileIdentity) { i.ChangeTime = time.Unix(0, 0) },
	} {
		id := ident(1)
		mut(&id)
		if _, ok := recordOf(id, now, time.Time{}, 0, 0); ok {
			t.Errorf("%s: must not be stored", name)
		}
	}
}

func TestFileTable_shareLargerThanTheTableIsAnalysedOnce(t *testing.T) {
	const capacity, rounds = 40, 4
	files := 3 * capacity
	owner := "/in/solo"
	path := func(i int) string { return fmt.Sprintf("%s/f%04d", owner, i) }
	limit := capacity*fileCost(path(0)) + ownerCost(owner)
	sink := newLogSink()
	period := time.Duration(0)
	tab := newStateTable(limit, sink, period)
	now := time.Unix(100_000, 0)
	analysed := map[string]int{}
	for round := range rounds {
		now = now.Add(time.Minute)
		tab.BeginRescan()
		for i := range files {
			p := path(i)
			id := ident(i)
			if tab.Touch(p, now) != touchUnknown {
				continue
			}
			if r, ok := sink.rows[p]; ok && recordMatches(r, id) && r.RetryAt == 0 && !reanalyzeDue(time.Unix(r.Analyzed, 0), now, period, p, tab.seed) {
				tab.Recall(p, id, r, now)
				continue
			}
			if !tab.TrackWalked(p, id, now, now) {
				if round == 0 {
					t.Fatalf("round 0: %s refused in database mode", p)
				}
				continue
			}
			got, _, ok := tab.PopDue(now)
			if !ok || got != p {
				t.Fatalf("PopDue() = %q, %t", got, ok)
			}
			analysed[p]++
			finishAt(tab, p, id, now, false)
		}
		tab.EndRescan(nil, false)
		if round == 0 {
			for i := range files {
				if analysed[path(i)] != 1 {
					t.Fatalf("after the first round %s was analysed %d times", path(i), analysed[path(i)])
				}
			}
		}
		if rep := tab.TakePressure(); rep.Refused != 0 || rep.DoneEvicted != 0 {
			t.Fatalf("round %d: pressure %+v", round, rep)
		}
		checkConsistency(t, tab)
	}
	for i := range files {
		if analysed[path(i)] != 1 {
			t.Errorf("%s analysed %d times", path(i), analysed[path(i)])
		}
	}
	if len(sink.rows) != files {
		t.Errorf("store holds %d rows, want %d", len(sink.rows), files)
	}
}

func TestFileTable_stateModeNoFalseTableFull(t *testing.T) {
	now := time.Unix(5000, 0)
	const owner = "/in/solo"
	path := func(i int) string { return fmt.Sprintf("%s/f%04d", owner, i) }
	limit := 10*fileCost(path(0)) + ownerCost(owner)
	tab := newStateTable(limit, newLogSink(), 0)
	for i := 100; i < 110; i++ {
		completeFinal(t, tab, path(i), ident(i), now)
	}
	setResume(tab, owner, path(50))
	if tab.TrackWalked(path(1), ident(1), now, now) {
		t.Fatal("a file behind the resume point must be refused without eviction")
	}
	rep := tab.TakePressure()
	if rep.FullOfDone {
		t.Errorf("a table full of done entries is not a table-full alert in database mode: %+v", rep)
	}
	if rep.Refused != 1 || rep.DoneEvicted != 0 {
		t.Errorf("pressure = %+v", rep)
	}
}

func TestFileTable_stateModeUnstorableDoneIsCountedWhenEvicted(t *testing.T) {
	now := time.Unix(5000, 0)
	longPath := func(owner string, n int) string {
		return fmt.Sprintf("/in/%s/%s%d", owner, strings.Repeat("x", monitorstate.MaxPath), n)
	}
	farMtime := func(id scanner.FileIdentity) scanner.FileIdentity {
		id.ModTime = time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC)
		return id
	}
	cases := map[string]struct {
		path func(i int) string
		id   func(i int) scanner.FileIdentity
	}{
		"mtime in year 2300": {func(i int) string { return tp("a", i) }, func(i int) scanner.FileIdentity { return farMtime(ident(i)) }},
		"path above MaxPath": {func(i int) string { return longPath("a", i) }, ident},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			sink := newLogSink()
			limit := 2*fileCost(tc.path(1)) + ownerCost("/in/a")
			tab := newStateTable(limit, sink, 0)
			completeFinal(t, tab, tc.path(1), tc.id(1), now)
			completeFinal(t, tab, tc.path(2), tc.id(2), now)
			if len(sink.events) != 0 {
				t.Fatalf("an unstorable outcome was written: %+v", sink.events)
			}
			if !tab.Track(tc.path(3), tc.id(3), now, now.Add(time.Hour)) {
				t.Fatal("a done entry must make room")
			}
			if len(sink.events) != 0 {
				t.Errorf("events = %+v", sink.events)
			}
			if rep := tab.TakePressure(); rep.DoneEvicted != 1 {
				t.Errorf("DoneEvicted = %d: an evicted done entry the store does not hold is analysed again", rep.DoneEvicted)
			}
			checkConsistency(t, tab)
		})
	}
}

func TestRecordOf_carriesRetryAndCounters(t *testing.T) {
	now := time.Unix(5000, 0)
	r, ok := recordOf(ident(1), now, now.Add(time.Minute), 1, 2)
	if !ok || r.RetryAt != now.Add(time.Minute).Unix() || r.Attempts != 1 || r.Resource != 2 || r.Analyzed != now.Unix() {
		t.Errorf("record = %+v, %t", r, ok)
	}
}

func TestFileTable_stateModeUnputtableDoneIsCountedWhenEvicted(t *testing.T) {
	now := time.Unix(5000, 0)
	sink := newLogSink()
	limit := 2*fileCost(tp("a", 1)) + ownerCost("/in/a")
	tab := newStateTable(limit, sink, 0)
	for i := 1; i <= 2; i++ {
		id := ident(i)
		id.Size = -1
		completeFinal(t, tab, tp("a", i), id, now)
	}
	if len(sink.events) != 0 {
		t.Fatalf("a record the store drops was written: %+v", sink.events)
	}
	if !tab.Track(tp("a", 3), ident(3), now, now.Add(time.Hour)) {
		t.Fatal("a done entry must make room")
	}
	if rep := tab.TakePressure(); rep.DoneEvicted != 1 {
		t.Errorf("DoneEvicted = %d", rep.DoneEvicted)
	}
	if len(sink.events) != 0 {
		t.Errorf("events = %+v", sink.events)
	}
	checkConsistency(t, tab)
}

func TestFileTable_recalledDoneIsEvictedFirstAndNotCounted(t *testing.T) {
	now := time.Unix(5000, 0)
	sink := newLogSink()
	limit := 2*fileCost(tp("a", 1)) + ownerCost("/in/a")
	tab := newStateTable(limit, sink, 0)
	for i := 1; i <= 2; i++ {
		if !tab.Recall(tp("a", i), ident(i), recordFor(ident(i), now), now) {
			t.Fatalf("Recall %d refused", i)
		}
	}
	if !tab.Track(tp("a", 3), ident(3), now, now.Add(time.Hour)) {
		t.Fatal("a recalled done entry must make room")
	}
	if _, ok := tab.Get(tp("a", 1)); ok {
		t.Error("the oldest recalled entry must be evicted")
	}
	if rep := tab.TakePressure(); rep.DoneEvicted != 0 || rep.Refused != 0 {
		t.Errorf("pressure = %+v", rep)
	}
	if len(sink.events) != 0 {
		t.Errorf("events = %+v", sink.events)
	}
	checkConsistency(t, tab)
}

// failUntilGivenUp submits path and fails it until the table gives up; it
// returns the time of the last failure.
func failUntilGivenUp(t *testing.T, tab *fileTable, path string, id scanner.FileIdentity, start time.Time) time.Time {
	t.Helper()
	at := start
	for i := range maxAttempts {
		if _, tracked := tab.Get(path); tracked {
			if got := tab.Touch(path, at); got != touchReopened {
				t.Fatalf("attempt %d: Touch = %d", i, got)
			}
		}
		trackAndSubmit(t, tab, path, id, at)
		gaveUp, _ := finishAt(tab, path, id, at, true)
		if gaveUp != (i == maxAttempts-1) {
			t.Fatalf("attempt %d: gaveUp = %t", i, gaveUp)
		}
		if i < maxAttempts-1 {
			at = at.Add(2 * time.Hour)
		}
	}
	return at
}

func TestFileTable_givenUpIsNotStored(t *testing.T) {
	now := time.Unix(5000, 0)
	p := tp("a", 1)
	t.Run("no row survives and a restart tracks the file again", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(1<<20, sink, 0)
		at := failUntilGivenUp(t, tab, p, ident(1), now)
		if n := sink.count("put", p); n != maxAttempts-1 {
			t.Errorf("puts = %d, want %d (the non-final failures only)", n, maxAttempts-1)
		}
		if last := sink.events[len(sink.events)-1]; last.op != "delete" || last.path != p {
			t.Errorf("last event = %+v, want a delete", last)
		}
		if _, ok := sink.rows[p]; ok {
			t.Fatalf("row left in the store: %+v", sink.rows[p])
		}
		if f, ok := tab.Get(p); !ok || f.phase != phaseDone || !f.retryAt.IsZero() || f.attempts != maxAttempts {
			t.Errorf("in memory the abandon stays a final done entry: %+v, %t", f, ok)
		}
		checkConsistency(t, tab)

		restarted := newStateTable(1<<20, sink, 0)
		later := at.Add(time.Hour)
		if !restarted.Track(p, ident(1), later, later) {
			t.Fatal("Track refused")
		}
		got, _, ok := restarted.PopDue(later)
		if !ok || got != p {
			t.Fatalf("PopDue() = %q, %t: the file must be retried", got, ok)
		}
		if f, _ := restarted.Get(p); f.attempts != 0 {
			t.Errorf("attempts = %d, want a fresh start", f.attempts)
		}
	})
	t.Run("a give-up with no earlier row sends one delete", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(1<<20, sink, 0)
		if !tab.Track(p, ident(1), now, now) {
			t.Fatal("Track refused")
		}
		if got, _, ok := tab.PopDue(now); !ok || got != p {
			t.Fatalf("PopDue() = %q, %t", got, ok)
		}
		tab.mu.Lock()
		tab.files[p].attempts = maxAttempts - 1
		tab.mu.Unlock()
		if gaveUp, _ := finishAt(tab, p, ident(1), now, true); !gaveUp {
			t.Fatal("setup: must give up")
		}
		if len(sink.events) != 1 || sink.events[0].op != "delete" || len(sink.rows) != 0 {
			t.Errorf("events = %+v", sink.events)
		}
	})
	t.Run("a resumed entry gives up: the failure row of the previous run goes", func(t *testing.T) {
		sink := newLogSink()
		row, _ := recordOf(ident(1), now, now.Add(time.Hour), maxAttempts-1, 0)
		sink.rows[p] = row
		resumed := newStateTable(1<<20, sink, 0)
		later := now.Add(2 * time.Hour)
		if !resumed.Resume(p, ident(1), later, later, false, row.Attempts, row.Resource) {
			t.Fatal("Resume refused")
		}
		if got, _, ok := resumed.PopDue(later); !ok || got != p {
			t.Fatalf("PopDue() = %q, %t", got, ok)
		}
		if gaveUp, _ := finishAt(resumed, p, ident(1), later, true); !gaveUp {
			t.Fatal("must give up")
		}
		if r, ok := sink.rows[p]; ok {
			t.Fatalf("row left in the store: %+v", r)
		}
		restarted := newStateTable(1<<20, sink, 0)
		if !restarted.Track(p, ident(1), later, later) {
			t.Fatal("Track refused")
		}
		if f, _ := restarted.Get(p); f.attempts != 0 {
			t.Errorf("attempts = %d, want a fresh start", f.attempts)
		}
	})
	t.Run("Resume never takes a success for a give-up", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(1<<20, sink, 0)
		if !tab.Resume(p, ident(1), now, now, false, 200, 0) {
			t.Fatal("Resume refused")
		}
		if f, _ := tab.Get(p); f.attempts != maxAttempts-1 {
			t.Errorf("attempts = %d", f.attempts)
		}
		if got, _, ok := tab.PopDue(now); !ok || got != p {
			t.Fatalf("PopDue() = %q, %t", got, ok)
		}
		if gaveUp, _ := finishAt(tab, p, ident(1), now, false); gaveUp {
			t.Fatal("a success is not a give-up")
		}
		if r, ok := sink.rows[p]; !ok || r.RetryAt != 0 || sink.count("delete", p) != 0 {
			t.Errorf("row = %+v, %t, events = %+v", r, ok, sink.events)
		}
	})
	t.Run("Recall never takes a forged row for a give-up", func(t *testing.T) {
		tab := newStateTable(1<<20, newLogSink(), 0)
		r, _ := recordOf(ident(1), now, now.Add(time.Hour), 255, 0)
		if !tab.Recall(p, ident(1), r, now) {
			t.Fatal("Recall refused")
		}
		if f, _ := tab.Get(p); f.attempts != maxAttempts-1 {
			t.Errorf("attempts = %d", f.attempts)
		}
	})
	t.Run("an abandon replacing an analysed row removes it", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(1<<20, sink, time.Hour)
		completeFinal(t, tab, p, ident(1), now)
		row := sink.rows[p]
		if !recordMatches(row, ident(1)) {
			t.Fatal("setup: the analysed row must match")
		}
		failUntilGivenUp(t, tab, p, ident(1), now.Add(2*time.Hour))
		if r, ok := sink.rows[p]; ok {
			t.Fatalf("the analysed row is still stored: %+v", r)
		}
	})
	t.Run("a success and a non-final failure still write", func(t *testing.T) {
		sink := newLogSink()
		tab := newStateTable(1<<20, sink, 0)
		trackAndSubmit(t, tab, p, ident(1), now)
		finishAt(tab, p, ident(1), now, true)
		if r := sink.rows[p]; r.Attempts != 1 || r.RetryAt == 0 {
			t.Errorf("failure row = %+v", r)
		}
		if got := tab.Touch(p, now.Add(2*time.Hour)); got != touchReopened {
			t.Fatalf("Touch = %d", got)
		}
		trackAndSubmit(t, tab, p, ident(1), now.Add(2*time.Hour))
		finishAt(tab, p, ident(1), now.Add(2*time.Hour), false)
		if r := sink.rows[p]; r.RetryAt != 0 || r.Analyzed != now.Add(2*time.Hour).Unix() {
			t.Errorf("success row = %+v", r)
		}
		if sink.count("delete", p) != 0 {
			t.Errorf("events = %+v", sink.events)
		}
	})
}
