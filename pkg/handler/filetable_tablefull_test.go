package handler

import (
	"fmt"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/scanner"
)

const fullOfDoneOwners = 48

// fullOfDoneTable is a table of 48 equal owners holding total files each, the
// first donePerOwner of every owner being done.
func fullOfDoneTable(t *testing.T, donePerOwner, total int) *fileTable {
	t.Helper()
	now := time.Unix(1000, 0)
	entry := int64(len(tp("u00", 0))) + fileOverhead
	own := int64(len("/in/u00")) + ownerOverhead
	tab := newTestTable(fullOfDoneOwners*own+int64(fullOfDoneOwners*total)*entry, 25)
	for o := range fullOfDoneOwners {
		for i := range total {
			tab.Track(tp(fmt.Sprintf("u%02d", o), i), scanner.FileIdentity{}, now, now.Add(time.Duration(i)*time.Second))
		}
	}
	for range fullOfDoneOwners * donePerOwner {
		p, _, ok := tab.PopDue(now.Add(time.Hour))
		if !ok {
			t.Fatal("expected a due entry")
		}
		tab.Done(p, time.Time{}, 1)
	}
	tab.mu.Lock()
	defer tab.mu.Unlock()
	for name, o := range tab.owners {
		if o.bytes*2 > tab.maxBytes {
			t.Fatalf("setup: owner %s holds %d of %d bytes, want every owner under half", name, o.bytes, tab.maxBytes)
		}
	}
	if tab.doneBytes*2 <= tab.maxBytes && donePerOwner*2 > total {
		t.Fatalf("setup: done bytes %d of %d, want over half", tab.doneBytes, tab.maxBytes)
	}
	return tab
}

func TestFileTable_takePressureSeesATableFullOfDoneWhoseOwnersAreAllUnderHalf(t *testing.T) {
	now := time.Unix(1000, 0)
	tests := []struct {
		name         string
		donePerOwner int
		arrivals     int
		wantFull     bool
		wantEvicted  bool
	}{
		{name: "all done and arrivals", donePerOwner: 4, arrivals: 48, wantFull: true, wantEvicted: true},
		{name: "one arrival is enough", donePerOwner: 4, arrivals: 1, wantFull: true, wantEvicted: true},
		{name: "40 percent done and arrivals", donePerOwner: 2, arrivals: 48, wantFull: false},
		{name: "all done and no arrival", donePerOwner: 4, arrivals: 0, wantFull: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tab := fullOfDoneTable(t, tt.donePerOwner, 5)
			tab.TakePressure()
			for i := range tt.arrivals {
				tab.Track(tp(fmt.Sprintf("u%02d", i%fullOfDoneOwners), 100+i), scanner.FileIdentity{}, now, now.Add(time.Hour))
			}
			rep := tab.TakePressure()
			if rep.FullOfDone != tt.wantFull {
				t.Errorf("FullOfDone = %v, want %v (report %+v)", rep.FullOfDone, tt.wantFull, rep)
			}
			if tt.wantEvicted && rep.DoneEvicted == 0 {
				t.Error("DoneEvicted = 0, want done entries evicted")
			}
			if !tt.wantFull && rep.DoneEvicted > 0 && tt.donePerOwner == 4 {
				t.Errorf("DoneEvicted = %d without any arrival", rep.DoneEvicted)
			}
			if again := tab.TakePressure(); again.FullOfDone || again.DoneEvicted != 0 {
				t.Errorf("second report = %+v, want the flag and the counter reset by TakePressure", again)
			}
		})
	}
}

func TestFileTable_pressureReportCarriesTheStateOfTheTable(t *testing.T) {
	const owners, total, done = fullOfDoneOwners, 5, 3
	tab := fullOfDoneTable(t, done, total)
	rep := tab.TakePressure()
	if rep.Files != owners*total {
		t.Errorf("Files = %d, want %d", rep.Files, owners*total)
	}
	if rep.DoneFiles != owners*done {
		t.Errorf("DoneFiles = %d, want %d", rep.DoneFiles, owners*done)
	}
	tab.mu.Lock()
	used := tab.used
	tab.mu.Unlock()
	if rep.Used != used || rep.Used <= 0 {
		t.Errorf("Used = %d, want the %d bytes counted by the table", rep.Used, used)
	}
}

func TestFileTable_doneFilesFollowEveryWayOutOfTheDonePhase(t *testing.T) {
	now := time.Unix(1000, 0)
	tab := newTestTable(1<<20, 25)
	stamp := scanner.FileIdentity{Size: 1}
	paths := make([]string, 5)
	for i := range paths {
		paths[i] = tp("u", i)
		tab.Track(paths[i], stamp, now, now)
	}
	for range paths {
		p, _, ok := tab.PopDue(now)
		if !ok {
			t.Fatal("expected a due entry")
		}
		tab.Done(p, time.Time{}, 1)
	}
	if got := tab.TakePressure().DoneFiles; got != 5 {
		t.Fatalf("DoneFiles = %d after 5 outcomes, want 5", got)
	}
	tab.Forget(paths[0])
	if got := tab.TakePressure().DoneFiles; got != 4 {
		t.Errorf("DoneFiles = %d after a done file was forgotten, want 4", got)
	}
	tab.Track(paths[1], scanner.FileIdentity{Size: 2}, now.Add(time.Minute), now.Add(time.Minute))
	if got := tab.TakePressure().DoneFiles; got != 3 {
		t.Errorf("DoneFiles = %d after a done file changed and waits again, want 3", got)
	}
	p, _, ok := tab.PopDue(now.Add(time.Hour))
	if !ok {
		t.Fatal("expected the changed file to be due")
	}
	tab.Done(p, time.Time{}, 1)
	if got := tab.TakePressure().DoneFiles; got != 4 {
		t.Errorf("DoneFiles = %d after the changed file was processed again, want 4", got)
	}
}

func TestFileTable_noRefusalAndNoDoneEvictionIsNotFullOfDone(t *testing.T) {
	now := time.Unix(1000, 0)
	tab := fullOfDoneTable(t, 4, 5)
	tab.TakePressure()
	p := tp("u00", 0)
	tab.Forget(p)
	tab.Track(p, scanner.FileIdentity{Size: 9}, now, now.Add(time.Hour))
	if rep := tab.TakePressure(); rep.FullOfDone {
		t.Errorf("FullOfDone = true with no refusal and no done eviction (report %+v)", rep)
	}
}

func TestFileTable_aRefusalAloneRaisesFullOfDone(t *testing.T) {
	const small = 20
	now := time.Unix(1000, 0)
	entry := int64(len(tp("big", 0))) + fileOverhead
	own := int64(len("/in/big")) + ownerOverhead
	tab := newTestTable((small+1)*own+(20+2*small)*entry, 25)
	for i := range 20 {
		tab.Track(tp("big", i), scanner.FileIdentity{}, now, now)
	}
	for o := range small {
		for i := range 2 {
			tab.Track(tp(fmt.Sprintf("s%02d", o), i), scanner.FileIdentity{}, now, now.Add(time.Minute))
		}
	}
	for range 20 {
		if _, _, ok := tab.PopDue(now); !ok {
			t.Fatal("expected a due entry of big")
		}
	}
	for range 2 * small {
		p, _, ok := tab.PopDue(now.Add(time.Hour))
		if !ok {
			t.Fatal("expected a due entry of a small owner")
		}
		tab.Done(p, time.Time{}, 1)
	}
	tab.TakePressure()
	if tab.Track(tp("big", 100), scanner.FileIdentity{}, now, now) {
		t.Fatal("setup: the largest owner, holding only submitted entries, must be refused")
	}
	rep := tab.TakePressure()
	if rep.Refused != 1 || rep.DoneEvicted != 0 {
		t.Fatalf("report %+v, want one refusal and no done eviction", rep)
	}
	if !rep.FullOfDone {
		t.Errorf("FullOfDone = false after a refusal with done entries over half of the table (report %+v)", rep)
	}
}

// A single owner full of done entries evicts its own, for its own arrivals:
// they must be counted and reported even though no other owner is involved.
func TestFileTable_doneEntriesEvictedForTheirOwnerAreCountedAndFullOfDone(t *testing.T) {
	const files = 100
	now := time.Unix(1000, 0)
	tests := []struct {
		name    string
		retryAt time.Time
		final   int
		retry   int
	}{
		{name: "final entries", final: files},
		{name: "entries to retry", retryAt: now.Add(24 * time.Hour), retry: files},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tab := newTestTable(40*(int64(len(tp("solo", 0)))+fileOverhead)+int64(len("/in/solo"))+ownerOverhead, 25)
			for n := 0; tab.Track(tp("solo", n), scanner.FileIdentity{}, now, now.Add(time.Hour)); n++ {
				if n > 1000 {
					t.Fatal("the table never fills")
				}
			}
			for {
				p, _, ok := tab.PopDue(now.Add(2 * time.Hour))
				if !ok {
					break
				}
				tab.Done(p, tt.retryAt, 1)
			}
			tab.TakePressure()
			for i := range files {
				if !tab.Track(tp("solo", 5000+i), scanner.FileIdentity{}, now, now) {
					t.Fatalf("arrival %d refused: its own done entries must be evicted", i)
				}
				if p, _, ok := tab.PopDue(now); ok {
					tab.Done(p, tt.retryAt, 1)
				}
			}
			rep := tab.TakePressure()
			if rep.DoneEvicted != files || !rep.FullOfDone {
				t.Errorf("DoneEvicted = %d, FullOfDone = %v, want %d and true (report %+v)", rep.DoneEvicted, rep.FullOfDone, files, rep)
			}
			p := rep.Owners["/in/solo"]
			if p == nil {
				t.Fatalf("owners = %v, want the solo owner named", rep.Owners)
			}
			if p.Final != tt.final || p.Retry != tt.retry || p.Waiting != 0 {
				t.Errorf("pressure on solo = %+v, want %d final and %d retry entries evicted", p, tt.final, tt.retry)
			}
		})
	}
}

// DoneFiles must describe the table when it was full, not after the
// evictions that the full table caused.
func TestFileTable_doneFilesOfAFullTableSurviveTheEvictionsItCaused(t *testing.T) {
	now := time.Unix(1000, 0)
	tab := fullOfDoneTable(t, 4, 5)
	tab.TakePressure()
	const doneBefore = fullOfDoneOwners * 4
	for i := range fullOfDoneOwners * 2 {
		tab.Track(tp(fmt.Sprintf("u%02d", i%fullOfDoneOwners), 100+i), scanner.FileIdentity{}, now, now.Add(time.Hour))
	}
	tab.mu.Lock()
	doneNow := tab.doneFiles
	tab.mu.Unlock()
	if doneNow >= doneBefore {
		t.Fatalf("setup: %d done files left of %d, want evictions", doneNow, doneBefore)
	}
	rep := tab.TakePressure()
	if !rep.FullOfDone {
		t.Fatalf("setup: FullOfDone = false (report %+v)", rep)
	}
	if rep.DoneFiles <= doneNow || rep.DoneFiles > doneBefore {
		t.Errorf("DoneFiles = %d, want the count when the table was found full (%d down to %d), not %d after the evictions", rep.DoneFiles, doneBefore, doneNow+1, doneNow)
	}
}
