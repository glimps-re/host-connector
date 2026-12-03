package handler

import (
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/scanner"
)

const cursorTestOwner = "/in/solo"

// setCursor gives an owner a cursor, charged like missTurn does.
func setCursor(tab *fileTable, owner string, c ownerCursor) {
	tab.cursors[owner] = &c
	tab.cursorBytes += cursorCost(owner)
}

func setResume(tab *fileTable, owner, resume string) {
	setCursor(tab, owner, ownerCursor{resume: ownerRel(owner, resume)})
}

// finishDue takes every entry due at until out of the table and records it as
// processed for good; each, when set, sees its path and stamp first. It returns
// the number of entries finished.
func finishDue(tab *fileTable, until time.Time, each func(path string, stamp scanner.FileIdentity)) int {
	n := 0
	for {
		p, stamp, ok := tab.PopDue(until)
		if !ok {
			return n
		}
		if each != nil {
			each(p, stamp)
		}
		tab.Done(p, time.Time{}, 1)
		n++
	}
}

// fillSubmitted fills the table with path(0), path(1)… until it refuses one,
// hands every entry to the analysis and opens a rescan: from then on the table
// refuses every new file and evicts nothing.
func fillSubmitted(t *testing.T, tab *fileTable, now time.Time, path func(i int) string) {
	t.Helper()
	for i := 0; tab.Track(path(i), scanner.FileIdentity{Size: 1}, now, now); i++ {
		if i > 100_000 {
			t.Fatal("the table never fills")
		}
	}
	for {
		if _, _, ok := tab.PopDue(now); !ok {
			break
		}
	}
	tab.BeginRescan()
}

// submittedFull is fillSubmitted with the files of owner.
func (c *ctTable) submittedFull(t *testing.T, owner string) {
	t.Helper()
	fillSubmitted(t, c.fileTable, c.now, func(i int) string { return ctPath(owner, i) })
}

func (c *ctTable) walked(owner string, n int, delay time.Duration) bool {
	return c.TrackWalked(ctPath(owner, n), scanner.FileIdentity{Size: int64(n)}, c.now, c.now.Add(delay))
}

// fillWith tracks files of owner from first until the table refuses one, and
// returns how many it holds.
func (c *ctTable) fillWith(t *testing.T, owner string, first int, delay time.Duration) int {
	t.Helper()
	n := 0
	for c.track(owner, first+n, delay) {
		n++
		if n > 1000 {
			t.Fatal("the table never fills")
		}
	}
	return n
}

func TestTrackWalked_behindTheResumePointEvictsNothing(t *testing.T) {
	const delay = time.Hour
	resume := ctPath("solo", 500)
	t.Run("an owner full of done entries is refused", func(t *testing.T) {
		c := newCTTable(40)
		n := c.fillWith(t, "solo", 0, delay)
		finishDue(c.fileTable, c.now.Add(24*time.Hour), nil)
		setResume(c.fileTable, cursorTestOwner, resume)
		c.TakePressure()
		if c.walked("solo", 100, delay) {
			t.Fatal("a file before the resume point was admitted by evicting a done entry of its owner")
		}
		if got := c.count("solo"); got != n {
			t.Errorf("solo holds %d entries, want the %d done ones untouched", got, n)
		}
		if rep := c.TakePressure(); rep.DoneEvicted != 0 || rep.Refused != 1 {
			t.Errorf("report = %+v, want one refusal and no eviction", rep)
		}
		if !c.walked("solo", 600, delay) {
			t.Error("a file after the resume point must be admitted by evicting a done entry")
		}
	})
	t.Run("a smaller owner under its quota does not take the done entries of the largest", func(t *testing.T) {
		c := newCTTable(40, "big", "small")
		c.track("small", 0, delay+time.Second)
		c.fillWith(t, "big", 0, delay)
		finishDue(c.fileTable, c.now.Add(delay), nil)
		setResume(c.fileTable, "/in/small", ctPath("small", 500))
		before := c.count("big")
		if c.walked("small", 100, delay) {
			t.Fatal("a file before the resume point evicted a done entry of the largest owner")
		}
		if got := c.count("big"); got != before {
			t.Errorf("big holds %d entries, want %d", got, before)
		}
		if !c.walked("small", 600, delay) {
			t.Error("a file after the resume point must take a done entry of the largest owner")
		}
	})
	t.Run("a table with room admits it", func(t *testing.T) {
		c := newCTTable(40)
		c.track("solo", 0, delay)
		setResume(c.fileTable, cursorTestOwner, resume)
		if !c.walked("solo", 100, delay) {
			t.Error("a file before the resume point was refused although the table has room")
		}
	})
	t.Run("an already tracked path behaves as with Track", func(t *testing.T) {
		c := newCTTable(40)
		p := ctPath("solo", 100)
		c.Track(p, scanner.FileIdentity{Size: 1}, c.now, c.now.Add(time.Minute))
		setResume(c.fileTable, cursorTestOwner, resume)
		later := c.now.Add(time.Hour)
		if !c.TrackWalked(p, scanner.FileIdentity{Size: 2}, c.now, later) {
			t.Fatal("a tracked path was refused")
		}
		if f, _ := c.Get(p); !f.deadline.Equal(later) || f.stamp.Size != 2 {
			t.Errorf("entry = %+v, want the deadline pushed back and the new stamp", f)
		}
	})
}

func TestTrackWalked_pendingResumePoint(t *testing.T) {
	const delay = time.Hour
	pending := func(c *ctTable) string {
		if cur := c.cursors[cursorTestOwner]; cur != nil {
			return cur.pending
		}
		return ""
	}
	t.Run("the first refusal in walk order is kept", func(t *testing.T) {
		c := newCTTable(40)
		c.submittedFull(t, "solo")
		for _, n := range []int{300, 100, 200} {
			c.walked("solo", n, delay)
		}
		if got, want := pending(c), ownerRel(cursorTestOwner, ctPath("solo", 100)); got != want {
			t.Errorf("pending = %q, want %q: the smallest path refused", got, want)
		}
	})
	t.Run("a refusal farther than the pending one is ignored", func(t *testing.T) {
		c := newCTTable(40)
		c.submittedFull(t, "solo")
		c.walked("solo", 100, delay)
		c.walked("solo", 900, delay)
		if got, want := pending(c), ownerRel(cursorTestOwner, ctPath("solo", 100)); got != want {
			t.Errorf("pending = %q, want %q", got, want)
		}
	})
	t.Run("a file before the resume point is never a pending one", func(t *testing.T) {
		c := newCTTable(40)
		c.submittedFull(t, "solo")
		setResume(c.fileTable, cursorTestOwner, ctPath("solo", 500))
		c.walked("solo", 100, delay)
		if got := pending(c); got != "" {
			t.Errorf("pending = %q, want none: the file was only before the resume point", got)
		}
		c.walked("solo", 700, delay)
		if got, want := pending(c), ownerRel(cursorTestOwner, ctPath("solo", 700)); got != want {
			t.Errorf("pending = %q, want %q", got, want)
		}
	})
	t.Run("Track records nothing", func(t *testing.T) {
		c := newCTTable(40)
		c.submittedFull(t, "solo")
		c.track("solo", 100, delay)
		if len(c.cursors) != 0 || c.cursorBytes != 0 {
			t.Errorf("cursors = %v (%d bytes), want none: a refusal outside a walk is not a lost turn", c.cursors, c.cursorBytes)
		}
	})
}

func TestTrackWalked_aWaitingEntryEvictedDuringAWalkIsALostTurn(t *testing.T) {
	const delay = time.Hour
	setup := func(t *testing.T) *ctTable {
		t.Helper()
		c := newCTTable(40, "big", "small")
		c.fillWith(t, "big", 0, delay)
		c.BeginRescan()
		return c
	}
	t.Run("by TrackWalked", func(t *testing.T) {
		c := setup(t)
		before := map[string]bool{}
		for n := range 1000 {
			if _, ok := c.Get(ctPath("big", n)); ok {
				before[ctPath("big", n)] = true
			}
		}
		if !c.walked("small", 0, delay) {
			t.Fatal("small was refused: the newest waiting entries of big must yield")
		}
		first := ""
		for n := range 1000 {
			p := ctPath("big", n)
			if _, ok := c.Get(p); before[p] && !ok && first == "" {
				first = p
			}
		}
		if first == "" {
			t.Fatal("no waiting entry of big was evicted")
		}
		cur := c.cursors["/in/big"]
		if cur == nil || cur.pending != ownerRel("/in/big", first) {
			t.Fatalf("cursor of big = %+v, want pending %q: the evicted entry was admitted and not analyzed", cur, first)
		}
		c.EndRescan(nil, false)
		if cur := c.cursors["/in/big"]; cur == nil || cur.resume != ownerRel("/in/big", first) {
			t.Errorf("cursor of big after the rescan = %+v, want resume %q", cur, first)
		}
	})
	t.Run("by Track", func(t *testing.T) {
		c := setup(t)
		if !c.track("small", 0, delay) {
			t.Fatal("small was refused")
		}
		if len(c.cursors) != 0 {
			t.Errorf("cursors = %v, want none: an eviction outside a walk is not recorded", c.cursors)
		}
	})
}

// One rescan moves the cursors: what a rescan does with the pending point,
// and with the cursors of an owner whose walk may have stopped early. How long
// a cursor without pending point survives is TestEndRescan_aCursorWithoutPending….
func TestEndRescan_movesTheCursors(t *testing.T) {
	other := "/in/other"
	tests := []struct {
		name        string
		resume      string
		pending     string
		unreadable  []string
		overflow    bool
		wantResume  string
		wantPending string
		wantKept    bool
	}{
		{name: "no pending point starts again from the first file", resume: "/in/solo/f5", wantKept: false},
		{name: "the pending point becomes the resume point", resume: "/in/solo/f5", pending: "/in/solo/f9", wantResume: "/in/solo/f9", wantKept: true},
		{name: "a first pending point", pending: "/in/solo/f9", wantResume: "/in/solo/f9", wantKept: true},
		{name: "the folder of the owner is unreadable, a pending point still moves the cursor", resume: "/in/solo/f5", pending: "/in/solo/f9", unreadable: []string{"/in/solo"}, wantResume: "/in/solo/f9", wantKept: true},
		{name: "the folder of the owner is unreadable, no pending point keeps the cursor", resume: "/in/solo/f5", unreadable: []string{"/in/solo"}, wantResume: "/in/solo/f5", wantKept: true},
		{name: "an ancestor of the owner is unreadable, a pending point still moves the cursor", resume: "/in/solo/f5", pending: "/in/solo/f9", unreadable: []string{"/in"}, wantResume: "/in/solo/f9", wantKept: true},
		{name: "an ancestor of the owner is unreadable, no pending point keeps the cursor", resume: "/in/solo/f5", unreadable: []string{"/in"}, wantResume: "/in/solo/f5", wantKept: true},
		{name: "another folder is unreadable", resume: "/in/solo/f5", pending: "/in/solo/f9", unreadable: []string{other}, wantResume: "/in/solo/f9", wantKept: true},
		{name: "too many unreadable folders, a pending point still moves the cursor", resume: "/in/solo/f5", pending: "/in/solo/f9", overflow: true, wantResume: "/in/solo/f9", wantKept: true},
		{name: "too many unreadable folders, no pending point keeps the cursor", resume: "/in/solo/f5", overflow: true, wantResume: "/in/solo/f5", wantKept: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tab := newTestTable(1<<20, 25)
			setCursor(tab, cursorTestOwner, ownerCursor{resume: tt.resume, pending: tt.pending})
			tab.BeginRescan()
			tab.EndRescan(tt.unreadable, tt.overflow)
			c := tab.cursors[cursorTestOwner]
			if (c != nil) != tt.wantKept {
				t.Fatalf("cursor = %+v, want kept %v", c, tt.wantKept)
			}
			if c == nil {
				if tab.cursorBytes != 0 {
					t.Errorf("cursorBytes = %d, want 0 without any cursor", tab.cursorBytes)
				}
				return
			}
			if c.resume != tt.wantResume || c.pending != tt.wantPending {
				t.Errorf("cursor = %+v, want resume %q and pending %q", c, tt.wantResume, tt.wantPending)
			}
			if want := cursorCost(cursorTestOwner); tab.cursorBytes != want {
				t.Errorf("cursorBytes = %d, want %d", tab.cursorBytes, want)
			}
		})
	}
}

func TestEndRescan_cursorBytesComeBackToZeroWhenNoOwnerRotates(t *testing.T) {
	const delay = time.Hour
	c := newCTTable(40)
	c.submittedFull(t, "solo")
	for n := range 5 {
		c.walked("solo", 100+n, delay)
	}
	c.EndRescan(nil, false)
	if c.cursorBytes <= 0 {
		t.Fatalf("cursorBytes = %d, want a cursor counted", c.cursorBytes)
	}
	finishDue(c.fileTable, c.now.Add(24*time.Hour), nil)
	c.BeginRescan()
	c.EndRescan(nil, false)
	if len(c.cursors) != 0 || c.cursorBytes != 0 {
		t.Errorf("cursors = %v (%d bytes), want none after a rescan that refuses nothing", c.cursors, c.cursorBytes)
	}
}

func TestTrackWalked_theCursorSurvivesItsOwnerLeavingTheTable(t *testing.T) {
	const delay = time.Hour
	c := newCTTable(40, "solo", "other")
	for n := range 3 {
		c.track("solo", n, delay)
	}
	resume := ctPath("solo", 2)
	setResume(c.fileTable, cursorTestOwner, resume)
	for n := range 3 {
		c.Forget(ctPath("solo", n))
	}
	if c.Owners() != 0 {
		t.Fatalf("setup: the owner must be gone, owners = %d", c.Owners())
	}
	c.submittedFull(t, "other")
	c.walked("solo", 0, delay)
	if cur := c.cursors[cursorTestOwner]; cur == nil || cur.resume != ownerRel(cursorTestOwner, resume) || cur.pending != "" {
		t.Fatalf("cursor = %+v, want resume %q kept and the file before it left out of pending", cur, resume)
	}
	c.walked("solo", 5, delay)
	if cur := c.cursors[cursorTestOwner]; cur == nil || cur.pending != ownerRel(cursorTestOwner, ctPath("solo", 5)) {
		t.Errorf("cursor = %+v, want pending %q", cur, ctPath("solo", 5))
	}
}

func TestOwnerRel(t *testing.T) {
	tests := []struct {
		owner, path, want string
	}{
		{"/in/u0", "/in/u0/f", "f"},
		{"/in/u0", "/in/u0/a/b", "a/b"},
		{"/in/u0", "/in/u0", "/in/u0"},
		{"/in/u0", "/in/u0x/f", "/in/u0x/f"},
		{"/in/u0", "/in/u0-b/f", "/in/u0-b/f"},
		{"/in/u0", "/elsewhere/f", "/elsewhere/f"},
		{"/in/u0", "/in/u0/", "/in/u0/"},
		{"/in/u0", "", ""},
		{"/in/u0", "/in/u0//", "/"},
		{"", "/in/f", "in/f"},
		{"/", "/f", "f"},
		{"/", "/", "/"},
		{"/in/u0", "/in", "/in"},
	}
	for _, tt := range tests {
		if got := ownerRel(tt.owner, tt.path); got != tt.want {
			t.Errorf("ownerRel(%q, %q) = %q, want %q", tt.owner, tt.path, got, tt.want)
		}
	}
}
