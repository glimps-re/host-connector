package handler

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/scanner"
)

// longPath is a path of the owner /in/solo, longer than maxCursorPath, whose
// first maxCursorPath bytes are shared by every file of the same group.
func longPath(group string, n int) string {
	return fmt.Sprintf("/in/solo/%s%s/f%04d", group, strings.Repeat("d", 2*maxCursorPath), n)
}

// fullOfSubmitted returns a table of limit bytes that refuses every new file
// without evicting, in the middle of a rescan.
func fullOfSubmitted(t *testing.T, limit int64, paths func(i int) string) *fileTable {
	t.Helper()
	tab := newFileTable(limit, 25, nil, []string{"/in"})
	fillSubmitted(t, tab, time.Unix(1000, 0), paths)
	return tab
}

func walkedAt(tab *fileTable, path string) bool {
	now := time.Unix(1000, 0)
	return tab.TrackWalked(path, scanner.FileIdentity{Size: 1}, now, now)
}

func TestFileTable_cursorBudgetHasAFloorForSmallTables(t *testing.T) {
	if got := newFileTable(4000, 25, nil, nil).cursorBudget; got != minCursorBudget {
		t.Errorf("cursorBudget of a 4000-byte table = %d, want the floor %d", got, minCursorBudget)
	}
	if got, want := newFileTable(1<<30, 25, nil, nil).cursorBudget, int64(1<<30)/cursorBudgetDiv; got != want {
		t.Errorf("cursorBudget of a 1 GiB table = %d, want %d", got, want)
	}
	if minCursorBudget*cursorBudgetDiv > minTrackedMemory {
		t.Errorf("the floor %d would change the total of a configuration at the minimum %d", minCursorBudget, minTrackedMemory)
	}
}

func TestTrackWalked_aSmallTableWithLongPathsStillMakesACursor(t *testing.T) {
	path := func(i int) string { return fmt.Sprintf("/in/solo/%s%d", strings.Repeat("x", 250), i) }
	tab := fullOfSubmitted(t, 4000, path)
	if walkedAt(tab, path(1000)) {
		t.Fatal("a file was admitted in a table full of submitted entries")
	}
	if tab.cursors["/in/solo"] == nil {
		t.Fatalf("no cursor after a refusal: a small table must still rotate (cost %d, budget %d)", cursorCost("/in/solo"), tab.cursorBudget)
	}
}

func TestTrackWalked_aLongPointIsTruncatedToItsPrefixAndCostsTheSame(t *testing.T) {
	const owner = "/in/solo"
	p := longPath("a", 1)
	point := ownerRel(owner, p)[:maxCursorPath]
	tab := fullOfSubmitted(t, 1<<20, func(i int) string { return fmt.Sprintf("%s/s%06d", owner, i) })
	walkedAt(tab, p)
	c := tab.cursors[owner]
	if c == nil {
		t.Fatal("no cursor")
	}
	if c.pending != point {
		t.Fatalf("pending = %d bytes %q..., want the first %d bytes of the path below its owner: a prefix is before the real point, never after it", len(c.pending), c.pending[:20], maxCursorPath)
	}
	if want := cursorCost(owner); tab.cursorBytes != want {
		t.Errorf("cursorBytes = %d for a path of %d bytes, want the fixed %d", tab.cursorBytes, len(p), want)
	}
	tab.EndRescan(nil, false)
	if c := tab.cursors[owner]; c == nil || c.resume != point {
		t.Fatalf("cursor = %+v, want resume %q...", c, point[:20])
	}
	if !tab.cursors[owner].before("0") {
		t.Error("a file sorted before the truncated point must be behind it")
	}
	if tab.cursors[owner].before(ownerRel(owner, p)) {
		t.Error("the file of the truncated point is not behind its own prefix")
	}
	if tab.cursors[owner].before(ownerRel(owner, longPath("a", 2))) {
		t.Error("a file sharing the truncated prefix, after it, must not be behind: no file is skipped")
	}
}

func TestTrackWalked_aRefusalAtTheTruncatedResumePointMakesNoProgress(t *testing.T) {
	const owner = "/in/solo"
	group := longPath("g", 0)
	tab := fullOfSubmitted(t, 1<<20, func(i int) string { return fmt.Sprintf("%s/s%06d", owner, i) })
	setResume(tab, owner, ownerRel(owner, group)[:maxCursorPath])
	tab.TakePressure()
	walkedAt(tab, longPath("g", 5))
	if c := tab.cursors[owner]; c.pending != "" {
		t.Fatalf("pending = %q..., want none: a refusal in the group of the resume point would hold the cursor there forever", c.pending[:20])
	}
	if got := tab.TakePressure().CursorlessTurns; got != 1 {
		t.Errorf("CursorlessTurns = %d, want 1: the refusal ignored for lack of progress must be reported", got)
	}
	farther := longPath("h", 5)
	walkedAt(tab, farther)
	if c := tab.cursors[owner]; c.pending != ownerRel(owner, farther)[:maxCursorPath] {
		t.Errorf("pending = %q..., want the point of a file past the group", c.pending)
	}
}

func TestTrackWalked_ownersWithoutACursorSlotAreCountedAndTheOthersKeepTheirs(t *testing.T) {
	const owners = 200
	path := func(i int) string { return fmt.Sprintf("/in/f%06d/x", i) }
	tab := fullOfSubmitted(t, 1<<20, func(i int) string { return fmt.Sprintf("/in/solo/s%06d", i) })
	slots := int(tab.cursorBudget / cursorCost("/in/f000000"))
	if slots >= owners || slots < 10 {
		t.Fatalf("setup: %d slots for %d owners", slots, owners)
	}
	for i := range owners {
		walkedAt(tab, path(i))
		if tab.cursorBytes > tab.cursorBudget {
			t.Fatalf("after %d owners the cursors take %d bytes, over the budget %d", i+1, tab.cursorBytes, tab.cursorBudget)
		}
	}
	rep := tab.TakePressure()
	if len(tab.cursors) != slots {
		t.Errorf("%d cursors, want %d: the budget holds that many", len(tab.cursors), slots)
	}
	if want := owners - slots; rep.CursorlessTurns != want {
		t.Errorf("CursorlessTurns = %d, want %d", rep.CursorlessTurns, want)
	}
	if again := tab.TakePressure(); again.CursorlessTurns != 0 {
		t.Errorf("CursorlessTurns after a take = %d, want it reset", again.CursorlessTurns)
	}

	// An owner that has a cursor keeps recording its turns with the budget full.
	tab.BeginRescan()
	tab.EndRescan(nil, false)
	for i := range slots {
		if tab.cursors[fmt.Sprintf("/in/f%06d", i)] == nil {
			t.Fatalf("owner %d lost its cursor at the end of the rescan, want a pending point to move it", i)
		}
	}
	if tab.cursorBytes+cursorCost("/in/f000000") <= tab.cursorBudget {
		t.Fatalf("setup: the budget must be full, %d of %d", tab.cursorBytes, tab.cursorBudget)
	}
	tab.BeginRescan()
	later := "/in/f000000/zz"
	walkedAt(tab, later)
	if c := tab.cursors["/in/f000000"]; c == nil || c.pending != ownerRel("/in/f000000", later) {
		t.Errorf("cursor = %+v, want the pending point recorded although the budget is full", c)
	}
	if got := tab.TakePressure().CursorlessTurns; got != 0 {
		t.Errorf("CursorlessTurns = %d, want 0: the owner has its slot", got)
	}
}

// A victim that finished its rotation drops files before its resume point
// while the unreadable folders of a hostile owner keep the rescans in
// overflow: its cursor must not stay forever, or those files only take free
// room, which a full table never has.
func TestEndRescan_aPersistentOverflowStillServesTheFilesBeforeTheResumePoint(t *testing.T) {
	for _, overflow := range []bool{false, true} {
		t.Run(fmt.Sprintf("overflow=%v", overflow), func(t *testing.T) {
			r := newShareRun(t, int64(40)*fileCost("/in/v/f0000")+2*ownerCost("/in/v"), 0, 0)
			r.overflow = overflow
			for i := range 60 {
				r.add(fmt.Sprintf("/in/v/f%04d", i))
			}
			for i := range 200 {
				r.add(fmt.Sprintf("/in/x/f%04d", i))
			}
			const (
				appears = 10
				cycles  = 40
			)
			var late []string
			served := r.rotate(cycles, func(cy int) {
				if cy != appears {
					return
				}
				for i := range 5 {
					late = append(late, fmt.Sprintf("/in/v/a%04d", i))
					r.add(late[i])
				}
			}, nil)
			for _, p := range late {
				cy, ok := served[p]
				if !ok || cy > appears+maxProtectedScans+2 {
					t.Errorf("%s dropped at cycle %d was first served at cycle %v (served %v), want within %d cycles", p, appears, cy, ok, maxProtectedScans+2)
				}
			}
			for _, p := range r.order {
				if _, ok := served[p]; !ok {
					t.Errorf("%s was never served in %d cycles", p, cycles)
				}
			}
		})
	}
}

func TestEndRescan_aCursorWithoutPendingIsHeldForMaxProtectedScansOnly(t *testing.T) {
	const owner = "/in/v"
	hold := func(tab *fileTable, unreadable []string, overflow bool) {
		tab.BeginRescan()
		tab.EndRescan(unreadable, overflow)
	}
	for _, tt := range []struct {
		name       string
		unreadable []string
		overflow   bool
	}{
		{name: "an unreadable owner folder", unreadable: []string{owner}},
		{name: "an unreadable ancestor", unreadable: []string{"/in"}},
		{name: "overflow", overflow: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tab := newTestTable(1<<20, 25)
			setResume(tab, owner, "/in/v/f5")
			for held := 1; held <= maxProtectedScans; held++ {
				hold(tab, tt.unreadable, tt.overflow)
				if tab.cursors[owner] == nil {
					t.Fatalf("cursor released after %d holds, want it kept for %d", held, maxProtectedScans)
				}
			}
			hold(tab, tt.unreadable, tt.overflow)
			if tab.cursors[owner] != nil {
				t.Fatalf("cursor still held after %d consecutive holds, want it released", maxProtectedScans+1)
			}
			if tab.cursorBytes != 0 {
				t.Errorf("cursorBytes = %d, want 0 after the release", tab.cursorBytes)
			}
		})
	}
	t.Run("a pending point applied starts the count again", func(t *testing.T) {
		tab := newTestTable(1<<20, 25)
		setCursor(tab, owner, ownerCursor{resume: "f5", pending: "f9", held: maxProtectedScans})
		hold(tab, []string{owner}, false)
		if c := tab.cursors[owner]; c == nil || c.resume != "f9" || c.held != 0 {
			t.Fatalf("cursor = %+v, want resume f9 and no hold counted", c)
		}
		for held := 1; held <= maxProtectedScans; held++ {
			hold(tab, []string{owner}, false)
			if tab.cursors[owner] == nil {
				t.Fatalf("cursor released after %d holds, want it kept for %d", held, maxProtectedScans)
			}
		}
	})
	t.Run("a readable folder releases a cursor that was held", func(t *testing.T) {
		tab := newTestTable(1<<20, 25)
		setResume(tab, owner, "f5")
		hold(tab, nil, true)
		hold(tab, nil, false)
		if tab.cursors[owner] != nil {
			t.Error("the cursor of a complete walk without refusal must start again from the first file")
		}
	})
}

// The folder of an owner can be longer than a cursor point (root and folders of
// up to 255 bytes): points are kept below it, so its files still differ in
// their first maxCursorPath bytes.
func TestTrackWalked_anOwnerWithALongFolderRotatesThroughAllItsFiles(t *testing.T) {
	const (
		capacity = 20
		files    = 220
	)
	rules := []scanner.OwnerRule{{Root: "/in", Depth: 2}}
	owner := "/in/" + strings.Repeat("a", 255) + "/" + strings.Repeat("b", 255)
	if len(owner) <= maxCursorPath {
		t.Fatalf("setup: the folder is %d bytes, want more than %d", len(owner), maxCursorPath)
	}
	paths := make([]string, files)
	for i := range paths {
		paths[i] = fmt.Sprintf("%s/f%04d", owner, i)
	}
	r := newShareRunOn(t, newFileTable(ownerCost(owner)+capacity*fileCost(paths[0]), 25, rules, []string{"/in"}), 0, 0)
	for _, p := range paths {
		r.add(p)
	}
	bound := (files+capacity-1)/capacity + 1
	served := r.rotate(bound+2, nil, nil)
	for _, p := range paths {
		if cy, ok := served[p]; !ok || cy > bound {
			t.Errorf("%s first served at cycle %d (served %v), want within %d cycles", p[len(owner):], cy, ok, bound)
		}
	}
}

// Files that share their first maxCursorPath bytes below the folder of their
// owner rotate without priority; the refusals that could not move the cursor
// are reported.
func TestTrackWalked_aGroupSharingItsFirstBytesBelowTheFolderIsReported(t *testing.T) {
	const (
		capacity = 20
		files    = 220
	)
	owner := "/in/solo"
	paths := make([]string, files)
	for i := range paths {
		paths[i] = longPath("g", i)
	}
	r := newShareRun(t, ownerCost(owner)+capacity*fileCost(paths[0]), 0, 0)
	for _, p := range paths {
		r.add(p)
	}
	ignored := 0
	r.rotate(30, nil, func(int) { ignored += r.tab.TakePressure().CursorlessTurns })
	if ignored == 0 {
		t.Error("CursorlessTurns = 0, want the refusals ignored for lack of progress counted")
	}
}
