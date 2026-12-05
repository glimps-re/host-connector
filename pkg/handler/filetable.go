package handler

import (
	"container/heap"
	"hash/maphash"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/glimps-re/host-connector/internal/monitorstate"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

// Fixed costs added to the length of a path or of an owner name: what an entry
// or an owner takes in memory besides its string.
const (
	fileOverhead  = 320
	ownerOverhead = 256
)

type filePhase uint8

const (
	phaseWaiting   filePhase = iota // seen, waiting for its stability delay
	phaseSubmitted                  // handed to the pipeline
	phaseDone                       // processed; kept to not process it again
)

// trackedFile is one tracked file. It sits in at most one list of its owner and,
// while waiting, in the deadline heap.
type trackedFile struct {
	path       string
	owner      *ownerState
	seen       time.Time
	deadline   time.Time // phaseWaiting
	retryAt    time.Time // phaseDone: zero means a final outcome
	stamp      scanner.FileIdentity
	prev, next *trackedFile
	list       *fileList
	rPrev      *trackedFile // global "seen" / "not seen yet" lists
	rNext      *trackedFile
	dPrev      *trackedFile // list doneAll, stored entries only
	dNext      *trackedFile
	heapIdx    int   // position in the deadline heap, -1 if absent
	analyzed   int64 // Unix seconds of the last outcome, 0 before any
	phase      filePhase
	attempts   uint8 // failures counted against the cap
	resource   uint8 // failures of a resource, not counted: they only lengthen the backoff
	reopens    uint8 // consecutive outcomes that found the file changed by someone else
	modified   bool  // an event showed a different identity while it was submitted
	missed     uint8 // consecutive rescans that could not read its folder
	rSide      uint8 // which of the two rescan lists holds the file
	stored     bool  // set with a done outcome other than a give-up: the store holds a record of it; a reopened entry keeps it until its next outcome
}

// immediateReopens is how many reopenings in a row Finish gives without delay
// to a file changed during its processing.
const immediateReopens = 2

// inReopenBackoff tells whether the entry waits out the delay Finish gave it
// after it found the file changed during too many processings in a row;
// reopens resets only when Finish gets a trusted outcome.
func (f *trackedFile) inReopenBackoff() bool { return f.reopens > immediateReopens }

func fileCost(path string) int64 { return int64(len(path)) + fileOverhead }

func ownerCost(name string) int64 { return int64(len(name)) + ownerOverhead }

func (f *trackedFile) cost() int64 { return fileCost(f.path) }

// fileList is a doubly linked list: removal anywhere is O(1).
type fileList struct {
	head, tail *trackedFile
	n          int
}

func (l *fileList) pushBack(f *trackedFile) {
	f.prev, f.next, f.list = l.tail, nil, l
	if l.tail != nil {
		l.tail.next = f
	} else {
		l.head = f
	}
	l.tail = f
	l.n++
}

func (l *fileList) remove(f *trackedFile) {
	if f.prev != nil {
		f.prev.next = f.next
	} else {
		l.head = f.next
	}
	if f.next != nil {
		f.next.prev = f.prev
	} else {
		l.tail = f.prev
	}
	f.prev, f.next, f.list = nil, nil, nil
	l.n--
}

// rescanList is a doubly linked list over the rPrev / rNext links. The table
// owns two of them; which one holds the files "seen" by the current rescan is
// told by fileTable.seenSide, so that starting a rescan swaps their roles in
// O(1).
type rescanList struct {
	head, tail *trackedFile
}

func (l *rescanList) pushBack(f *trackedFile, side uint8) {
	f.rPrev, f.rNext, f.rSide = l.tail, nil, side
	if l.tail != nil {
		l.tail.rNext = f
	} else {
		l.head = f
	}
	l.tail = f
}

func (l *rescanList) remove(f *trackedFile) {
	if f.rPrev != nil {
		f.rPrev.rNext = f.rNext
	} else {
		l.head = f.rNext
	}
	if f.rNext != nil {
		f.rNext.rPrev = f.rPrev
	} else {
		l.tail = f.rPrev
	}
	f.rPrev, f.rNext = nil, nil
}

// moveAll moves every file of l to the end of dst (O(n), used only when a
// rescan did not end or when the purge is skipped).
func (l *rescanList) moveAll(dst *rescanList, side uint8) {
	for l.head != nil {
		f := l.head
		l.remove(f)
		dst.pushBack(f, side)
	}
}

// doneList links the stored done entries, whatever their owner, in the order they
// came into the table.
type doneList struct {
	head, tail *trackedFile
}

func (l *doneList) pushBack(f *trackedFile) {
	f.dPrev, f.dNext = l.tail, nil
	if l.tail != nil {
		l.tail.dNext = f
	} else {
		l.head = f
	}
	l.tail = f
}

func (l *doneList) remove(f *trackedFile) {
	if f.dPrev != nil {
		f.dPrev.dNext = f.dNext
	} else {
		l.head = f.dNext
	}
	if f.dNext != nil {
		f.dNext.dPrev = f.dPrev
	} else {
		l.tail = f.dPrev
	}
	f.dPrev, f.dNext = nil, nil
}

// stateSink receives the records of the table: *monitorstate.Binding, or a
// fake in tests. Both methods must not block: they are called under t.mu.
type stateSink interface {
	Put(path string, r monitorstate.Record)
	Delete(path string)
}

// ownerState groups the files that share the table fairly.
type ownerState struct {
	name      string
	bytes     int64 // cost of its entries
	submitted int   // entries handed to the pipeline: they keep the owner alive
	waiting   fileList
	doneRetry fileList
	doneFinal fileList
	heapIdx   int
}

func (o *ownerState) cost() int64 { return ownerCost(o.name) }

func (o *ownerState) entries() int {
	return o.waiting.n + o.doneRetry.n + o.doneFinal.n + o.submitted
}

// kind is what an owner would yield first: a done entry to retry, a final done
// entry, then its newest waiting entry.
type kind uint8

const (
	kindR kind = iota // at least one done entry to retry
	kindF             // no retry, at least one final done entry
	kindW             // no done entry, at least two waiting entries
	kind0             // nothing evictable
)

// hasDone reports whether an owner in state k holds a done entry.
func (k kind) hasDone() bool { return k == kindR || k == kindF }

// kind reports kindW only from two waiting entries: the oldest waiting entry
// of an owner is never evicted, so that its deadline is always reached.
func (o *ownerState) kind() kind {
	switch {
	case o.doneRetry.n > 0:
		return kindR
	case o.doneFinal.n > 0:
		return kindF
	case o.waiting.n >= 2:
		return kindW
	default:
		return kind0
	}
}

// ownerHeap keeps the largest owner on top: O(1) read, O(log P) update.
type ownerHeap []*ownerState

func (h *ownerHeap) Len() int           { return len(*h) }
func (h *ownerHeap) Less(i, j int) bool { return (*h)[i].bytes > (*h)[j].bytes }
func (h *ownerHeap) Swap(i, j int) {
	s := *h
	s[i], s[j] = s[j], s[i]
	s[i].heapIdx, s[j].heapIdx = i, j
}

func (h *ownerHeap) Push(x any) {
	o, _ := x.(*ownerState)
	o.heapIdx = len(*h)
	*h = append(*h, o)
}

func (h *ownerHeap) Pop() any {
	old := *h
	n := len(old)
	o := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	o.heapIdx = -1
	return o
}

// deadlineHeap orders the waiting entries by deadline.
type deadlineHeap []*trackedFile

func (h *deadlineHeap) Len() int           { return len(*h) }
func (h *deadlineHeap) Less(i, j int) bool { return (*h)[i].deadline.Before((*h)[j].deadline) }
func (h *deadlineHeap) Swap(i, j int) {
	s := *h
	s[i], s[j] = s[j], s[i]
	s[i].heapIdx, s[j].heapIdx = i, j
}

func (h *deadlineHeap) Push(x any) {
	f, _ := x.(*trackedFile)
	f.heapIdx = len(*h)
	*h = append(*h, f)
}

func (h *deadlineHeap) Pop() any {
	old := *h
	n := len(old)
	f := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	f.heapIdx = -1
	return f
}

// position is where the incoming owner stands against the largest one.
type position uint8

const (
	posIsLargest position = iota
	posSameSize
	posAboveQuota // smaller than the largest, above its quota
	posUnderQuota // smaller than the largest, under its quota
)

// action is what decide asks the table to do to make room.
type action uint8

const (
	actRefuse         action = iota
	actEvictLargestW         // newest waiting entry of the largest owner
	actEvictLargestR         // done entry to retry of the largest owner
	actEvictLargestF         // final done entry of the largest owner
	actEvictIncomingR        // done entry to retry of the incoming owner
	actEvictIncomingF        // final done entry of the incoming owner
)

// decide is the decision table of the monitoring table under pressure. e is
// the state of the incoming owner, g the state of the largest one.
//
// Done entries go before waiting ones: a waiting entry is evicted only when
// neither e nor g holds a done entry. The incoming owner never yields a
// waiting entry, and the largest one only to a strictly smaller owner: between
// owners of the same size, evicting waiting entries lets them evict each
// other's forever and nothing reaches its deadline.
func decide(pos position, e, g kind) action {
	yieldLargest := func() action {
		switch g {
		case kindR:
			return actEvictLargestR
		case kindF:
			return actEvictLargestF
		case kindW:
			return actEvictLargestW
		default:
			return actRefuse
		}
	}
	yieldLargestDone := func() action {
		switch g {
		case kindR:
			return actEvictLargestR
		case kindF:
			return actEvictLargestF
		default:
			return actRefuse
		}
	}
	yieldSelf := func() action {
		switch e {
		case kindR:
			return actEvictIncomingR
		case kindF:
			return actEvictIncomingF
		default:
			return actRefuse
		}
	}
	switch pos {
	case posIsLargest:
		return yieldSelf()
	case posSameSize:
		if e.hasDone() {
			return yieldSelf()
		}
		return yieldLargestDone()
	case posAboveQuota:
		if e.hasDone() {
			return yieldSelf()
		}
		return yieldLargest()
	case posUnderQuota:
		if g.hasDone() {
			return yieldLargest()
		}
		if e.hasDone() {
			return yieldSelf()
		}
		return yieldLargest()
	}
	return actRefuse
}

// ownerPressure counts what a rescan took from one owner.
type ownerPressure struct {
	Owner          string
	Share          int64 // bytes held when it was visited
	Waiting, Retry int
	Final          int
	RefusedFiles   int
}

// pressureReport is what a rescan reports about the table: nil owners and no
// refusal means no pressure.
type pressureReport struct {
	Refused int
	Owners  map[string]*ownerPressure
	// Others counts the files refused or evicted for owners beyond
	// maxPressureOwners: the report must not grow with the number of owners.
	Others int
	// DoneEvicted counts the done entries evicted since the last report,
	// whoever their owner: files that will be analyzed again.
	DoneEvicted int
	// FullOfDone: a refusal or a done eviction happened while done entries
	// held more than half of the bound. It is sampled when it happens: a rescan
	// that evicts the done entries leaves few of them at its end.
	FullOfDone bool
	// CursorlessTurns counts the files refused, or evicted while waiting,
	// during a walk, whose turn the rotation could not record: the owner could
	// not get a cursor (budget full), or the file lies in a group of paths that
	// share their first maxCursorPath bytes under the folder of the owner.
	// Counted in files: a set of owners would grow with hostile input.
	CursorlessTurns int
	// Files and Used are the tracked files and counted bytes when the report is
	// taken. DoneFiles is the peak of tracked done files sampled when FullOfDone
	// was set, the table's value at that time otherwise.
	Files     int
	DoneFiles int
	Used      int64
}

// maxPressureOwners bounds the owners a pressure report names.
const maxPressureOwners = 32

// fileTable tracks the files of the monitored paths within a byte budget, shared
// fairly between owners under pressure. Every operation is O(1) or O(log n)
// under one short mutex, which is never held while calling out.
type fileTable struct {
	mu        sync.Mutex
	maxBytes  int64
	quotaPct  int
	rules     []scanner.OwnerRule
	watched   []string
	files     map[string]*trackedFile
	owners    map[string]*ownerState
	ownerH    ownerHeap
	deadH     deadlineHeap
	used      int64
	doneBytes int64
	doneFiles int
	rescan    [2]rescanList
	seenSide  uint8
	pressure  pressureReport
	doneAll   doneList
	// sink, reanalyze and seed are set by setState before any other call, then
	// immutable. A nil sink is the memory-only mode.
	sink      stateSink
	reanalyze time.Duration
	seed      maphash.Seed
	// starvedSince is the first refusal or waiting eviction since the last
	// submission; zero when a file was submitted since.
	starvedSince time.Time
	// The cursors are touched by TrackWalked and EndRescan only, never by
	// Track. cursorMu is taken after mu, never before: the pass of EndRescan
	// takes it alone, so that Track never waits for it.
	cursorBudget int64
	cursorMu     sync.Mutex
	cursors      map[string]*ownerCursor // by owner name
	cursorBytes  int64                   // sum of cursorCost of the owners in cursors
}

// ownerCursor is where the rescans resume the rotation of one owner through
// its files, in walk order (walkLess). An entry exists only while resume or
// pending is set. Both points are relative to the folder of the owner (see
// ownerRel): a long folder name must not use up the bytes a point keeps.
type ownerCursor struct {
	// resume: the files of the owner before it only take free room; "": none.
	resume string
	// pending: first file at or after resume refused, or evicted while
	// waiting, by a walk since the last EndRescan; "": none.
	pending string
	// held counts the consecutive rescans that kept the cursor without a
	// pending point because the walk may have stopped early; the cursor is
	// dropped after maxProtectedScans, like the entries an unreadable folder
	// protects.
	held uint8
}

// Limits of the cursors.
const (
	// cursorBudgetDiv: the cursors take at most maxBytes/cursorBudgetDiv on top
	// of the table; beyond it a new owner rotates without priority.
	cursorBudgetDiv = 16
	// minCursorBudget keeps a few cursors for tables below the configuration
	// minimum; it equals minTrackedMemory/cursorBudgetDiv, so it never acts on
	// an accepted configuration.
	minCursorBudget = 64 << 10
	// maxCursorPath bounds what a cursor keeps of a path: its cost must not
	// depend on names an attacker chooses.
	maxCursorPath = 512
	// cursorOverhead is what a cursor takes besides its strings.
	cursorOverhead = 128
)

// cursorCost is what the cursor of owner is charged, once, when it is made:
// moving its points asks nothing more, so a cursor is never lost for budget.
func cursorCost(owner string) int64 {
	return cursorOverhead + int64(len(owner)) + 2*maxCursorPath
}

// cursorPoint returns path, or a copy of its first maxCursorPath bytes. A
// truncated point is a prefix of the path, so it lies at or before it in walk
// order: the files in between are walked as "at or after", never skipped.
func cursorPoint(path string) string {
	if len(path) <= maxCursorPath {
		return path
	}
	// A copy: a slice would keep the whole path alive.
	return strings.Clone(path[:maxCursorPath])
}

// ownerRel returns path relative to the folder owner, or path itself when it
// does not lie strictly below it (the folder itself, a sibling such as
// owner + "x", or a watched path that is a file, which is its own owner):
// never "" for a non-empty path, since "" means "no point" in a cursor. No
// allocation.
func ownerRel(owner, path string) string {
	if rel, ok := strings.CutPrefix(path, owner); ok {
		if len(rel) > 1 && rel[0] == filepath.Separator {
			return rel[1:]
		}
		if rel != "" && strings.HasSuffix(owner, string(filepath.Separator)) {
			return rel // owner is the root folder
		}
	}
	return path
}

// before reports whether rel, relative to the folder of the owner of c, lies
// before the resume point of c; false for a nil cursor or an empty resume.
func (c *ownerCursor) before(rel string) bool {
	return c != nil && c.resume != "" && walkLess(rel, c.resume)
}

// walkLess reports whether a comes before b in the order of filepath.WalkDir:
// byte by byte, the separator before any other byte. No allocation.
func walkLess(a, b string) bool {
	n := min(len(a), len(b))
	for i := range n {
		ca, cb := a[i], b[i]
		if ca == cb {
			continue
		}
		// WalkDir sorts the names of a folder and enters a sub-folder when its
		// name comes: "a" (then "a/x") before "a-b", although '-' < '/'.
		if ca == filepath.Separator {
			return true
		}
		if cb == filepath.Separator {
			return false
		}
		return ca < cb
	}
	return len(a) < len(b)
}

// behind reports whether path, of the owner named owner, lies before the
// resume point of that owner. The caller holds t.mu.
func (t *fileTable) behind(owner, path string) bool {
	t.cursorMu.Lock()
	defer t.cursorMu.Unlock()
	return t.cursors[owner].before(ownerRel(owner, path))
}

// missTurn records that path, of the owner named owner, met by a walk at or
// after the resume point of that owner, was refused or evicted while waiting:
// it becomes the pending resume point when it is the first such file. A turn
// that cannot be recorded, because the budget leaves no room for a new cursor
// or because of the no-progress rule below, is counted in CursorlessTurns: the
// file rotates without priority, and the operator is told. The caller holds
// t.mu.
func (t *fileTable) missTurn(owner, path string) {
	t.cursorMu.Lock()
	defer t.cursorMu.Unlock()
	rel := ownerRel(owner, path)
	c := t.cursors[owner]
	if c == nil {
		cost := cursorCost(owner)
		if t.cursorBytes+cost > t.cursorBudget {
			t.pressure.CursorlessTurns++
			return
		}
		// owner may be a slice of a longer string the map would keep alive.
		t.cursors[strings.Clone(owner)] = &ownerCursor{pending: cursorPoint(rel)}
		t.cursorBytes += cost
		return
	}
	if c.before(rel) || (c.pending != "" && !walkLess(rel, c.pending)) {
		return
	}
	// No progress: every path between a truncated resume point and the real
	// one truncates to that point; recording it would hold the cursor there
	// forever, and the files of the owner before it would never be served.
	// A resume point of exactly maxCursorPath bytes that was not truncated
	// matches too: the file costs at most one more turn.
	if len(rel) > maxCursorPath && rel[:maxCursorPath] == c.resume {
		t.pressure.CursorlessTurns++
		return
	}
	c.pending = cursorPoint(rel)
}

func (t *fileTable) seenList() *rescanList   { return &t.rescan[t.seenSide] }
func (t *fileTable) unseenList() *rescanList { return &t.rescan[1-t.seenSide] }

// markSeen puts f in the "seen" list.
func (t *fileTable) markSeen(f *trackedFile) {
	f.missed = 0
	if f.rSide == t.seenSide {
		return
	}
	t.rescan[f.rSide].remove(f)
	t.seenList().pushBack(f, t.seenSide)
}

func newFileTable(maxBytes int64, quotaPercent int, rules []scanner.OwnerRule, watched []string) *fileTable {
	return &fileTable{
		maxBytes: maxBytes,
		quotaPct: quotaPercent,
		rules:    rules,
		watched:  cleanAll(watched),
		files:    make(map[string]*trackedFile),
		owners:   make(map[string]*ownerState),
		pressure: pressureReport{Owners: make(map[string]*ownerPressure)},

		cursorBudget: max(maxBytes/cursorBudgetDiv, minCursorBudget),
		cursors:      make(map[string]*ownerCursor),
	}
}

// setState switches the table to the database mode (sink != nil) and sets the
// reanalysis period, 0 meaning never. It must be called before any other
// method and is not synchronised.
func (t *fileTable) setState(sink stateSink, reanalyze time.Duration, seed maphash.Seed) {
	t.sink, t.reanalyze, t.seed = sink, reanalyze, seed
}

// reanalyzeDue reports whether a final outcome at analyzed is due for another
// analysis at now: analyzed + period × (1 − 0.2·u(path)), u in [0, 1). The
// spread keeps a mass ingestion from coming due in a single rescan. False when
// period is 0.
func reanalyzeDue(analyzed, now time.Time, period time.Duration, path string, seed maphash.Seed) bool {
	if period <= 0 {
		return false
	}
	u := float64(maphash.String(seed, path)>>11) / (1 << 53)
	return !now.Before(analyzed.Add(time.Duration(float64(period) * (1 - 0.2*u))))
}

// nanoOK reports whether tm has a Unix nanosecond value that fits an int64.
func nanoOK(tm time.Time) bool {
	return !tm.Before(time.Unix(0, math.MinInt64)) && !tm.After(time.Unix(0, math.MaxInt64))
}

// recordOf returns the record of a done entry; ok is false when it must not be
// stored (no change time, or a time out of the int64 nanosecond range).
func recordOf(stamp scanner.FileIdentity, analyzed, retryAt time.Time, attempts, resource uint8) (r monitorstate.Record, ok bool) {
	if stamp.ChangeTime.IsZero() || !nanoOK(stamp.ChangeTime) || !nanoOK(stamp.ModTime) {
		return monitorstate.Record{}, false
	}
	r = monitorstate.Record{
		Ino:        stamp.Ino,
		Size:       stamp.Size,
		ModTime:    stamp.ModTime.UnixNano(),
		ChangeTime: stamp.ChangeTime.UnixNano(),
		Analyzed:   analyzed.Unix(),
		Attempts:   attempts,
		Resource:   resource,
	}
	if !retryAt.IsZero() {
		r.RetryAt = retryAt.Unix()
	}
	return r, r.ChangeTime != 0
}

// recordMatches reports whether r was written for the state id: same inode,
// size, modification and change times, and a non-zero change time. The device
// is left out: it can change when a share is mounted again.
func recordMatches(r monitorstate.Record, id scanner.FileIdentity) bool {
	want, ok := recordOf(id, time.Time{}, time.Time{}, 0, 0)
	return ok && r.ChangeTime != 0 && r.Ino == want.Ino && r.Size == want.Size &&
		r.ModTime == want.ModTime && r.ChangeTime == want.ChangeTime
}

// Used returns the counted memory.
func (t *fileTable) Used() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.used
}

// Len returns the number of tracked files.
func (t *fileTable) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.files)
}

// Owners returns the number of owners with at least one entry.
func (t *fileTable) Owners() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.owners)
}

// Pending returns how many files of the owner are waiting for their stability
// delay, waiting for a worker or being processed. Files waiting for a retry or
// final are not counted.
func (t *fileTable) Pending(owner string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	o := t.owners[owner]
	if o == nil {
		return 0
	}
	return o.waiting.n + o.submitted
}

// Get returns a copy of the state of path.
func (t *fileTable) Get(path string) (trackedFile, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.files[path]
	if !ok {
		return trackedFile{}, false
	}
	c := *f
	c.owner, c.prev, c.next, c.list = nil, nil, nil, nil
	c.rPrev, c.rNext, c.dPrev, c.dNext = nil, nil, nil, nil
	return c, true
}

// Track admits path, waiting for deadline. It returns false when the table has
// no room for it, after evicting what the decision table allows, and true when
// path is tracked after the call. A path that is already tracked is marked as
// seen; when its stamp changed and it still waits, its deadline becomes the
// given one, which also moves it to the end of its owner's waiting list (kept
// in insertion order, the tail being evicted first). An entry under the reopen
// backoff of Finish whose deadline is later keeps it and its place: the
// backoff is a minimum.
func (t *fileTable) Track(path string, stamp scanner.FileIdentity, seen, deadline time.Time) (admitted bool) {
	return t.track(path, stamp, seen, deadline, false, 0, 0)
}

// TrackWalked is Track for a file met by the walk of a rescan; only the rescan
// goroutine calls it. A new file before the resume point of its owner is
// admitted only if the table has room: it evicts nothing. A new file at or
// after it is tracked like by Track; when it is refused, or when a waiting
// entry is evicted to make room for it, the first such file of the owner
// concerned becomes its pending resume point, applied by EndRescan. A path
// already tracked behaves as with Track.
func (t *fileTable) TrackWalked(path string, stamp scanner.FileIdentity, seen, deadline time.Time) (admitted bool) {
	return t.track(path, stamp, seen, deadline, true, 0, 0)
}

// Resume is Track (walk: TrackWalked) for a file whose failure the store
// remembers: the new entry keeps attempts (at most maxAttempts-1, so that a
// success is never taken for a give-up) and resource.
func (t *fileTable) Resume(path string, stamp scanner.FileIdentity, seen, deadline time.Time, walk bool, attempts, resource uint8) (admitted bool) {
	attempts = min(attempts, maxAttempts-1)
	return t.track(path, stamp, seen, deadline, walk, attempts, resource)
}

func (t *fileTable) track(path string, stamp scanner.FileIdentity, seen, deadline time.Time, walk bool, attempts, resource uint8) (admitted bool) {
	ownerName := scanner.OwnerOf(path, t.rules, t.watched)
	t.mu.Lock()
	defer t.mu.Unlock()
	if f, ok := t.files[path]; ok {
		t.markSeen(f)
		switch {
		case f.phase == phaseWaiting && !f.stamp.Equal(stamp):
			if f.inReopenBackoff() && f.deadline.After(deadline) {
				// D-162: the backoff is a minimum, or a file changed during
				// every wait would be analyzed at every rescan forever. Moved
				// to the tail, it would be the first evicted and come back
				// without its backoff.
				f.stamp, f.seen = stamp, seen
				break
			}
			f.stamp, f.seen, f.deadline = stamp, seen, deadline
			f.list.remove(f)
			f.owner.waiting.pushBack(f)
			heap.Fix(&t.deadH, f.heapIdx)
		case f.phase == phaseSubmitted && !f.stamp.Equal(stamp):
			// A change received while it is processed: whatever the outcome
			// is, the entry is reopened when it comes.
			f.stamp, f.modified = stamp, true
		case f.phase == phaseDone && !f.stamp.Equal(stamp):
			t.reopen(f, stamp, seen, deadline, true)
		case f.phase == phaseDone && !f.retryAt.IsZero() && !seen.Before(f.retryAt):
			// Without a rescan, an event on a file is what brings back a failure
			// whose delay is over.
			t.reopen(f, f.stamp, seen, deadline, false)
		}
		return true
	}
	behind := walk && t.behind(ownerName, path)
	incomingCost := fileCost(path)
	for {
		owner, need := t.admission(ownerName, incomingCost)
		if t.used+need <= t.maxBytes {
			break
		}
		if need > t.maxBytes {
			// Never admitted, whatever the rotation: it must not hold the
			// resume point of its owner.
			t.refuse(ownerName, seen)
			return false
		}
		if behind || !t.makeRoom(owner, walk, seen) {
			t.refuse(ownerName, seen)
			if walk && !behind {
				t.missTurn(ownerName, path)
			}
			return false
		}
	}
	owner := t.ownerOrNew(ownerName)
	f := &trackedFile{path: path, owner: owner, phase: phaseWaiting, stamp: stamp, seen: seen, deadline: deadline, attempts: attempts, resource: resource, heapIdx: -1}
	t.attach(f, &owner.waiting)
	heap.Push(&t.deadH, f)
	return true
}

// admission returns the owner named name, nil when it has no entry, and the
// bytes an entry of cost cost adds to the table.
func (t *fileTable) admission(name string, cost int64) (owner *ownerState, need int64) {
	owner = t.owners[name]
	if owner == nil {
		return nil, cost + ownerCost(name)
	}
	return owner, cost
}

// ownerOrNew returns the owner named name, made and charged when it has no
// entry.
func (t *fileTable) ownerOrNew(name string) *ownerState {
	owner := t.owners[name]
	if owner == nil {
		owner = &ownerState{name: name}
		t.owners[name] = owner
		heap.Push(&t.ownerH, owner)
		t.used += owner.cost()
	}
	return owner
}

// attach adds the new entry f to the table, to the list l of its owner, as
// seen by the current rescan.
func (t *fileTable) attach(f *trackedFile, l *fileList) {
	t.files[f.path] = f
	l.pushBack(f)
	f.owner.bytes += f.cost()
	t.used += f.cost()
	heap.Fix(&t.ownerH, f.owner.heapIdx)
	t.seenList().pushBack(f, t.seenSide)
}

// doneList returns the list of the done entries of o: to retry, or final.
func (o *ownerState) doneList(retry bool) *fileList {
	if retry {
		return &o.doneRetry
	}
	return &o.doneFinal
}

// Recall tracks a processed file recognised by the store as a done entry, in
// free room only: it evicts nothing, refuses nothing, records no pressure and
// writes nothing to the sink. Nothing is done for a path already tracked. It
// reports whether path is tracked after the call. An analysis date later than
// now is taken as now.
func (t *fileTable) Recall(path string, stamp scanner.FileIdentity, r monitorstate.Record, now time.Time) bool {
	if !recordMatches(r, stamp) {
		return false
	}
	ownerName := scanner.OwnerOf(path, t.rules, t.watched)
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.files[path]; ok {
		return true
	}
	if _, need := t.admission(ownerName, fileCost(path)); t.used+need > t.maxBytes {
		return false
	}
	owner := t.ownerOrNew(ownerName)
	// A date in the future (clock set back, forged row) would postpone the
	// reanalysis until the real clock reaches it.
	analyzed := min(r.Analyzed, now.Unix())
	f := &trackedFile{
		path: path, owner: owner, phase: phaseDone, stamp: stamp, seen: time.Unix(analyzed, 0),
		attempts: min(r.Attempts, maxAttempts-1), resource: r.Resource, analyzed: analyzed, stored: t.sink != nil, heapIdx: -1,
	}
	if r.RetryAt != 0 {
		f.retryAt = time.Unix(r.RetryAt, 0)
	}
	t.attach(f, owner.doneList(r.RetryAt != 0))
	t.doneAdd(f)
	return true
}

// touchResult tells what a rescan finding a path must do with it.
type touchResult uint8

const (
	// touchUnknown: the path is not tracked.
	touchUnknown touchResult = iota
	// touchSeen: tracked and waiting or submitted, nothing to do.
	touchSeen
	// touchDone: tracked and processed; its metadata must be compared to find
	// a change (a stat, never a read of the content).
	touchDone
	// touchReopened: a retry came due, the entry waits again.
	touchReopened
)

// Touch marks path as seen by the rescan. A processed file whose retry came due
// is reopened, keeping its count of attempts; a final one whose reanalysis
// came due is reopened with its counters reset.
func (t *fileTable) Touch(path string, now time.Time) touchResult {
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.files[path]
	if !ok {
		return touchUnknown
	}
	t.markSeen(f)
	if f.phase != phaseDone {
		return touchSeen
	}
	if !f.retryAt.IsZero() && !now.Before(f.retryAt) {
		t.reopen(f, f.stamp, now, now, false)
		return touchReopened
	}
	if f.retryAt.IsZero() && reanalyzeDue(time.Unix(f.analyzed, 0), now, t.reanalyze, path, t.seed) {
		t.reopen(f, f.stamp, now, now, true)
		return touchReopened
	}
	return touchDone
}

// reopen makes a submitted or processed entry wait again for deadline. A change
// of the file (resetCounters) also forgets its failures.
func (t *fileTable) reopen(f *trackedFile, stamp scanner.FileIdentity, seen, deadline time.Time, resetCounters bool) {
	switch f.phase {
	case phaseDone:
		t.doneDrop(f)
		f.list.remove(f)
	case phaseSubmitted:
		f.owner.submitted--
	case phaseWaiting:
		return
	}
	f.phase = phaseWaiting
	f.stamp, f.seen, f.deadline, f.retryAt = stamp, seen, deadline, time.Time{}
	if resetCounters {
		f.attempts, f.resource = 0, 0
	}
	f.owner.waiting.pushBack(f)
	heap.Push(&t.deadH, f)
}

// Retry limits (documented in the README): the delay before the next attempt
// doubles with every failure, from the rescan period, up to retryCeiling, and
// the file is given up after maxAttempts failures.
const (
	maxAttempts  = 8
	retryCeiling = time.Hour
	maxBackoff   = 6 // the delay stops doubling after 2^6 periods
	// retryFloor is the delay of the first retry when there is no rescan period.
	retryFloor = time.Minute
)

// finishArgs is what the end of the processing of a submitted file says.
type finishArgs struct {
	// Retry and Resource: the outcome is a failure worth another attempt; a
	// resource failure is not counted against maxAttempts.
	Retry, Resource bool
	Now             time.Time
	Base            time.Duration // delay of the first retry, before doubling
	Jitter          float64       // a fraction, ±0.2
	Submitted       scanner.FileIdentity
	Current         scanner.FileIdentity // seen by a stat when the outcome came
	Deadline        time.Time            // stability deadline if the file changed
}

// Finish records the end of the processing of a submitted file. A final outcome
// is remembered until the file changes. A failure is retried after base × 2^n
// (n failures so far, at most maxBackoff, never more than retryCeiling),
// shifted by the jitter, unless it is the maxAttempts-th: then it becomes final
// and gaveUp is true.
//
// A file that changed under its processing, by someone else (the stat taken
// when the outcome came differs from the identity the outcome applies to, or an
// event showed a change meanwhile), waits for its stability again whatever the
// outcome says, the old failures forgotten: the outcome was about the old
// content. The first two such reopenings in a row are immediate; the next ones
// are pushed back by base × 2^(n-2), at most retryCeiling, so that a user who
// rewrites a file during every analysis is processed at most once an hour, and
// never abandoned. Finish with an outcome the monitor can trust (the pipeline
// reports its own trace on the file in Submitted) resets that count.
func (t *fileTable) Finish(path string, a finishArgs) (gaveUp, reopened bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.files[path]
	if !ok || f.phase != phaseSubmitted {
		return false, false
	}
	if !a.Current.Equal(a.Submitted) || f.modified {
		stamp := f.stamp
		if !a.Current.Equal(a.Submitted) {
			stamp = a.Current
		}
		if f.reopens < 255 {
			f.reopens++
		}
		deadline := a.Deadline
		if f.inReopenBackoff() {
			base := min(a.Base, retryCeiling)
			later := a.Now.Add(min(base<<min(int(f.reopens)-immediateReopens, 20), retryCeiling))
			if later.After(deadline) {
				deadline = later
			}
		}
		reopens := f.reopens
		t.reopen(f, stamp, a.Now, deadline, true)
		f.reopens, f.modified = reopens, false
		return false, true
	}
	f.reopens = 0
	if a.Current != (scanner.FileIdentity{}) {
		// The state the connector itself left the file in (its action touched
		// the change time) is the one a rescan must find unchanged.
		f.stamp = a.Current
	}
	if !a.Retry {
		t.complete(f, time.Time{}, a.Now)
		return false, false
	}
	if a.Resource {
		if f.resource < 255 {
			f.resource++
		}
	} else if f.attempts < 255 {
		f.attempts++
	}
	if f.attempts >= maxAttempts {
		t.complete(f, time.Time{}, a.Now)
		return true, false
	}
	base := min(a.Base, retryCeiling)
	delay := min(base<<min(int(f.attempts)+int(f.resource), maxBackoff), retryCeiling)
	t.complete(f, a.Now.Add(time.Duration(float64(delay)*(1+a.Jitter))), a.Now)
	return false, false
}

// makeRoom applies one step of the decision table; it returns false for a
// refusal. In database mode the oldest done entry of the table goes first,
// whatever its owner; the decision table applies when none is left. With walk
// (TrackWalked), a waiting entry it evicts is recorded as a lost turn of its
// owner; Track passes false and never touches the cursors. A given-up entry is
// not in the store, so it is not a done entry of this kind: it goes through the
// decision table and counts in DoneEvicted.
func (t *fileTable) makeRoom(incoming *ownerState, walk bool, now time.Time) bool {
	if t.doneAll.head != nil {
		// The store remembers the done entries: losing one costs a lookup, not
		// an analysis, so it is neither counted nor a pressure on its owner.
		t.remove(t.doneAll.head)
		return true
	}
	if len(t.ownerH) == 0 {
		return false
	}
	g := t.ownerH[0]
	eKind, pos := kind0, posUnderQuota
	switch {
	case incoming == g:
		eKind, pos = incoming.kind(), posIsLargest
	case incoming != nil && incoming.bytes == g.bytes:
		eKind, pos = incoming.kind(), posSameSize
	case incoming != nil:
		eKind = incoming.kind()
		if incoming.bytes*100 > int64(t.quotaPct)*t.maxBytes {
			pos = posAboveQuota
		}
	}
	switch decide(pos, eKind, g.kind()) {
	case actEvictLargestW:
		victim := g.waiting.tail
		if victim != nil {
			t.starve(now)
			if walk {
				t.missTurn(g.name, victim.path)
			}
		}
		return t.evict(victim, g)
	case actEvictLargestR:
		return t.evict(g.doneRetry.head, g)
	case actEvictLargestF:
		return t.evict(g.doneFinal.head, g)
	case actEvictIncomingR:
		return t.evict(incoming.doneRetry.head, incoming)
	case actEvictIncomingF:
		return t.evict(incoming.doneFinal.head, incoming)
	default:
		return false
	}
}

// pressureOf returns the entry of the owner in the report, nil when the report
// already names maxPressureOwners other owners.
func (t *fileTable) pressureOf(name string) *ownerPressure {
	p := t.pressure.Owners[name]
	if p == nil {
		if len(t.pressure.Owners) >= maxPressureOwners {
			return nil
		}
		p = &ownerPressure{Owner: name}
		t.pressure.Owners[name] = p
	}
	return p
}

func (t *fileTable) doneAdd(f *trackedFile) {
	t.doneBytes += f.cost()
	t.doneFiles++
	if f.stored {
		t.doneAll.pushBack(f)
	}
}

func (t *fileTable) doneDrop(f *trackedFile) {
	t.doneBytes -= f.cost()
	t.doneFiles--
	if f.stored {
		t.doneAll.remove(f)
	}
}

// sampleFullOfDone keeps the peak of done files with the flag: the report is
// taken after the evictions, which leave few of them.
func (t *fileTable) sampleFullOfDone() {
	if t.sink != nil {
		return
	}
	if t.doneBytes*2 > t.maxBytes {
		t.pressure.FullOfDone = true
		t.pressure.DoneFiles = max(t.pressure.DoneFiles, t.doneFiles)
	}
}

// starve starts the clock of starvedSince.
func (t *fileTable) starve(now time.Time) {
	if len(t.deadH) > 0 && t.starvedSince.IsZero() {
		t.starvedSince = now
	}
}

func (t *fileTable) refuse(ownerName string, now time.Time) {
	t.starve(now)
	t.pressure.Refused++
	t.sampleFullOfDone()
	p := t.pressureOf(ownerName)
	if p == nil {
		t.pressure.Others++
		return
	}
	p.RefusedFiles++
}

// evict removes f, an entry of victim, and records it in the pressure report.
// It returns false when there was nothing to evict, which a consistent table
// never does: the caller then refuses instead of looping.
func (t *fileTable) evict(f *trackedFile, victim *ownerState) bool {
	if f == nil {
		return false
	}
	if f.phase == phaseDone {
		t.pressure.DoneEvicted++
		t.sampleFullOfDone()
	}
	if p := t.pressureOf(victim.name); p == nil {
		t.pressure.Others++
	} else {
		p.Share = victim.bytes
		switch {
		case f.phase == phaseWaiting:
			p.Waiting++
		case !f.retryAt.IsZero():
			p.Retry++
		default:
			p.Final++
		}
	}
	t.remove(f)
	return true
}

// remove forgets f and, when it was the last of its owner, the owner.
func (t *fileTable) remove(f *trackedFile) {
	if f.heapIdx >= 0 {
		heap.Remove(&t.deadH, f.heapIdx)
	}
	if f.list != nil {
		f.list.remove(f)
	}
	t.rescan[f.rSide].remove(f)
	delete(t.files, f.path)
	if len(t.deadH) == 0 {
		t.starvedSince = time.Time{}
	}
	o := f.owner
	o.bytes -= f.cost()
	t.used -= f.cost()
	switch f.phase {
	case phaseSubmitted:
		o.submitted--
	case phaseDone:
		t.doneDrop(f)
	case phaseWaiting:
	}
	if o.entries() == 0 {
		heap.Remove(&t.ownerH, o.heapIdx)
		delete(t.owners, o.name)
		t.used -= o.cost()
		return
	}
	heap.Fix(&t.ownerH, o.heapIdx)
}

// Forget drops path, whatever its phase, and its record in the store when the
// entry had an outcome.
func (t *fileTable) Forget(path string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.files[path]
	if !ok {
		return
	}
	recorded := f.analyzed != 0
	t.remove(f)
	if t.sink != nil && recorded {
		t.sink.Delete(path)
	}
}

// Requeue makes a submitted entry whose file changed before it was handed to
// the analysis wait again for deadline with the new identity, its failures
// forgotten. Its reopen backoff state is kept: forgetting it would give a file
// changed during each wait two immediate reopenings again. It does nothing when
// path is not submitted.
func (t *fileTable) Requeue(path string, stamp scanner.FileIdentity, seen, deadline time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.files[path]
	if !ok || f.phase != phaseSubmitted {
		return
	}
	// Always the given deadline: at pop time the backoff deadline has passed.
	f.modified = false
	t.reopen(f, stamp, seen, deadline, true)
}

// NextDeadline returns the earliest deadline of the waiting entries.
func (t *fileTable) NextDeadline() (time.Time, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.deadH) == 0 {
		return time.Time{}, false
	}
	return t.deadH[0].deadline, true
}

// PopDue marks as submitted the waiting entry whose deadline is the earliest
// and has passed, and returns its path and stamp.
func (t *fileTable) PopDue(now time.Time) (path string, stamp scanner.FileIdentity, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.deadH) == 0 || t.deadH[0].deadline.After(now) {
		return "", scanner.FileIdentity{}, false
	}
	f, _ := heap.Pop(&t.deadH).(*trackedFile)
	f.owner.waiting.remove(f)
	f.phase = phaseSubmitted
	f.owner.submitted++
	t.starvedSince = time.Time{}
	return f.path, f.stamp, true
}

// stallInfo is what the monitor needs to tell a stalled table.
type stallInfo struct {
	// Waiting is the number of entries waiting for their deadline.
	Waiting int
	// StarvedSince is zero when a file was submitted since the last refusal or
	// waiting eviction.
	StarvedSince time.Time
	// NextDeadline is the earliest deadline; zero when Waiting is zero.
	NextDeadline time.Time
}

// Stall returns the stall state of the table in O(1); one lock makes its fields
// agree.
func (t *fileTable) Stall() stallInfo {
	t.mu.Lock()
	defer t.mu.Unlock()
	info := stallInfo{Waiting: len(t.deadH), StarvedSince: t.starvedSince}
	if len(t.deadH) > 0 {
		info.NextDeadline = t.deadH[0].deadline
	}
	return info
}

// Done records the outcome of a submitted file: retryAt zero is a final
// outcome, otherwise the file is retried at retryAt. A path no longer tracked
// (evicted or purged meanwhile) is ignored. attempts is below maxAttempts for a
// success.
func (t *fileTable) Done(path string, retryAt time.Time, attempts uint8) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f, ok := t.files[path]
	if !ok || f.phase != phaseSubmitted {
		return
	}
	f.attempts = attempts
	t.complete(f, retryAt, time.Now())
}

// complete records the outcome of a submitted entry at now: retryAt zero is
// final. In database mode the outcome is also queued to the store, except a
// final give-up, which is not stored and deletes any earlier row (a Delete lost
// to a full queue leaves the old row: accepted).
func (t *fileTable) complete(f *trackedFile, retryAt, now time.Time) {
	f.phase, f.retryAt, f.analyzed = phaseDone, retryAt, now.Unix()
	f.owner.submitted--
	var r monitorstate.Record
	giveUp := false
	if t.sink != nil {
		if retryAt.IsZero() && f.attempts >= maxAttempts {
			// After a restart a given-up file is tried again, as in memory mode.
			// Unconditional: a resumed or refused-recall entry has f.stored
			// false while the store holds its earlier failure row.
			f.stored, giveUp = false, true
		} else {
			var ok bool
			r, ok = recordOf(f.stamp, now, retryAt, f.attempts, f.resource)
			f.stored = ok && monitorstate.Storable(f.path, r)
		}
	}
	t.doneAdd(f)
	f.owner.doneList(!retryAt.IsZero()).pushBack(f)
	switch {
	case f.stored:
		t.sink.Put(f.path, r)
	case giveUp:
		t.sink.Delete(f.path)
	}
}

// BeginRescan opens a rescan: the files seen by the previous one become "not
// seen yet", in O(1) (the two lists swap roles). A rescan that never ended
// leaves files in the old "not seen" list: they join the new one.
func (t *fileTable) BeginRescan() {
	t.mu.Lock()
	defer t.mu.Unlock()
	leftover := t.unseenList()
	t.seenSide = 1 - t.seenSide
	if leftover.head != nil {
		leftover.moveAll(t.unseenList(), 1-t.seenSide)
	}
}

// Limits of the purge of a rescan that could not read some folders.
const (
	maxUnreadableDirs = 1024
	maxProtectedScans = 10
	purgeBatch        = 256
)

// EndRescan purges the files the rescan did not see: they are gone. It works
// on the "not seen yet" list only, 256 files at a time with the lock released
// between batches, so that Done, Track and Forget never wait long. Submitted
// entries are never purged. A file below a folder that could not be read is
// kept for at most maxProtectedScans consecutive rescans. When overflow is
// true the walk found more than maxUnreadableDirs such folders and could not
// list them all: every file is then protected, with the same limit of rescans.
// In the database mode an unprotected purged entry is deleted from the store;
// a protected one leaves the table only, its record stays.
//
// After the purge, every cursor with a pending point moves to it. A cursor
// without one starts again from the first file of its owner, unless overflow
// is true or the folder of the owner or one of its ancestors could not be
// read: the walk may have stopped before the end of the owner.
func (t *fileTable) EndRescan(unreadable []string, overflow bool) {
	dirs := dirSet(unreadable)
	for t.purgeBatch(dirs, overflow) {
	}
	t.moveCursors(dirs, overflow)
}

// moveCursors is the pass of EndRescan over the cursors. It holds cursorMu
// alone: O(cursors) work must not stall Track. A pending point is applied even
// after an incomplete walk: it is a file this walk reached, or one admitted and
// then evicted, so an attacker who keeps folders unreadable cannot freeze the
// rotation of every owner. A cursor without a pending point is kept after an
// incomplete walk, for at most maxProtectedScans rescans in a row.
//
// TrackWalked must not run concurrently: it would hold t.mu while waiting for
// this pass, and Track would wait behind it.
func (t *fileTable) moveCursors(dirs map[string]struct{}, overflow bool) {
	t.cursorMu.Lock()
	defer t.cursorMu.Unlock()
	for owner, c := range t.cursors {
		if c.pending != "" {
			c.resume, c.pending, c.held = c.pending, "", 0
			continue
		}
		if c.held < maxProtectedScans && (overflow || dirOrAncestorIn(dirs, owner)) {
			c.held++
			continue
		}
		t.cursorBytes -= cursorCost(owner)
		delete(t.cursors, owner)
	}
	if len(t.cursors) == 0 {
		// A map keeps its buckets once grown: drop them after a large rotation.
		t.cursors = make(map[string]*ownerCursor)
	}
}

// purgeBatch handles up to purgeBatch files; it reports whether some remain.
func (t *fileTable) purgeBatch(dirs map[string]struct{}, protectAll bool) (more bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	unseen := t.unseenList()
	for range purgeBatch {
		f := unseen.head
		if f == nil {
			return false
		}
		if f.phase == phaseSubmitted {
			t.markSeen(f)
			continue
		}
		protected := protectAll || underAnyDir(dirs, f.path)
		if protected && f.missed < maxProtectedScans {
			missed := f.missed + 1
			t.markSeen(f)
			f.missed = missed
			continue
		}
		t.remove(f)
		// The table forgets, the store keeps: a file the rescan could not see
		// (lost root, unmounted share, unreadable folder) is recognised when it
		// is back instead of being analyzed again.
		if t.sink != nil && f.analyzed != 0 && !protected {
			t.sink.Delete(f.path)
		}
	}
	return unseen.head != nil
}

// dirSet returns the cleaned folders of unreadable, for underAnyDir.
func dirSet(unreadable []string) map[string]struct{} {
	dirs := make(map[string]struct{}, len(unreadable))
	for _, d := range unreadable {
		dirs[filepath.Clean(d)] = struct{}{}
	}
	return dirs
}

// underAnyDir reports whether path lies below a folder of dirs, walking up its
// parents: O(depth), whatever the number of folders.
func underAnyDir(dirs map[string]struct{}, path string) bool {
	return dirOrAncestorIn(dirs, filepath.Dir(path))
}

// dirOrAncestorIn reports whether dir or one of its parents is in dirs.
func dirOrAncestorIn(dirs map[string]struct{}, dir string) bool {
	if len(dirs) == 0 {
		return false
	}
	for {
		if _, ok := dirs[dir]; ok {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// HasPressure tells whether a refusal or an eviction is waiting to be reported.
func (t *fileTable) HasPressure() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pressure.Refused > 0 || t.pressure.DoneEvicted > 0 || len(t.pressure.Owners) > 0 || t.pressure.Others > 0
}

// TakePressure returns and resets what the table took from the owners. Files,
// DoneFiles and Used describe the table and are not reset: DoneFiles is the
// peak seen when FullOfDone is set, the current count otherwise.
func (t *fileTable) TakePressure() pressureReport {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.pressure
	for _, p := range r.Owners {
		if o := t.owners[p.Owner]; o != nil {
			p.Share = o.bytes
		}
	}
	r.Files, r.Used = len(t.files), t.used
	if !r.FullOfDone {
		r.DoneFiles = t.doneFiles
	}
	t.pressure = pressureReport{Owners: make(map[string]*ownerPressure)}
	return r
}

func cleanAll(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = filepath.Clean(p)
	}
	return out
}
