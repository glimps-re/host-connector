package handler

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/scanner"
)

// shareRun simulates rescans of a share (one root, files visited in a fixed
// order) larger than the table, with the real cursors of the table and an
// instant analyzer.
type shareRun struct {
	t        *testing.T
	tab      *fileTable
	period   time.Duration
	delay    time.Duration
	order    []string
	version  map[string]int64
	analyzed map[string][]time.Time
	versions map[shareKey]time.Time
	all      []time.Time
	// overflow: every rescan ends as if too many folders could not be read.
	overflow bool
}

type shareKey struct {
	path    string
	version int64
}

// shareLimit is the bound of a table for a number of owners whose names are as
// long as ownerPath, with room for capacity entries as long as filePath.
func shareLimit(owners, capacity int, ownerPath, filePath string) int64 {
	return int64(owners)*ownerCost(ownerPath) + int64(capacity)*fileCost(filePath)
}

func newShareRun(t *testing.T, limit int64, period, delay time.Duration) *shareRun {
	t.Helper()
	return newShareRunOn(t, newFileTable(limit, 25, nil, []string{"/in"}), period, delay)
}

func newShareRunOn(t *testing.T, tab *fileTable, period, delay time.Duration) *shareRun {
	t.Helper()
	return &shareRun{
		t: t, tab: tab, period: period, delay: delay,
		version: map[string]int64{}, analyzed: map[string][]time.Time{}, versions: map[shareKey]time.Time{},
	}
}

func (r *shareRun) add(p string) {
	r.order = append(r.order, p)
	r.version[p] = 1
}

func (r *shareRun) rescan(now time.Time) {
	r.tab.BeginRescan()
	for _, p := range r.order {
		switch r.tab.Touch(p, now) {
		case touchSeen, touchReopened:
			continue
		case touchDone, touchUnknown:
		}
		r.tab.TrackWalked(p, scanner.FileIdentity{Size: r.version[p]}, now, now.Add(r.delay))
	}
	r.tab.EndRescan(nil, r.overflow)
}

func (r *shareRun) analyze(now time.Time) {
	finishDue(r.tab, now, func(p string, stamp scanner.FileIdentity) {
		k := shareKey{p, stamp.Size}
		if _, seen := r.versions[k]; !seen {
			r.versions[k] = now
		}
		r.analyzed[p] = append(r.analyzed[p], now)
		r.all = append(r.all, now)
	})
}

// rotate runs cycles rescans one second apart, with an instant analyzer (set
// delay to zero), and returns the cycle of the first analysis of each path.
// before may add paths (add) at the start of a cycle, after sees the end of
// the rescan of a cycle.
func (r *shareRun) rotate(cycles int, before, after func(cycle int)) map[string]int {
	base := time.Unix(1000, 0)
	for cy := range cycles {
		if before != nil {
			before(cy)
		}
		sort.Slice(r.order, func(i, j int) bool { return walkLess(r.order[i], r.order[j]) })
		now := base.Add(time.Duration(cy) * time.Second)
		r.rescan(now)
		if after != nil {
			after(cy)
		}
		r.analyze(now)
	}
	served := map[string]int{}
	for p, at := range r.analyzed {
		served[p] = int(at[0].Sub(base) / time.Second)
	}
	return served
}

// run advances the clock by one second at a time until horizon; at is called
// at each tick before the rescan.
func (r *shareRun) run(start time.Time, horizon time.Duration, at func(elapsed time.Duration, now time.Time)) {
	for now := start; now.Before(start.Add(horizon)); now = now.Add(time.Second) {
		elapsed := now.Sub(start)
		if at != nil {
			at(elapsed, now)
		}
		if elapsed%r.period == 0 {
			r.rescan(now)
		}
		r.analyze(now)
		checkConsistency(r.t, r.tab)
	}
}

// noQuietWindow fails when a window of length w, from the first one starting
// at from, holds no analysis.
func (r *shareRun) noQuietWindow(from, end time.Time, w time.Duration) {
	r.t.Helper()
	for lo := from; lo.Add(w).Before(end); lo = lo.Add(w) {
		n := 0
		for _, at := range r.all {
			if !at.Before(lo) && at.Before(lo.Add(w)) {
				n++
			}
		}
		if n == 0 {
			r.t.Fatalf("no file analyzed in [%s, %s): livelock", lo.Format(time.TimeOnly), lo.Add(w).Format(time.TimeOnly))
		}
	}
}

// A watched share without the session plugin has one owner and more files than
// the table holds. The rescans rotate through it: every file, and every file
// that appears or changes, is analyzed within (ceil(N/C)+1) cycles of
// modification_delay + period.
func TestFileTable_singleOwnerShareLargerThanTheTableAnalyzesNewAndModifiedFiles(t *testing.T) {
	const (
		capacity = 40
		total    = 3 * capacity
		period   = 20 * time.Second
		delay    = 60 * time.Second
		fresh    = 20
		modified = 20
		horizon  = 20 * time.Minute
	)
	path := func(n int) string { return fmt.Sprintf("/in/share/f%04d", n) }
	r := newShareRun(t, shareLimit(1, capacity, "/in/share", path(0)), period, delay)
	for n := range total {
		r.add(path(n))
	}
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

	var appearance time.Time
	var changed []shareKey
	r.run(start, horizon, func(elapsed time.Duration, now time.Time) {
		if elapsed != 4*period {
			return
		}
		appearance = now
		for n := range fresh {
			r.add(path(total + n))
			changed = append(changed, shareKey{path(total + n), 1})
		}
		for _, p := range r.order {
			if len(changed) == fresh+modified {
				break
			}
			if len(r.analyzed[p]) > 0 && r.version[p] == 1 {
				r.version[p] = 2
				changed = append(changed, shareKey{p, 2})
			}
		}
		if len(changed) != fresh+modified {
			t.Fatalf("setup: %d files to follow, want %d: not enough files were analyzed", len(changed), fresh+modified)
		}
	})

	n := len(r.order)
	cycles := (n+capacity-1)/capacity + 1
	bound := time.Duration(cycles) * (delay + period)
	for _, k := range changed {
		at, ok := r.versions[k]
		switch {
		case !ok:
			t.Errorf("%s version %d was never analyzed", k.path, k.version)
		case at.Sub(appearance) > bound:
			t.Errorf("%s version %d analyzed %s after it appeared, want at most %s", k.path, k.version, at.Sub(appearance), bound)
		}
	}
	for _, p := range r.order {
		covered := false
		for _, at := range r.analyzed[p] {
			if !at.Before(appearance) && !at.After(appearance.Add(bound)) {
				covered = true
			}
		}
		if !covered {
			t.Errorf("%s was not analyzed within %s of the appearance of the new files", p, bound)
		}
	}
	r.noQuietWindow(start.Add(delay), start.Add(horizon), delay+period)
}

// shareCase is a root shared by several owners (the first-level folders), each
// with its number of files, in a table of capacity entries.
type shareCase struct {
	sizes    []int
	capacity int
	horizon  time.Duration
	// firstBy: every file is analyzed before it.
	firstBy time.Duration
	// gapBound, when set: from warm-up on, no file stays unanalyzed for longer.
	gapBound time.Duration
	// equal: the number of analyses of the files differs by one at most.
	equal bool
	// once: owners whose files fit in their share, analyzed exactly once.
	once []int
}

func runShareCase(t *testing.T, sc shareCase) {
	t.Helper()
	const (
		period = 20 * time.Second
		delay  = 60 * time.Second
		warm   = 5 * time.Minute
	)
	path := func(o, n int) string { return fmt.Sprintf("/in/u%d/f%04d", o, n) }
	r := newShareRun(t, shareLimit(len(sc.sizes), sc.capacity, "/in/u0", path(0, 0)), period, delay)
	for o, n := range sc.sizes {
		for i := range n {
			r.add(path(o, i))
		}
	}
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	r.run(start, sc.horizon, nil)

	lo, hi := 1<<30, 0
	for _, p := range r.order {
		a := r.analyzed[p]
		if len(a) == 0 || a[0].Sub(start) >= sc.firstBy {
			t.Errorf("%s: first analysis %v, want before %s", p, firstAnalysis(a, start), sc.firstBy)
		}
		lo, hi = min(lo, len(a)), max(hi, len(a))
		if sc.gapBound > 0 {
			prev := start.Add(warm)
			for _, at := range append(slices.Clone(a), start.Add(sc.horizon)) {
				if at.Before(prev) {
					continue
				}
				if at.Sub(prev) > sc.gapBound {
					t.Errorf("%s: not analyzed between %s and %s, want at most %s", p, prev.Sub(start), at.Sub(start), sc.gapBound)
					break
				}
				prev = at
			}
		}
	}
	if sc.equal && hi-lo > 1 {
		t.Errorf("analyses per file between %d and %d, want a difference of one at most", lo, hi)
	}
	for _, o := range sc.once {
		for i := range sc.sizes[o] {
			if n := len(r.analyzed[path(o, i)]); n != 1 {
				t.Errorf("%s analyzed %d times, want once: the owner fits in its share", path(o, i), n)
			}
		}
	}
	r.noQuietWindow(start.Add(delay), start.Add(sc.horizon), delay+period)
}

func firstAnalysis(a []time.Time, start time.Time) string {
	if len(a) == 0 {
		return "never"
	}
	return a[0].Sub(start).String()
}

// Owners of one root each rotate through their own share of the table: all
// files are analyzed, evenly, within the bound of their owner.
func TestFileTable_severalOwnersShareLargerThanTheTableRotateEvenly(t *testing.T) {
	small := []int{80, 20, 3, 3, 3, 3, 3, 3, 3, 3}
	tests := []struct {
		name string
		shareCase
	}{
		{"4 x 30", shareCase{sizes: []int{30, 30, 30, 30}, capacity: 40, horizon: 20 * time.Minute, firstBy: 6 * time.Minute, gapBound: 320 * time.Second, equal: true}},
		{"2 x 60", shareCase{sizes: []int{60, 60}, capacity: 40, horizon: 20 * time.Minute, firstBy: 6 * time.Minute, gapBound: 320 * time.Second, equal: true}},
		{"8 x 50", shareCase{sizes: []int{50, 50, 50, 50, 50, 50, 50, 50}, capacity: 40, horizon: 40 * time.Minute, firstBy: 880 * time.Second, gapBound: 880 * time.Second, equal: true}},
		{"80, 20 and 8 x 3", shareCase{sizes: small, capacity: 40, horizon: 25 * time.Minute, firstBy: 20 * time.Minute, once: []int{2, 3, 4, 5, 6, 7, 8, 9}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { runShareCase(t, tt.shareCase) })
	}
}

// BenchmarkTrackUnderPressureFullOfDone: a table full of done entries spread
// over many owners (files left in INPUT without move), admissions that each
// evict one: the cost of an admission does not depend on the number of owners.
func BenchmarkTrackUnderPressureFullOfDone(b *testing.B) {
	for _, tc := range []struct{ owners, perOwner int }{{48, 20}, {100_000, 1}} {
		b.Run(fmt.Sprint(tc.owners, " owners"), func(b *testing.B) {
			now := time.Unix(1000, 0)
			path := func(owner, n int) string { return fmt.Sprintf("/in/u%06d/f%07d", owner, n) }
			cost := int64(len("/in/u000000")) + ownerOverhead + int64(tc.perOwner)*fileCost(path(0, 0))
			tab := newFileTable(int64(tc.owners)*cost, 25, nil, []string{"/in"})
			for o := range tc.owners {
				for n := range tc.perOwner {
					tab.Track(path(o, n), scanner.FileIdentity{}, now, now)
				}
			}
			finishDue(tab, now, nil)
			if got := tab.Len(); got != tc.owners*tc.perOwner {
				b.Fatalf("setup: %d entries tracked, want %d", got, tc.owners*tc.perOwner)
			}
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				p := path(i%tc.owners, tc.perOwner+i)
				if !tab.Track(p, scanner.FileIdentity{}, now, now) {
					b.Fatalf("admission %d refused in a table full of done entries", i)
				}
				if q, _, ok := tab.PopDue(now); ok {
					tab.Done(q, time.Time{}, 1)
				}
			}
		})
	}
}

// BenchmarkTrackWalked: owners with a resume point and paths of 4 KiB that
// differ only by their group folder (before the byte maxCursorPath) and their
// last bytes. "behind" files are refused without eviction, "after" ones are
// admitted by evicting a done entry; Track is the reference.
func BenchmarkTrackWalked(b *testing.B) {
	const (
		perOwner = 20
		owners   = 48
		ring     = 2048
	)
	long := strings.Repeat("d", 4000)
	path := func(o, group, n int) string {
		return "/in/u" + strconv.Itoa(10+o) + "/g" + strconv.Itoa(1000+group) + "/" + long + "/f" + strconv.Itoa(n)
	}
	for _, tc := range []struct {
		name  string
		group int
		walk  bool
	}{
		{"behind", 0, true},
		{"after", 5000, true},
		{"Track", 5000, false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			now := time.Unix(1000, 0)
			tab := newFileTable(owners*(ownerCost("/in/u10")+perOwner*fileCost(path(0, 0, 100000))), 25, nil, []string{"/in"})
			for o := range owners {
				for n := range perOwner {
					tab.Track(path(o, 2000, 100000+n), scanner.FileIdentity{}, now, now)
				}
				setResume(tab, "/in/u"+strconv.Itoa(10+o), cursorPoint(path(o, 2000, 0)))
			}
			finishDue(tab, now, nil)
			paths := make([]string, ring)
			for i := range paths {
				paths[i] = path(i%owners, tc.group+i/owners, i)
			}
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				p := paths[i%ring]
				var admitted bool
				if tc.walk {
					admitted = tab.TrackWalked(p, scanner.FileIdentity{}, now, now)
				} else {
					admitted = tab.Track(p, scanner.FileIdentity{}, now, now)
				}
				if admitted == (tc.name == "behind") {
					b.Fatalf("%s: admitted = %v", tc.name, admitted)
				}
				if q, _, ok := tab.PopDue(now); ok {
					tab.Done(q, time.Time{}, 1)
				}
			}
		})
	}
}
