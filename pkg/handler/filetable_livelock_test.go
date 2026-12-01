package handler

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/scanner"
)

// livelockPath varies the length of the file names: entries of real users
// never cost exactly the same, which is what lets the owners' sizes cross.
func livelockPath(owner string, n int) string {
	return fmt.Sprintf("/in/%s/%s%d", owner, strings.Repeat("x", n%7), n)
}

// Processed files left in INPUT (move: false) fill the table with done entries
// spread over many owners, then every owner keeps dropping files that wait for
// a 60 s stability delay. Owners of equal size must not evict each other's
// waiting entries: new files still reach their deadline and are analyzed.
func TestFileTable_fullOfDoneEntriesStillAnalyzesNewFiles(t *testing.T) {
	const (
		owners       = 48
		perOwnerRoom = 40
		modDelay     = 60 * time.Second
		dropEvery    = time.Second
		steady       = 30 * time.Minute
	)
	names := make([]string, owners)
	for i := range names {
		names[i] = fmt.Sprintf("user%02d", i)
	}
	entry := int64(len(livelockPath(names[0], 6))) + fileOverhead
	limit := int64(owners) * (int64(len("/in/"+names[0])) + ownerOverhead + perOwnerRoom*entry)
	tab := newFileTable(limit, 25, nil, []string{"/in"})
	now := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)

	next := make([]int, owners)
	drop := func(o int, deadline time.Time) {
		tab.Track(livelockPath(names[o], next[o]), scanner.FileIdentity{Size: int64(next[o] + 1)}, now, deadline)
		next[o]++
	}
	analyze := func() int { return finishDue(tab, now, nil) }

	for range 3 * perOwnerRoom {
		for o := range owners {
			drop(o, now)
			analyze()
		}
	}
	if tab.Used()+entry <= limit {
		t.Fatalf("setup: the table must be full of done entries, used %d of %d", tab.Used(), limit)
	}
	tab.TakePressure()

	dropped, analyzed, evictedWaiting, evictedDone := 0, 0, 0, 0
	end := now.Add(steady)
	for o := 0; now.Before(end); o = (o + 1) % owners {
		now = now.Add(dropEvery)
		drop(o, now.Add(modDelay))
		dropped++
		analyzed += analyze()
		for _, p := range tab.TakePressure().Owners {
			evictedWaiting += p.Waiting
			evictedDone += p.Retry + p.Final
		}
	}

	// Files dropped during the last delay cannot be due yet.
	reachable := dropped - int(modDelay/dropEvery)
	if analyzed < reachable/2 {
		t.Errorf("%d of %d files reached their stability delay and were analyzed, want at least %d; evicted: %d waiting, %d done",
			analyzed, reachable, reachable/2, evictedWaiting, evictedDone)
	}
}
