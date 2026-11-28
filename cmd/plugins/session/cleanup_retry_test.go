//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func armedRetries(f *retentionFixture) int {
	f.p.retryMu.Lock()
	defer f.p.retryMu.Unlock()
	return len(f.p.retryTimers)
}

func TestSession_theEmptyFolderThresholdIsTheGreaterOfTheDelayAndOneMinute(t *testing.T) {
	cases := []struct {
		name  string
		delay time.Duration
		want  time.Duration
	}{
		{"no delay", 0, time.Minute},
		{"below a minute", 30 * time.Second, time.Minute},
		{"one minute", time.Minute, time.Minute},
		{"above a minute", 5 * time.Minute, 5 * time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newRetention(t, Config{RemoveEmptyDirs: true, CleanupTimeout: time.Minute})
			f.p.config.Delay = tc.delay
			calls := recordRemoveDirs(t, f, nil)
			f.p.cleanup(context.Background(), "tom")
			if got := calls.first().olderThan; got != tc.want {
				t.Errorf("threshold = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestSession_aNoDelaySessionKeepsAFolderEmptiedTenSecondsAgoAndRemovesOneOlderThanAMinute(t *testing.T) {
	f := newRetention(t, Config{RemoveEmptyDirs: true, CleanupTimeout: time.Minute})
	f.p.config.Delay = 0
	session := filepath.Join(f.root, "tom")
	fresh, stale := filepath.Join(session, "fresh"), filepath.Join(session, "stale")
	mkdirs(t, fresh, stale)
	age(t, fresh, 10*time.Second)
	age(t, stale, 61*time.Second)
	stats := f.p.cleanup(context.Background(), "tom")
	if !exists(fresh) || exists(stale) {
		t.Errorf("fresh exists = %v, stale exists = %v, want true and false", exists(fresh), exists(stale))
	}
	if stats.young != 1 || stats.removed != 1 || stats.kept != 1 {
		t.Errorf("stats = %+v, want 1 young, 1 removed, 1 kept", stats)
	}
}

func TestSession_aDelayLongerThanAMinuteWinsOverTheMinimum(t *testing.T) {
	f := newRetention(t, Config{RemoveEmptyDirs: true, CleanupTimeout: time.Minute, Delay: 5 * time.Minute})
	session := filepath.Join(f.root, "tom")
	mid, old := filepath.Join(session, "mid"), filepath.Join(session, "old")
	mkdirs(t, mid, old)
	age(t, mid, 2*time.Minute)
	age(t, old, 6*time.Minute)
	stats := f.p.cleanup(context.Background(), "tom")
	if !exists(mid) || exists(old) || stats.young != 1 {
		t.Errorf("mid exists = %v, old exists = %v, young = %d, want true, false, 1", exists(mid), exists(old), stats.young)
	}
}

func TestSession_onlyTheEmptyFoldersKeptForBeingYoungAreCountedYoung(t *testing.T) {
	f := newRetention(t, Config{RemoveEmptyDirs: true, CleanupTimeout: time.Minute})
	session := filepath.Join(f.root, "tom")
	full, youngParent, child := filepath.Join(session, "full"), filepath.Join(session, "parent"), filepath.Join(session, "parent", "child")
	mkdirs(t, full, child)
	if err := os.WriteFile(filepath.Join(full, "f.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	age(t, full, 5*time.Second)
	age(t, child, time.Hour)
	age(t, youngParent, 5*time.Second)
	stats := f.p.cleanup(context.Background(), "tom")
	if exists(child) || !exists(youngParent) || !exists(full) {
		t.Errorf("child exists = %v, parent exists = %v, full exists = %v, want false, true, true", exists(child), exists(youngParent), exists(full))
	}
	if stats.young != 1 || stats.kept != 2 || stats.removed != 1 {
		t.Errorf("stats = %+v, want young 1 (the full folder is not young), kept 2, removed 1", stats)
	}
}

func TestSession_aYoungFolderIsCleanedAgainAtMostThreeTimes(t *testing.T) {
	f := newRetention(t, Config{RemoveEmptyDirs: true, CleanupTimeout: time.Minute, Delay: 5 * time.Minute})
	f.p.retryAfter = time.Millisecond
	calls := recordRemoveDirs(t, f, young)
	f.p.queueCleanup("tom")
	want := 1 + maxCleanupRetries
	waitFor(t, 5*time.Second, func() bool { return calls.count() == want })
	settle()
	if got := calls.count(); got != want {
		t.Errorf("cleanups = %d, want %d", got, want)
	}
	if got := calls.first().olderThan; got != 5*time.Minute {
		t.Errorf("first threshold = %s, want the delay", got)
	}
	waitFor(t, 5*time.Second, func() bool { return strings.Contains(f.logs.String(), "still too recent after the last attempt") })
	if armedRetries(f) != 0 {
		t.Error("a retry is armed after the last attempt")
	}
}

func TestSession_aFolderThatIsOldEnoughAfterTheDeferralIsRemovedAndNothingRunsAfter(t *testing.T) {
	f := newRetention(t, Config{RemoveEmptyDirs: true, CleanupTimeout: time.Minute})
	f.p.retryAfter = time.Millisecond
	dir := filepath.Join(f.root, "tom", "late")
	mkdirs(t, dir)
	age(t, dir, 10*time.Second)
	var runs atomic.Int32
	f.p.removeDirs = func(ctx context.Context, root, rel string, olderThan time.Duration, protect string) (cleanupStats, error) {
		if runs.Add(1) == 2 {
			age(t, dir, time.Hour)
		}
		return removeEmptyDirs(ctx, root, rel, olderThan, protect)
	}
	f.p.queueCleanup("tom")
	waitFor(t, 5*time.Second, func() bool { return !exists(dir) })
	settle()
	if got := runs.Load(); got != 2 {
		t.Errorf("cleanups = %d, want 2: the retry that removes the folder is the last", got)
	}
}

func TestSession_aCleanupThatKeptNothingYoungIsNeverRunAgain(t *testing.T) {
	f := newRetention(t, Config{RemoveEmptyDirs: true, CleanupTimeout: time.Minute})
	f.p.retryAfter = time.Millisecond
	calls := recordRemoveDirs(t, f, func(context.Context) (cleanupStats, error) { return cleanupStats{kept: 3}, nil })
	f.p.queueCleanup("tom")
	waitFor(t, 5*time.Second, func() bool { return calls.count() == 1 })
	settle()
	if got := calls.count(); got != 1 {
		t.Errorf("cleanups = %d, want 1", got)
	}
}

func TestSession_eachSessionHasItsOwnBudgetOfRetries(t *testing.T) {
	f := newRetention(t, Config{RemoveEmptyDirs: true, CleanupTimeout: time.Minute})
	f.p.retryAfter = time.Millisecond
	calls := recordRemoveDirs(t, f, young)
	f.p.queueCleanup("tom")
	f.p.queueCleanup("ann")
	want := 1 + maxCleanupRetries
	waitFor(t, 5*time.Second, func() bool { return calls.countOf("tom") == want && calls.countOf("ann") == want })
	settle()
	if tom, ann := calls.countOf("tom"), calls.countOf("ann"); tom != want || ann != want {
		t.Errorf("runs: tom %d, ann %d, want %d each", tom, ann, want)
	}
}

func TestSession_aSessionClosedTwiceWhileItsRetryIsArmedHasOneTimer(t *testing.T) {
	f := newRetention(t, Config{RemoveEmptyDirs: true, CleanupTimeout: time.Minute})
	f.p.retryAfter = time.Hour
	calls := recordRemoveDirs(t, f, young)
	f.p.queueCleanup("tom")
	waitFor(t, 5*time.Second, func() bool { return armedRetries(f) == 1 })
	f.p.retryMu.Lock()
	first := f.p.retryTimers["tom"]
	f.p.retryMu.Unlock()
	f.p.queueCleanup("tom")
	waitFor(t, 5*time.Second, func() bool { return calls.count() == 2 })
	settle()
	f.p.retryMu.Lock()
	defer f.p.retryMu.Unlock()
	if len(f.p.retryTimers) != 1 || f.p.retryTimers["tom"] != first {
		t.Errorf("armed timers = %d, want the first one only", len(f.p.retryTimers))
	}
}

func TestSession_retriesAboveTheQueueSizeAreDroppedWithTheWarning(t *testing.T) {
	f := newRetention(t, Config{RemoveEmptyDirs: true, CleanupTimeout: time.Minute})
	f.p.retryAfter = time.Hour
	recordRemoveDirs(t, f, young)
	for i := range maxCleanupQueue {
		f.p.queueCleanup(sessionID(i))
		waitFor(t, 5*time.Second, func() bool { return armedRetries(f) == i+1 })
	}
	if f.p.cleanupDropped.Load() {
		t.Fatal("nothing must be dropped yet")
	}
	f.p.queueCleanup(sessionID(maxCleanupQueue))
	waitFor(t, 5*time.Second, f.p.cleanupDropped.Load)
	if !strings.Contains(f.logs.String(), "too many sessions wait") {
		t.Errorf("no warning in the log:\n%s", f.logs.String())
	}
	if got := armedRetries(f); got != maxCleanupQueue {
		t.Errorf("armed retries = %d, want %d", got, maxCleanupQueue)
	}
}

func TestSession_stoppingWithDeferredCleanupsArmedLeavesNoTimerAndRunsNothingMore(t *testing.T) {
	f := newRetention(t, Config{RemoveEmptyDirs: true, CleanupTimeout: time.Minute})
	f.p.retryAfter = time.Hour
	const sessions = 5
	calls := recordRemoveDirs(t, f, young)
	for i := range sessions {
		f.p.queueCleanup(sessionID(i))
	}
	waitFor(t, 5*time.Second, func() bool { return armedRetries(f) == sessions })
	f.p.cancelRun()
	<-f.p.cleanupDone
	if got := armedRetries(f); got != 0 {
		t.Errorf("%d deferred cleanups are still armed", got)
	}
	f.p.requeueCleanup(cleanupRequest{id: "late", attempt: 1}, time.Millisecond)
	f.p.queueCleanup("late")
	settle()
	if got := calls.count(); got != sessions {
		t.Errorf("cleanups = %d, want %d: none after the stop", got, sessions)
	}
	if got := armedRetries(f); got != 0 {
		t.Errorf("%d retries armed after the stop", got)
	}
}

func TestSession_aRetryOfAStoppedRunNeverReachesTheNextRun(t *testing.T) {
	f := newRetention(t, Config{RemoveEmptyDirs: true, CleanupTimeout: time.Minute})
	f.p.retryAfter = time.Millisecond
	var allowed, leaked atomic.Int32
	stub := func(context.Context, string, string, time.Duration, string) (cleanupStats, error) {
		if allowed.Load() == 0 {
			leaked.Add(1)
		}
		return youngStats, nil
	}
	f.p.removeDirs = stub
	for i := range 50 {
		var runs atomic.Int32
		counting := func(ctx context.Context, a, b string, d time.Duration, c string) (cleanupStats, error) {
			runs.Add(1)
			return stub(ctx, a, b, d, c)
		}
		f.p.removeDirs = counting
		allowed.Store(1)
		f.p.queueCleanup(sessionID(i))
		waitFor(t, 5*time.Second, func() bool { return runs.Load() > 0 })
		f.p.started = true
		close(f.p.done)
		if err := f.p.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		allowed.Store(0)
		if err := f.p.waitPreviousRun(); err != nil {
			t.Fatal(err)
		}
		f.p.resetRun()
		f.p.startCleanup()
		f.p.removeDirs = stub
	}
	settle()
	if got := leaked.Load(); got != 0 {
		t.Errorf("%d cleanups of a stopped run reached the next one", got)
	}
}
