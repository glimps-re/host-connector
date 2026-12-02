package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/go-gdetect/pkg/gdetect"
	gdetectMock "github.com/glimps-re/go-gdetect/pkg/gdetect/mock"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

// cleanSubmitter answers "clean" for every file read through its descriptor,
// the way the connector reads a deposited file.
func cleanSubmitter() *gdetectMock.MockGDetectSubmitter {
	var mu sync.Mutex
	readers := map[string]io.Reader{}
	var n int
	m := &gdetectMock.MockGDetectSubmitter{
		ExtractExpertViewURLMock: func(*gdetect.Result) (string, error) { return "", nil },
		GetResultBySHA256Mock: func(context.Context, string) (gdetect.Result, error) {
			return gdetect.Result{}, gdetect.HTTPError{Code: http.StatusNotFound}
		},
	}
	m.SubmitReaderMock = func(_ context.Context, r io.Reader, _ gdetect.SubmitOptions) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		n++
		id := fmt.Sprintf("uuid-%d", n)
		readers[id] = r
		return id, nil
	}
	m.GetResultByUUIDWithWaitMock = func(_ context.Context, id string, _ int) (gdetect.Result, error) {
		mu.Lock()
		r := readers[id]
		mu.Unlock()
		h := sha256.New()
		if _, err := io.Copy(h, r); err != nil {
			return gdetect.Result{}, err
		}
		return gdetect.Result{SHA256: hex.EncodeToString(h.Sum(nil)), Done: true}, nil
	}
	return m
}

// touchChangeTime moves the change time of file and nothing else, as a chmod of
// the deposit by someone else does; the change time has the granularity of the
// kernel tick, so the chmod is repeated until it shows.
func touchChangeTime(file string) error {
	before, err := os.Lstat(file)
	if err != nil {
		return err
	}
	was := scanner.IdentityOf(before).ChangeTime
	deadline := time.Now().Add(10 * time.Second)
	for mode := os.FileMode(0o400); time.Now().Before(deadline); mode ^= 0o200 {
		if err = os.Chmod(file, mode); err != nil {
			return err
		}
		info, lerr := os.Lstat(file)
		if lerr != nil {
			return lerr
		}
		if !scanner.IdentityOf(info).ChangeTime.Equal(was) {
			return os.Chmod(file, 0o600)
		}
		time.Sleep(time.Millisecond)
	}
	return errors.New("the change time did not move")
}

// sourceChangedRig runs a real connector under a monitor with no rescan and no
// watcher; its only action changes the change time of the file and fails with
// ErrSourceChanged for the first failures attempts, then succeeds.
type sourceChangedRig struct {
	*Monitor
	file     string
	attempts atomic.Int32
}

func newSourceChangedRig(t *testing.T, failures int32) *sourceChangedRig {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no change time on Windows")
	}
	root := t.TempDir()
	rig := &sourceChangedRig{file: filepath.Join(root, "alice", "f.bin")}
	writeTestFile(t, rig.file)
	var monitor atomic.Pointer[Monitor]
	conn, err := scanner.NewConnector(scanner.Config{
		Roots:   []string{root},
		WorkDir: t.TempDir(),
		Workers: 1,
		CustomActions: []scanner.Action{&scanner.MockAction{HandleMock: func(_ context.Context, src scanner.Source, _ datamodel.Result, _ *datamodel.Report) error {
			if src.Path != rig.file {
				return nil
			}
			if rig.attempts.Add(1) > failures {
				return nil
			}
			if err := touchChangeTime(src.Path); err != nil {
				return err
			}
			return fmt.Errorf("move %s: %w", src.Path, scanner.ErrSourceChanged)
		}}},
		OnFileDone: func(o scanner.FileOutcome) {
			if m := monitor.Load(); m != nil {
				m.FileDone(o)
			}
		},
	}, nil, cleanSubmitter())
	if err != nil {
		t.Fatal(err)
	}
	if err = conn.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(context.Background()) })
	m, err := NewMonitor(func(path string, id scanner.FileIdentity) (bool, error) {
		return conn.SubmitFile(context.Background(), path, id)
	}, Config{ModDelay: sdk.Duration(20 * time.Millisecond)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := m.Close(); e != nil {
			t.Errorf("Close() error = %v", e)
		}
	})
	monitor.Store(m)
	rig.Monitor = m
	m.Start() // period 0: no rescan will ever come
	return rig
}

// A move that fails with ErrSourceChanged because only the change time moved
// (a chmod of the deposit during the analysis) must not leave the file waiting
// for an event that never comes: it is reopened and processed again.
func TestMonitor_sourceChangedByCtimeOnlyIsSubmittedAgainWithoutEventOrRescan(t *testing.T) {
	rig := newSourceChangedRig(t, 1)
	// No event can report the chmod and no rescan exists: only the outcome of
	// the first attempt can make the monitor submit the file again.
	rig.discover(rig.file, true, false)
	waitFor(t, "the file to be processed a second time", func() bool { return rig.attempts.Load() >= 2 })
	waitFor(t, "the second attempt to end the processing", func() bool {
		f, ok := rig.table.Get(rig.file)
		return ok && f.phase == phaseDone && f.reopens == 0
	})
	if got := rig.attempts.Load(); got != 2 {
		t.Errorf("action ran %d times, want 2: one failure then one success", got)
	}
}

// A file whose source changes at every attempt is submitted again without
// delay twice, then pushed back by at least the retry base: it is neither
// resubmitted in a tight loop nor abandoned.
func TestMonitor_sourceChangedAtEveryAttemptIsBoundedAndNeverAbandoned(t *testing.T) {
	rig := newSourceChangedRig(t, 1<<30)
	start := time.Now()
	rig.discover(rig.file, true, false)
	waitFor(t, "the third attempt to be reopened", func() bool {
		f, ok := rig.table.Get(rig.file)
		return ok && f.phase == phaseWaiting && f.reopens >= 3
	})
	if got := rig.attempts.Load(); got != 3 {
		t.Errorf("action ran %d times, want 3: two immediate reopenings, then a delay", got)
	}
	next, ok := rig.table.NextDeadline()
	if !ok {
		t.Fatal("the file is no longer waiting: it was abandoned")
	}
	if wait := next.Sub(start); wait < rig.retryBase() {
		t.Errorf("fourth attempt due %v after the start, want at least %v: the loop is not bounded", wait, rig.retryBase())
	}
}

// Over a simulated day, a file whose identity changes during every processing
// is submitted a bounded number of times, with growing gaps capped at one
// hour, and is never given up.
func TestFileTable_changedDuringEveryProcessingIsBoundedOverADay(t *testing.T) {
	m, err := NewMonitor(func(string, scanner.FileIdentity) (bool, error) { return true, nil }, Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := m.Close(); e != nil {
			t.Errorf("Close() error = %v", e)
		}
	})
	const path = "/in/u/f.bin"
	start := time.Unix(1_000_000, 0)
	now := start
	id := func(n int) scanner.FileIdentity {
		return scanner.FileIdentity{Size: 1, ChangeTime: time.Unix(int64(n), 0)}
	}
	m.table.Track(path, id(0), now, now)
	var times []time.Time
	for now.Sub(start) < 24*time.Hour {
		p, _, ok := m.table.PopDue(now)
		if !ok {
			next, waiting := m.table.NextDeadline()
			if !waiting {
				t.Fatalf("file no longer waiting after %d submissions: it was abandoned", len(times))
			}
			now = next
			continue
		}
		times = append(times, now)
		gaveUp, reopened := m.table.Finish(p, finishArgs{
			Retry: true, Now: now, Base: m.retryBase(), Submitted: id(len(times) - 1), Current: id(len(times)), Deadline: now,
		})
		if gaveUp || !reopened {
			t.Fatalf("Finish() = gaveUp %v, reopened %v at submission %d, want a reopening", gaveUp, reopened, len(times))
		}
	}
	// 3 at once, then 2, 4, 8, 16, 32 minutes, then one an hour.
	if want := 3 + 5 + 24; len(times) > want {
		t.Errorf("%d submissions in a day, want at most %d", len(times), want)
	}
	prev := time.Duration(0)
	for i := 1; i < len(times); i++ {
		gap := times[i].Sub(times[i-1])
		if gap < prev {
			t.Errorf("gap %d is %v, shorter than the previous %v", i, gap, prev)
		}
		if gap > retryCeiling {
			t.Errorf("gap %d is %v, over the ceiling %v", i, gap, retryCeiling)
		}
		prev = gap
	}
	if gap := times[len(times)-1].Sub(times[len(times)-2]); gap != retryCeiling {
		t.Errorf("last gap is %v, want the ceiling %v", gap, retryCeiling)
	}
}

// versionInfo is a file whose size tells its version.
type versionInfo struct {
	fakeInfo
	size int64
}

func (v versionInfo) Size() int64 { return v.size }

// A file changed during every processing and also every minute while it waits
// (a chmod) is still submitted at most once an hour once its backoff reached
// the ceiling, whether the change is seen by a rescan or only by the stat
// taken when its deadline comes: a change seen during the wait never shortens
// nor resets the backoff (D-162).
func TestMonitor_changedEveryMinuteDuringItsBackoffIsBoundedOverADay(t *testing.T) {
	for _, rescan := range []bool{false, true} {
		t.Run(fmt.Sprintf("rescan=%v", rescan), func(t *testing.T) {
			var stamps []scanner.FileIdentity
			m, err := NewMonitor(func(_ string, stamp scanner.FileIdentity) (bool, error) {
				stamps = append(stamps, stamp)
				return true, nil
			}, Config{ModDelay: sdk.Duration(30 * time.Second)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if e := m.Close(); e != nil {
					t.Errorf("Close() error = %v", e)
				}
			})
			const path = "/in/u/f.bin"
			const stability = 30 * time.Second
			start := time.Unix(1_000_000, 0)
			now, version := start, int64(1)
			m.now = func() time.Time { return now }
			m.stat = func(string) (os.FileInfo, error) { return versionInfo{size: version}, nil }
			id := func() scanner.FileIdentity { return scanner.IdentityOf(versionInfo{size: version}) }
			m.table.Track(path, id(), now, now)
			var times []time.Time
			nextChange := start.Add(time.Minute)
			for now.Before(start.Add(24 * time.Hour)) {
				next, waiting := m.table.NextDeadline()
				if !waiting {
					t.Fatalf("file no longer waiting after %d submissions", len(times))
				}
				if next.After(nextChange) {
					now, nextChange = nextChange, nextChange.Add(time.Minute)
					version++
					if rescan {
						m.table.Track(path, id(), now, now.Add(stability))
					}
					continue
				}
				now = next
				m.processDue()
				for _, stamp := range stamps {
					times = append(times, now)
					version++
					gaveUp, reopened := m.table.Finish(path, finishArgs{
						Retry: true, Now: now, Base: m.retryBase(), Submitted: stamp, Current: id(), Deadline: now.Add(stability),
					})
					if gaveUp || !reopened {
						t.Fatalf("Finish() = gaveUp %v, reopened %v at submission %d, want a reopening", gaveUp, reopened, len(times))
					}
				}
				stamps = stamps[:0]
			}
			if len(times) < 2 {
				t.Fatalf("%d submissions in a day, want the file to be retried", len(times))
			}
			// 3 close together, then 2, 4, 8, 16, 32 minutes, then one an hour.
			if want := 3 + 5 + 24; len(times) > want {
				t.Errorf("%d submissions in a day, want at most %d", len(times), want)
			}
			if gap := times[len(times)-1].Sub(times[len(times)-2]); gap < retryCeiling {
				t.Errorf("last gap is %v, want at least the ceiling %v", gap, retryCeiling)
			}
		})
	}
}

// Outside the reopen backoff, a change seen while the file waits sets its
// deadline to the new stability deadline, earlier or later.
func TestFileTable_changeWhileWaitingFollowsStabilityOutsideBackoff(t *testing.T) {
	tab := newTestTable(1<<20, 25)
	const path = "/in/u/f.bin"
	now := time.Unix(1_000_000, 0)
	tab.Track(path, scanner.FileIdentity{Size: 1}, now, now.Add(10*time.Minute))
	tab.Track(path, scanner.FileIdentity{Size: 2}, now, now.Add(time.Minute))
	if next, ok := tab.NextDeadline(); !ok || !next.Equal(now.Add(time.Minute)) {
		t.Errorf("NextDeadline() = %v, %v, want %v: an earlier stability deadline applies", next, ok, now.Add(time.Minute))
	}
	tab.Track(path, scanner.FileIdentity{Size: 3}, now, now.Add(5*time.Minute))
	if next, ok := tab.NextDeadline(); !ok || !next.Equal(now.Add(5*time.Minute)) {
		t.Errorf("NextDeadline() = %v, %v, want %v: a later stability deadline applies", next, ok, now.Add(5*time.Minute))
	}
}

// backedOffEntry tracks path and makes it change during three processings in a
// row: it waits under the reopen backoff, its deadline returned.
func backedOffEntry(t *testing.T, tab *fileTable, path string, now time.Time) time.Time {
	t.Helper()
	tab.Track(path, scanner.FileIdentity{Size: 1}, now, now)
	for n := 2; n <= 4; n++ {
		p, stamp, ok := tab.PopDue(now.Add(time.Hour))
		if !ok || p != path {
			t.Fatalf("PopDue() = %q, %v, want %q due", p, ok, path)
		}
		tab.Finish(p, finishArgs{Now: now, Base: time.Minute, Submitted: stamp, Current: scanner.FileIdentity{Size: int64(n)}, Deadline: now})
	}
	f, ok := tab.Get(path)
	if !ok || f.phase != phaseWaiting || !f.inReopenBackoff() || !f.deadline.After(now) {
		t.Fatalf("setup: %s is not waiting under backoff: %+v", path, f)
	}
	return f.deadline
}

// A change seen while an entry waits under backoff leaves it in its place: it
// does not become the first waiting entry evicted when the table is full,
// which would bring it back without its backoff.
func TestFileTable_changeDuringBackoffDoesNotMakeTheEntryTheFirstEvicted(t *testing.T) {
	const backedOff, other, incoming = "/in/u/a", "/in/u/b", "/in/v/c"
	now := time.Unix(1_000_000, 0)
	tab := newTestTable(ownerCost("/in/u")+2*fileCost(backedOff)+ownerCost("/in/v"), 25)
	backedOffEntry(t, tab, backedOff, now)
	tab.Track(other, scanner.FileIdentity{Size: 1}, now, now.Add(time.Minute))
	tab.Track(backedOff, scanner.FileIdentity{Size: 9}, now, now.Add(time.Minute))
	if !tab.Track(incoming, scanner.FileIdentity{Size: 1}, now, now) {
		t.Fatal("setup: the incoming file was refused, want an eviction")
	}
	if _, ok := tab.Get(other); ok {
		t.Errorf("%s still tracked, want it evicted as the last waiting entry", other)
	}
	if f, ok := tab.Get(backedOff); !ok || !f.inReopenBackoff() {
		t.Errorf("%s evicted or out of backoff (%+v), want it kept under backoff", backedOff, f)
	}
}

// A stability deadline later than the backoff one applies: the backoff is a
// minimum, not a fixed date.
func TestFileTable_laterStabilityDeadlineWinsOverTheBackoff(t *testing.T) {
	const path = "/in/u/a"
	now := time.Unix(1_000_000, 0)
	tab := newTestTable(1<<20, 25)
	backoff := backedOffEntry(t, tab, path, now)
	later := backoff.Add(10 * time.Minute)
	tab.Track(path, scanner.FileIdentity{Size: 9}, now, later)
	if next, ok := tab.NextDeadline(); !ok || !next.Equal(later) {
		t.Errorf("NextDeadline() = %v, %v, want the stability deadline %v", next, ok, later)
	}
}

// A file found changed when its deadline came, before it was handed to the
// analysis, waits for stability again with the new identity and keeps its
// reopen backoff state.
func TestFileTable_requeueAtPopTimeKeepsTheBackoff(t *testing.T) {
	const path = "/in/u/a"
	now := time.Unix(1_000_000, 0)
	tab := newTestTable(1<<20, 25)
	backoff := backedOffEntry(t, tab, path, now)
	before, _ := tab.Get(path)
	if p, _, ok := tab.PopDue(backoff); !ok || p != path {
		t.Fatalf("PopDue() = %q, %v, want %q due at the end of its backoff", p, ok, path)
	}
	tab.Track(path, scanner.FileIdentity{Size: 8}, backoff, backoff)
	if f, _ := tab.Get(path); !f.modified {
		t.Fatal("setup: a change seen while submitted must mark the entry modified")
	}
	stability := backoff.Add(30 * time.Second)
	cur := scanner.FileIdentity{Size: 9}
	tab.Requeue(path, cur, backoff, stability)
	f, ok := tab.Get(path)
	if !ok || f.phase != phaseWaiting || !f.stamp.Equal(cur) || !f.deadline.Equal(stability) {
		t.Fatalf("after Requeue: %+v, want waiting with the new identity until %v", f, stability)
	}
	if f.reopens != before.reopens || f.modified {
		t.Errorf("after Requeue: reopens = %d, modified = %v, want %d kept and not modified", f.reopens, f.modified, before.reopens)
	}
	tab.Requeue(path, scanner.FileIdentity{Size: 10}, backoff, stability)
	if f, _ = tab.Get(path); !f.stamp.Equal(cur) {
		t.Errorf("Requeue changed a waiting entry: stamp %+v, want %+v", f.stamp, cur)
	}
}
