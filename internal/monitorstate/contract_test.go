package monitorstate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestOpenRejectsBadOptions(t *testing.T) {
	dir := tempDir(t)
	for name, o := range map[string]Options{
		"empty":     {Path: "", MaxBytes: MinMaxBytes},
		"relative":  {Path: "state.db", MaxBytes: MinMaxBytes},
		"unclean":   {Path: dir + "/a/../state.db", MaxBytes: MinMaxBytes},
		"small cap": {Path: filepath.Join(dir, "state.db"), MaxBytes: MinMaxBytes - 1},
		"zero cap":  {Path: filepath.Join(dir, "state.db")},
		"neg cap":   {Path: filepath.Join(dir, "state.db"), MaxBytes: -1},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := Open(context.Background(), o)
			if err == nil {
				closeIfOpen(t, s)
				t.Fatal("Open succeeded")
			}
		})
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("files created by refused Opens: %v", entries)
	}
}

func TestOpenCreatesPrivateFileAndReopens(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s := newStore(t, path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("created with mode %v", info.Mode().Perm())
	}
	if s.Recovered() != "" {
		t.Fatalf("Recovered = %q on a new file", s.Recovered())
	}
	if st := s.Stats(); st != (Stats{}) {
		t.Fatalf("Stats = %+v", st)
	}
	mustClose(t, s)
	mustClose(t, newStore(t, path))
}

func TestOpenEmptyExistingFile(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s, b := newBound(t, path, fpOf(1))
	b.Put("/a", record(1))
	settle(t, b)
	if _, found := mustLookup(t, b, "/a"); !found {
		t.Fatal("not stored")
	}
	mustClose(t, s)
}

func TestPutLookupAcrossReopen(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	cases := map[string]Record{
		"/plain":                 record(1),
		"/non-utf8/\xff\xfe\x80": record(2),
		"/nul/in\x00side":        record(3),
		"/nul-tail/\x00":         record(4),
		"/ino/max":               {Ino: math.MaxUint64, ChangeTime: 1},
		"/ino/2^63":              {Ino: 1 << 63, ChangeTime: 1},
		"/ino/2^63+1":            {Ino: 1<<63 + 1, ChangeTime: 1},
		"/ino/2^63-1":            {Ino: 1<<63 - 1, ChangeTime: 1},
		"/ino/zero":              {ChangeTime: 1},
		"/times/extremes":        {Size: math.MaxInt64, ModTime: math.MinInt64, ChangeTime: math.MaxInt64, Analyzed: math.MaxInt64, RetryAt: math.MaxInt64},
		"/times/negative-mtime":  {ModTime: -1, ChangeTime: -1},
		"/counters/max":          {ChangeTime: 5, Attempts: math.MaxUint8, Resource: math.MaxUint8},
		"/unicode/é中\U0001F600":  record(5),
		strings0(maxPath):        record(6),
	}
	s, b := newBound(t, path, fpOf(1))
	for p, r := range cases {
		b.Put(p, r)
	}
	mustClose(t, s)
	if st := s.Stats(); st.Dropped != 0 {
		t.Fatalf("Dropped = %d", st.Dropped)
	}

	s, b = newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	for p, want := range cases {
		got, found := mustLookup(t, b, p)
		if !found || got != want {
			t.Errorf("Lookup(%.40q) = %+v found=%v, want %+v", p, got, found, want)
		}
	}
	if _, found := mustLookup(t, b, "/never/written"); found {
		t.Error("unknown path found")
	}
}

func strings0(n int) string { return "/" + string(bytes.Repeat([]byte{'p'}, n-1)) }

func TestPutOverwritesPreviousRecord(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, b := newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	b.Put("/a", record(1))
	b.Put("/a", record(2))
	settle(t, b)
	if got, _ := mustLookup(t, b, "/a"); got != record(2) {
		t.Fatalf("got %+v, want the last Put", got)
	}
}

func TestPutDeleteOrderIsFIFO(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	for name, ops := range map[string][]string{
		"put then delete":          {"p", "d"},
		"delete then put":          {"d", "p"},
		"put delete put":           {"p", "d", "p"},
		"delete put delete":        {"d", "p", "d"},
		"put put delete":           {"p", "p", "d"},
		"delete delete put":        {"d", "d", "p"},
		"alternating, ends delete": {"p", "d", "p", "d", "p", "d"},
	} {
		t.Run(name, func(t *testing.T) {
			s, b := newBound(t, path, fpOf(1), func(tu *tuning) { tu.batchInterval = time.Hour })
			defer mustClose(t, s)
			b.Delete("/x")
			for _, op := range ops {
				if op == "p" {
					b.Put("/x", record(1))
				} else {
					b.Delete("/x")
				}
			}
			mustClose(t, s)
			s2, b2 := newBound(t, path, fpOf(1))
			defer mustClose(t, s2)
			_, found := mustLookup(t, b2, "/x")
			if want := ops[len(ops)-1] == "p"; found != want {
				t.Fatalf("found = %v, want %v", found, want)
			}
		})
	}
}

func TestInvalidWritesAreIgnoredNotCounted(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, b := newBound(t, path, fpOf(1))
	b.Put("", record(1))
	b.Put(strings0(maxPath+1), record(1))
	b.Put("/zero-ctime", Record{Size: 1})
	b.Put("/neg-size", Record{Size: -1, ChangeTime: 1})
	b.Put("/neg-analyzed", Record{Analyzed: -1, ChangeTime: 1})
	b.Put("/neg-retry", Record{RetryAt: -1, ChangeTime: 1})
	b.Delete("")
	b.Delete(strings0(maxPath + 1))
	mustClose(t, s)
	if st := s.Stats(); st.Dropped != 0 || st.Pruned != 0 || st.Failed {
		t.Fatalf("Stats = %+v", st)
	}
	if n := rawCount(t, path, "SELECT count(*) FROM done"); n != 0 {
		t.Fatalf("%d rows written from invalid Puts", n)
	}
}

func TestLookupInvalidPathIsUnknown(t *testing.T) {
	s, b := newBound(t, filepath.Join(tempDir(t), "state.db"), fpOf(1))
	defer mustClose(t, s)
	for _, p := range []string{"", strings0(maxPath + 1), string(bytes.Repeat([]byte{'x'}, 1<<20))} {
		if _, found, err := b.Lookup(context.Background(), p); found || err != nil {
			t.Fatalf("Lookup(len %d) = found %v err %v", len(p), found, err)
		}
	}
}

func TestLookupContextCancelled(t *testing.T) {
	s, b := newBound(t, filepath.Join(tempDir(t), "state.db"), fpOf(1))
	defer mustClose(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, found, err := b.Lookup(ctx, "/a"); err == nil || found {
		t.Fatalf("Lookup = found %v err %v", found, err)
	}
	if _, err := s.Bind(ctx, fpOf(1)); err == nil {
		t.Fatal("Bind with a cancelled context succeeded")
	}
	if _, _, err := b.Sweep(ctx, 10, func(string) bool { return false }); err == nil {
		t.Fatal("Sweep with a cancelled context succeeded")
	}
}

func TestBindSameFingerprintKeepsRows(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	seedDB(t, path, 20)
	s, b := newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	for i := range 20 {
		if got, found := mustLookup(t, b, fmt.Sprintf("/seed/%06d", i)); !found || got != record(i) {
			t.Fatalf("row %d lost: %+v %v", i, got, found)
		}
	}
	b2, err := s.Bind(context.Background(), fpOf(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, found := mustLookup(t, b2, "/seed/000003"); !found {
		t.Fatal("second Bind with the same fingerprint cleared rows")
	}
}

func TestBindOtherFingerprintClearsRows(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	seedDB(t, path, 20)
	s := newStore(t, path)
	b, err := s.Bind(context.Background(), fpOf(2))
	if err != nil {
		t.Fatal(err)
	}
	if _, found := mustLookup(t, b, "/seed/000003"); found {
		t.Fatal("row survived a fingerprint change")
	}
	mustClose(t, s)
	if n := rawCount(t, path, "SELECT count(*) FROM done"); n != 0 {
		t.Fatalf("%d rows left on disk", n)
	}
	s, b = newBound(t, path, fpOf(2))
	defer mustClose(t, s)
	b.Put("/new", record(1))
	settle(t, b)
	mustClose(t, s)
	s, b = newBound(t, path, fpOf(2))
	defer mustClose(t, s)
	if _, found := mustLookup(t, b, "/new"); !found {
		t.Fatal("rows of the current fingerprint are not kept")
	}
}

func TestBindFirstTimeOnEmptyFingerprint(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, b := newBound(t, path, [32]byte{})
	b.Put("/a", record(1))
	settle(t, b)
	mustClose(t, s)
	s, b = newBound(t, path, [32]byte{})
	defer mustClose(t, s)
	if _, found := mustLookup(t, b, "/a"); !found {
		t.Fatal("rows lost on a zero fingerprint")
	}
}

func TestPutOfOldBindingIsIgnored(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, old := newBound(t, path, fpOf(1))
	cur, err := s.Bind(context.Background(), fpOf(2))
	if err != nil {
		t.Fatal(err)
	}
	old.Put("/late", record(1))
	old.Delete("/other")
	cur.Put("/current", record(2))
	settle(t, cur)
	mustClose(t, s)

	s, cur = newBound(t, path, fpOf(2))
	defer mustClose(t, s)
	if _, found := mustLookup(t, cur, "/late"); found {
		t.Fatal("Put of the old binding was applied")
	}
	if _, found := mustLookup(t, cur, "/current"); !found {
		t.Fatal("Put of the current binding lost")
	}
}

func TestPutQueuedBeforeBindIsIgnored(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, old := newBound(t, path, fpOf(1), func(tu *tuning) { tu.batchInterval = time.Hour })
	for i := range 50 {
		old.Put(fmt.Sprintf("/queued/%d", i), record(i))
	}
	cur, err := s.Bind(context.Background(), fpOf(2))
	if err != nil {
		t.Fatal(err)
	}
	cur.Put("/current", record(1))
	mustClose(t, s)
	if n := rawCount(t, path, "SELECT count(*) FROM done WHERE CAST(path AS TEXT) LIKE '/queued/%'"); n != 0 {
		t.Fatalf("%d records written by the old generation", n)
	}
	if n := rawCount(t, path, "SELECT count(*) FROM done WHERE CAST(path AS TEXT) = '/current'"); n != 1 {
		t.Fatalf("the current generation wrote %d records, want 1", n)
	}
}

func TestBindOnClosedStoreFails(t *testing.T) {
	s := newStore(t, filepath.Join(tempDir(t), "state.db"))
	b, err := s.Bind(context.Background(), fpOf(1))
	if err != nil {
		t.Fatal(err)
	}
	mustClose(t, s)
	if _, err := s.Bind(context.Background(), fpOf(1)); err == nil {
		t.Fatal("Bind on a closed store succeeded")
	}
	if _, found, err := b.Lookup(context.Background(), "/a"); err == nil || found {
		t.Fatalf("Lookup on a closed store: found %v err %v", found, err)
	}
	if _, _, err := b.Sweep(context.Background(), 10, func(string) bool { return true }); err == nil {
		t.Fatal("Sweep on a closed store succeeded")
	}
}

func TestWritesAfterCloseAreDroppedWithoutBlocking(t *testing.T) {
	s, b := newBound(t, filepath.Join(tempDir(t), "state.db"), fpOf(1))
	mustClose(t, s)
	done := make(chan struct{})
	go func() {
		for i := range 5000 {
			b.Put(fmt.Sprintf("/a/%d", i), record(i))
			b.Delete("/a")
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Put or Delete blocked on a closed store")
	}
	if s.Stats().Dropped == 0 {
		t.Fatal("writes after Close are not counted as dropped")
	}
}

func TestCloseIdempotentAndConcurrent(t *testing.T) {
	s, b := newBound(t, filepath.Join(tempDir(t), "state.db"), fpOf(1))
	b.Put("/a", record(1))
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Go(func() { errs[i] = s.Close() })
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("Close #%d: %v", i, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close again: %v", err)
	}
}

func TestCloseDrainsQueue(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, b := newBound(t, path, fpOf(1), func(tu *tuning) { tu.batchInterval = time.Hour })
	const n = 700
	for i := range n {
		b.Put(fmt.Sprintf("/q/%d", i), record(i))
	}
	mustClose(t, s)
	if st := s.Stats(); st.Dropped != 0 {
		t.Fatalf("Dropped = %d", st.Dropped)
	}
	if got := rawCount(t, path, "SELECT count(*) FROM done"); got != n {
		t.Fatalf("%d rows after Close, want %d", got, n)
	}
	if _, err := os.Stat(path + "-wal"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("-wal left after Close: %v", err)
	}
	if _, err := os.Stat(path + "-shm"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("-shm exists: %v", err)
	}
}

func TestCloseIsBoundedWhenWriterIsStuck(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	const timeout = 200 * time.Millisecond
	s, b := newBound(t, path, fpOf(1), func(tu *tuning) { tu.closeTimeout = timeout })
	release := holdGate(t, s)
	for i := range 100 {
		b.Put(fmt.Sprintf("/stuck/%d", i), record(i))
	}
	start := time.Now()
	err := s.Close()
	if elapsed := time.Since(start); elapsed > timeout+4*time.Second {
		t.Fatalf("Close took %v with closeTimeout %v", elapsed, timeout)
	}
	if err == nil {
		t.Log("Close reported no error while the database was busy")
	}
	release()
	eventually(t, "the background close to release the database", func() bool {
		s2, err := openErr(path)
		if err != nil {
			return false
		}
		return s2.Close() == nil
	})
}

func TestLookupFailsAfterCloseDoesNotPanicWithConcurrentUse(t *testing.T) {
	s, b := newBound(t, filepath.Join(tempDir(t), "state.db"), fpOf(1))
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for g := range 4 {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				p := fmt.Sprintf("/c/%d/%d", g, i%50)
				b.Put(p, record(i))
				_, _, _ = b.Lookup(context.Background(), p)
				b.Delete(p)
				_, _, _ = b.Sweep(context.Background(), 20, func(string) bool { return i%3 == 0 })
			}
		})
	}
	time.Sleep(200 * time.Millisecond)
	mustClose(t, s)
	close(stop)
	wg.Wait()
}

func TestConcurrentUseThenReopen(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, b := newBound(t, path, fpOf(1))
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 300 {
				waitRoom(s)
				p := fmt.Sprintf("/g%d/%d", g, i)
				b.Put(p, record(i))
				if i%3 == 0 {
					_, _, _ = b.Lookup(context.Background(), p)
				}
				if i%5 == 0 {
					b.Delete(p)
				}
			}
		})
	}
	wg.Wait()
	mustClose(t, s)
	if st := s.Stats(); st.Dropped != 0 {
		t.Fatalf("Dropped = %d", st.Dropped)
	}
	s, b = newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	for g := range 8 {
		for i := range 300 {
			p := fmt.Sprintf("/g%d/%d", g, i)
			got, found := mustLookup(t, b, p)
			if found != (i%5 != 0) || (found && got != record(i)) {
				t.Fatalf("%s: found=%v got=%+v", p, found, got)
			}
		}
	}
}

func TestIdentityFieldsComeBackExactly(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, b := newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	b.Put("/x", Record{Ino: 10, Size: 20, ModTime: 30, ChangeTime: 40})
	settle(t, b)
	got, _ := mustLookup(t, b, "/x")
	if got.Ino != 10 || got.Size != 20 || got.ModTime != 30 || got.ChangeTime != 40 {
		t.Fatalf("identity = %+v", got)
	}
}

func TestZeroChangeTimeNeverStoredNorServed(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, b := newBound(t, path, fpOf(1))
	b.Put("/zero", Record{Ino: 1, Size: 1, ModTime: 1})
	mustClose(t, s)
	rawExec(t, path, `INSERT INTO done VALUES (x'2f666f72676564', 1, 1, 1, 0, 1, 0, 0, 0)`)
	s, b = newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	if _, found := mustLookup(t, b, "/zero"); found {
		t.Fatal("record without ctime stored")
	}
	if r, found, err := b.Lookup(context.Background(), "/forged"); found || err == nil {
		t.Fatalf("forged record without ctime served: %+v found=%v err=%v", r, found, err)
	}
}

func TestSweepBudgetResumeAndWrap(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, b := newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	keys := []string{"/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h", "/i", "/j"}
	for _, k := range keys {
		b.Put(k, record(1))
	}
	mustClose(t, s)
	s, b = newBound(t, path, fpOf(1))
	defer mustClose(t, s)

	var seen []string
	visit := func(p string) bool { seen = append(seen, p); return false }
	sweep := func(budget int) int {
		t.Helper()
		seen = nil
		checked, removed, err := b.Sweep(context.Background(), budget, visit)
		if err != nil || removed != 0 {
			t.Fatalf("Sweep(%d) = %d, %d, %v", budget, checked, removed, err)
		}
		if checked > budget {
			t.Fatalf("Sweep(%d) checked %d", budget, checked)
		}
		return checked
	}
	want := func(keys ...string) {
		t.Helper()
		if fmt.Sprint(seen) != fmt.Sprint(keys) {
			t.Fatalf("visited %q, want %q", seen, keys)
		}
	}
	if c := sweep(0); c != 0 || len(seen) != 0 {
		t.Fatalf("budget 0: checked %d, visited %q", c, seen)
	}
	if sweep(3) != 3 {
		t.Fatal("first chunk")
	}
	want("/a", "/b", "/c")
	sweep(3)
	want("/d", "/e", "/f")
	sweep(3)
	want("/g", "/h", "/i")
	sweep(3)
	want("/j")
	sweep(3)
	want("/a", "/b", "/c")
	sweep(1000)
	want("/d", "/e", "/f", "/g", "/h", "/i", "/j")
}

func TestSweepRemovesGoneAndOnlyThose(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, b := newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	for i := range 40 {
		b.Put(fmt.Sprintf("/f/%02d", i), record(i))
	}
	mustClose(t, s)
	s, b = newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	checked, removed, err := b.Sweep(context.Background(), 1000, func(p string) bool { return p[len(p)-1]%2 == 0 })
	if err != nil || removed != 20 || checked < 40 {
		t.Fatalf("Sweep = %d, %d, %v", checked, removed, err)
	}
	for i := range 40 {
		_, found := mustLookup(t, b, fmt.Sprintf("/f/%02d", i))
		if found != (i%2 == 1) {
			t.Fatalf("/f/%02d found = %v", i, found)
		}
	}
}

func TestSweepBudgetBoundsCallbacks(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	seedDB(t, path, 3000)
	s, b := newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	for _, budget := range []int{1, 7, 255, 256, 257, 600} {
		calls := 0
		checked, _, err := b.Sweep(context.Background(), budget, func(string) bool { calls++; return false })
		if err != nil || checked > budget || calls > budget {
			t.Fatalf("budget %d: checked %d, calls %d, err %v", budget, checked, calls, err)
		}
	}
}

func TestSweepCallbackRunsWithoutStoreLock(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, b := newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	for i := range 10 {
		b.Put(fmt.Sprintf("/f/%d", i), record(i))
	}
	settle(t, b)
	done := make(chan error, 1)
	go func() {
		_, _, err := b.Sweep(context.Background(), 100, func(p string) bool {
			if _, _, err := b.Lookup(context.Background(), p); err != nil {
				return false
			}
			b.Put(p, record(1))
			return false
		})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Sweep callback calling Lookup deadlocked")
	}
}

func TestSweepOfOldBindingRemovesNothing(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, old := newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	old.Put("/a", record(1))
	settle(t, old)
	cur, err := s.Bind(context.Background(), fpOf(2))
	if err != nil {
		t.Fatal(err)
	}
	cur.Put("/b", record(2))
	settle(t, cur)
	if _, removed, _ := old.Sweep(context.Background(), 100, func(string) bool { return true }); removed != 0 {
		t.Fatalf("old binding removed %d rows", removed)
	}
	if _, found := mustLookup(t, cur, "/b"); !found {
		t.Fatal("row of the current generation removed by an old binding")
	}
}
