package monitorstate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFullQueueDropsWithoutBlocking(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, b := newBound(t, path, fpOf(1))
	release := holdGate(t, s)

	const n = 20_000
	var slowest time.Duration
	start := time.Now()
	for i := range n {
		t0 := time.Now()
		b.Put(fmt.Sprintf("/full/%d", i), record(i))
		if d := time.Since(t0); d > slowest {
			slowest = d
		}
	}
	if total := time.Since(start); total > 2*time.Second {
		t.Fatalf("%d Puts took %v with the writer blocked", n, total)
	}
	if slowest > 50*time.Millisecond {
		t.Fatalf("a Put took %v", slowest)
	}
	dropped := s.Stats().Dropped
	if dropped == 0 || dropped >= n {
		t.Fatalf("Dropped = %d of %d", dropped, n)
	}
	t0 := time.Now()
	b.Delete("/full/1")
	if time.Since(t0) > 50*time.Millisecond {
		t.Fatal("Delete blocked on a full queue")
	}

	release()
	mustClose(t, s)
	stored := rawCount(t, path, "SELECT count(*) FROM done")
	if total := stored + s.Stats().Dropped; total < n-1 || total > n+1 {
		t.Fatalf("stored %d + dropped %d = %d, want %d (every Put is stored or counted)", stored, s.Stats().Dropped, total, n)
	}
}

func TestCapPrunesAndStaysBelowCap(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, b := newBound(t, path, fpOf(1))
	long := strings.Repeat("p", maxPath-24)
	const n = 9000
	for i := range n {
		waitRoom(s)
		b.Put(fmt.Sprintf("/%s/%08d", long, i), record(i))
		if i%500 == 0 {
			if _, _, err := b.Lookup(context.Background(), "/"+long+"/00000001"); err != nil {
				t.Fatalf("Lookup during pruning: %v", err)
			}
		}
	}
	mustClose(t, s)
	st := s.Stats()
	if st.Failed {
		t.Fatal("pruning marked the database failed")
	}
	if st.Pruned == 0 {
		t.Fatalf("no pruning: 9000 x 4 KiB paths exceed the %d cap", MinMaxBytes)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > MinMaxBytes {
		t.Fatalf("file is %d bytes, cap %d", info.Size(), MinMaxBytes)
	}
	left := rawCount(t, path, "SELECT count(*) FROM done")
	if left == 0 || left+st.Pruned+st.Dropped < n-1 {
		t.Fatalf("left %d, pruned %d, dropped %d for %d puts", left, st.Pruned, st.Dropped, n)
	}
	if wal, err := os.Stat(path + "-wal"); err == nil && wal.Size() > walLimit {
		t.Fatalf("-wal is %d bytes, limit %d", wal.Size(), walLimit)
	}
	s2, b2 := newBound(t, path, fpOf(1))
	defer mustClose(t, s2)
	b2.Put("/after-prune", record(1))
	settle(t, b2)
	if _, found := mustLookup(t, b2, "/after-prune"); !found {
		t.Fatal("the pruned database does not accept writes")
	}
}

func TestRecordsAfterRepeatedPruningAreNeverWrong(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, b := newBound(t, path, fpOf(1))
	pad := strings.Repeat("q", 2000)
	for round := range 3 {
		for i := range 4000 {
			waitRoom(s)
			b.Put(fmt.Sprintf("/%s/%d/%06d", pad, round, i), record(i))
		}
	}
	mustClose(t, s)
	if s.Stats().Pruned == 0 {
		t.Fatal("no pruning")
	}
	if info, err := os.Stat(path); err != nil || info.Size() > MinMaxBytes {
		t.Fatalf("size over the cap: %v %v", info, err)
	}
	s2 := newStore(t, path)
	b2, err := s2.Bind(context.Background(), fpOf(1))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4000; i += 97 {
		for round := range 3 {
			p := fmt.Sprintf("/%s/%d/%06d", pad, round, i)
			if got, found, err := b2.Lookup(context.Background(), p); err != nil || (found && got != record(i)) {
				t.Fatalf("Lookup: %+v %v %v", got, found, err)
			}
		}
	}
}

func TestWriteBurstKeepsEveryAcceptedRecord(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s, b := newBound(t, path, fpOf(1))
	const n = 5000
	for i := range n {
		waitRoom(s)
		b.Put(fmt.Sprintf("/burst/%05d", i), record(i))
	}
	mustClose(t, s)
	if st := s.Stats(); st.Dropped != 0 || st.Pruned != 0 {
		t.Fatalf("Stats = %+v", st)
	}
	if got := rawCount(t, path, "SELECT count(*) FROM done"); got != n {
		t.Fatalf("%d rows, want %d", got, n)
	}
}

func TestPruneWithInvalidRowAtTheEdgeStaysBounded(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	seed, _ := newBound(t, path, fpOf(1))
	mustClose(t, seed)
	const rows = pruneBatch + 700
	rawExec(t, path, fmt.Sprintf(
		`WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM c WHERE i < %d)
		 INSERT INTO done SELECT CAST(printf('/k%%06d', i) || CASE WHEN i = %d THEN '%s' ELSE '%s' END AS BLOB), 1, 1, 1, 1, 1, 0, 0, 0 FROM c`,
		rows-1, pruneBatch-1, strings.Repeat("y", maxPath+200), strings.Repeat("x", 4000)))
	if info, err := os.Stat(path); err != nil || info.Size() <= MinMaxBytes {
		t.Fatalf("the seeded file must exceed the cap to force a prune: %v %v", info, err)
	}

	s, b := newBound(t, path, fpOf(1))
	for i := range 30 {
		b.Put(fmt.Sprintf("/zz/%03d/%s", i, strings.Repeat("z", 4000)), record(i))
	}
	mustClose(t, s)
	st := s.Stats()
	if st.Pruned == 0 {
		t.Fatal("the cap was not reached: no prune to check")
	}
	if st.Pruned > pruneBatch {
		t.Fatalf("one prune removed %d rows, bound is %d", st.Pruned, pruneBatch)
	}
	if left := rawCount(t, path, "SELECT count(*) FROM done"); left < 500 {
		t.Fatalf("%d rows left of %d", left, rows)
	}
}
