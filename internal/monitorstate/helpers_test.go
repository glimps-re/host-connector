package monitorstate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var sentinelSeq atomic.Int64

func holdGate(tb testing.TB, s *Store) (release func()) {
	tb.Helper()
	if err := s.lock(context.Background()); err != nil {
		tb.Fatal(err)
	}
	var once sync.Once
	release = func() { once.Do(s.unlock) }
	tb.Cleanup(release)
	return release
}

func fpOf(b byte) [32]byte { return [32]byte{b} }

func fastTuning() tuning {
	tu := defaultTuning
	tu.batchInterval = 5 * time.Millisecond
	return tu
}

func newStore(tb testing.TB, path string, mods ...func(*tuning)) *Store {
	tb.Helper()
	tu := fastTuning()
	for _, m := range mods {
		m(&tu)
	}
	s, err := openTuned(context.Background(), Options{Path: path, MaxBytes: MinMaxBytes}, tu)
	if err != nil {
		tb.Fatalf("Open(%s): %v", path, err)
	}
	tb.Cleanup(func() {
		if err := s.Close(); err != nil {
			tb.Logf("Close at cleanup: %v", err)
		}
	})
	return s
}

func newBound(tb testing.TB, path string, fp [32]byte, mods ...func(*tuning)) (*Store, *Binding) {
	tb.Helper()
	s := newStore(tb, path, mods...)
	b, err := s.Bind(context.Background(), fp)
	if err != nil {
		tb.Fatalf("Bind: %v", err)
	}
	return s, b
}

func mustClose(tb testing.TB, s *Store) {
	tb.Helper()
	if err := s.Close(); err != nil {
		tb.Fatalf("Close: %v", err)
	}
}

func eventually(tb testing.TB, what string, cond func() bool) {
	tb.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			tb.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// settle returns once every write queued before the call is applied: the
// writer is FIFO, so a sentinel written last is visible only after them. A
// full queue drops the sentinel: it is written again until accepted.
func settle(tb testing.TB, b *Binding) {
	tb.Helper()
	p := fmt.Sprintf("/__settle__/%d", sentinelSeq.Add(1))
	stored := func() bool {
		_, found, err := b.Lookup(context.Background(), p)
		return err == nil && found
	}
	eventually(tb, "the sentinel to be queued", func() bool {
		b.Put(p, Record{ChangeTime: 1})
		return isPending(b.s, p) || stored()
	})
	// Lookup sees a queued Put: wait for the writer to apply it.
	eventually(tb, "queued writes to be applied", func() bool { return !isPending(b.s, p) })
	if !stored() {
		tb.Fatalf("settle: sentinel %s not written", p)
	}
}

func isPending(s *Store, path string) bool {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	_, ok := s.pending[path]
	return ok
}

func pendingLen(s *Store) int {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	return len(s.pending)
}

func waitRoom(s *Store) {
	for len(s.ops) > writeQueue/2 {
		time.Sleep(time.Millisecond)
	}
}

func record(i int) Record {
	if i < 0 || i > math.MaxInt32 {
		panic("record: index out of range")
	}
	return Record{
		Ino: uint64(i) + 1, Size: int64(i) * 3, ModTime: int64(i) * 1000, ChangeTime: int64(i)*1000 + 7,
		Analyzed: 1_700_000_000 + int64(i), RetryAt: int64(i % 2), Attempts: uint8(i % 7), Resource: uint8(i % 3),
	}
}

func readFile(tb testing.TB, path string) []byte {
	tb.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		tb.Fatal(err)
	}
	return data
}

func writeBytes(tb testing.TB, path string, data []byte, mode os.FileMode) {
	tb.Helper()
	if err := os.WriteFile(filepath.Clean(path), data, mode); err != nil {
		tb.Fatal(err)
	}
}

func mustLookup(tb testing.TB, b *Binding, path string) (Record, bool) {
	tb.Helper()
	r, found, err := b.Lookup(context.Background(), path)
	if err != nil {
		tb.Fatalf("Lookup(%q): %v", path, err)
	}
	return r, found
}

func rawDB(tb testing.TB, path string) *sql.DB {
	tb.Helper()
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		tb.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	return db
}

// rawExec edits a closed database file directly, leaving it a single file
// of mode 0600 in rollback-journal mode.
func rawExec(tb testing.TB, path string, stmts ...string) {
	tb.Helper()
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			tb.Fatal(err)
		}
	}
	db := rawDB(tb, path)
	ctx := context.Background()
	all := append([]string{"PRAGMA journal_mode = DELETE"}, stmts...)
	for _, q := range all {
		if _, err := db.ExecContext(ctx, q); err != nil {
			tb.Fatalf("%s: %v", q, err)
		}
	}
	if err := db.Close(); err != nil {
		tb.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		tb.Fatal(err)
	}
}

func rawCount(tb testing.TB, path, query string) int64 {
	tb.Helper()
	db := rawDB(tb, path)
	var n int64
	if err := db.QueryRowContext(context.Background(), query).Scan(&n); err != nil {
		tb.Fatalf("%s: %v", query, err)
	}
	if err := db.Close(); err != nil {
		tb.Fatal(err)
	}
	return n
}

func seedDB(tb testing.TB, path string, n int) {
	tb.Helper()
	s, b := newBound(tb, path, fpOf(1))
	for i := range n {
		waitRoom(s)
		b.Put(fmt.Sprintf("/seed/%06d", i), record(i))
	}
	mustClose(tb, s)
}

func snapshotDir(tb testing.TB, dir string) map[string][32]byte {
	tb.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		tb.Fatal(err)
	}
	out := make(map[string][32]byte, len(entries))
	for _, e := range entries {
		var sum [32]byte
		if e.Type().IsRegular() {
			sum = sha256.Sum256(readFile(tb, filepath.Join(dir, e.Name())))
		}
		out[e.Name()] = sum
	}
	return out
}

func assertSnapshot(tb testing.TB, dir string, before map[string][32]byte) {
	tb.Helper()
	after := snapshotDir(tb, dir)
	if len(after) != len(before) {
		tb.Fatalf("directory content changed: before %d entries, after %d (%v)", len(before), len(after), after)
	}
	for name, sum := range before {
		if got, ok := after[name]; !ok || got != sum {
			tb.Fatalf("%s was modified or removed", name)
		}
	}
}

func openErr(path string) (*Store, error) {
	return Open(context.Background(), Options{Path: path, MaxBytes: MinMaxBytes})
}

func closeIfOpen(tb testing.TB, s *Store) {
	tb.Helper()
	if s != nil {
		mustClose(tb, s)
	}
}

func tempDir(tb testing.TB) string {
	tb.Helper()
	dir := tb.TempDir()
	private := os.FileMode(0o700)
	if err := os.Chmod(dir, private); err != nil {
		tb.Fatal(err)
	}
	return dir
}
