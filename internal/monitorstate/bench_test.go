package monitorstate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const benchRows = 1_000_000

func benchPath(i int) string {
	return "/data/share/dir" + strconv.Itoa(i/1000) + "/file" + strconv.Itoa(i) + ".bin"
}

func seedMillion(tb testing.TB, path string) {
	tb.Helper()
	s := newStore(tb, path)
	if _, err := s.Bind(context.Background(), fpOf(1)); err != nil {
		tb.Fatal(err)
	}
	mustClose(tb, s)
	rawExec(tb, path, fmt.Sprintf(
		`WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM c WHERE i < %d)
		 INSERT INTO done SELECT CAST('/data/share/dir' || (i / 1000) || '/file' || i || '.bin' AS BLOB),
		 i + 1, i * 3, i * 1000, i * 1000 + 7, 1700000000 + i, 0, i %% 7, i %% 3 FROM c`, benchRows-1))
}

func BenchmarkLookupHit(b *testing.B) {
	path := filepath.Join(tempDir(b), "state.db")
	seedMillion(b, path)
	s, bd := newBound(b, path, fpOf(1))
	defer mustClose(b, s)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		n := (i * 7919) % benchRows
		r, found, err := bd.Lookup(ctx, benchPath(n))
		if err != nil || !found || r.Ino != uint64(n)+1 {
			b.Fatalf("Lookup(%d) = %+v %v %v", n, r, found, err)
		}
	}
}

func BenchmarkLookupMiss(b *testing.B) {
	path := filepath.Join(tempDir(b), "state.db")
	seedMillion(b, path)
	s, bd := newBound(b, path, fpOf(1))
	defer mustClose(b, s)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		if _, found, err := bd.Lookup(ctx, benchPath(i%benchRows)+".missing"); err != nil || found {
			b.Fatalf("Lookup = %v %v", found, err)
		}
	}
}

func BenchmarkPutBatch(b *testing.B) {
	path := filepath.Join(tempDir(b), "state.db")
	s, bd := newBound(b, path, fpOf(1), func(tu *tuning) { tu.batchInterval = defaultTuning.batchInterval })
	paths := make([]string, 1<<16)
	for i := range paths {
		paths[i] = benchPath(i)
	}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		for len(s.ops) > writeQueue*3/4 {
			time.Sleep(50 * time.Microsecond)
		}
		bd.Put(paths[i%len(paths)], record(i))
	}
	mustClose(b, s)
	b.StopTimer()
	b.ReportMetric(float64(s.Stats().Dropped), "dropped")
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "puts/s")
}

func BenchmarkPutNonBlocking(b *testing.B) {
	path := filepath.Join(tempDir(b), "state.db")
	s, bd := newBound(b, path, fpOf(1))
	defer mustClose(b, s)
	r := record(1)
	b.ReportAllocs()
	for b.Loop() {
		bd.Put("/data/share/dir1/file.bin", r)
	}
}

func statusKiB(tb testing.TB, key string) int64 {
	tb.Helper()
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		tb.Skip("no /proc/self/status")
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, key+":"); ok {
			var kib int64
			if _, err := fmt.Sscanf(strings.TrimSpace(rest), "%d kB", &kib); err != nil {
				tb.Fatal(err)
			}
			return kib
		}
	}
	tb.Skip("no " + key)
	return 0
}

func memSnapshot(tb testing.TB) string {
	tb.Helper()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return fmt.Sprintf("RSS %d MiB (anon %d, file %d), Go HeapSys %d MiB, HeapInuse %d MiB",
		statusKiB(tb, "VmRSS")>>10, statusKiB(tb, "RssAnon")>>10, statusKiB(tb, "RssFile")>>10, ms.HeapSys>>20, ms.HeapInuse>>20)
}

// TestMeasureRSS records the resident memory of a process holding a store of
// one million rows; run it with MONITORSTATE_PERF=1.
func TestMeasureRSS(t *testing.T) {
	if os.Getenv("MONITORSTATE_PERF") == "" {
		t.Skip("set MONITORSTATE_PERF=1")
	}
	path := filepath.Join(tempDir(t), "state.db")
	seedMillion(t, path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("db file %d MiB, cache %d KiB", info.Size()>>20, cacheKiB)
	t.Logf("before open:            %s", memSnapshot(t))
	s, bd := newBound(t, path, fpOf(1))
	ctx := t.Context()
	for i := range 300_000 {
		n := (i * 7919) % benchRows
		if _, found, err := bd.Lookup(ctx, benchPath(n)); err != nil || !found {
			t.Fatalf("Lookup(%d) = %v %v", n, found, err)
		}
	}
	t.Logf("after 300k lookups:     %s", memSnapshot(t))
	for i := range 200_000 {
		waitRoom(s)
		bd.Put(benchPath(benchRows+i), record(i))
	}
	t.Logf("after 200k puts:        %s", memSnapshot(t))
	mustClose(t, s)
	t.Logf("after Close:            %s", memSnapshot(t))
}
