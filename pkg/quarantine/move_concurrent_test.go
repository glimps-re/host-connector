package quarantine

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestPublishResolvingConflicts_concurrentSameDestinationLosesNothing(t *testing.T) {
	dstDir := t.TempDir()
	dir := openTestRoot(t, dstDir)
	const n = 24
	for i := range n {
		if err := os.WriteFile(filepath.Join(dstDir, fmt.Sprintf("tmp-%d", i)), []byte(fmt.Sprintf("content-%d", i)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	created := make([]fs.FileInfo, n)
	for i := range n {
		created[i] = createdOf(t, filepath.Join(dstDir, fmt.Sprintf("tmp-%d", i)))
	}
	fixed := func() time.Time { return time.Date(2026, 11, 19, 20, 0, 0, 0, time.UTC) }
	var wg sync.WaitGroup
	results := make(chan string, n)
	for i := range n {
		wg.Go(func() {
			tmp := fmt.Sprintf("tmp-%d", i)
			got, err := PublishResolvingConflicts(dir, tmp, created[i], "same.bin", fixed, 4*n)
			if err != nil {
				t.Errorf("publication %d error = %v", i, err)
				return
			}
			results <- got
		})
	}
	wg.Wait()
	close(results)
	names := map[string]bool{}
	contents := map[string]bool{}
	for got := range results {
		if names[got] {
			t.Errorf("two publications ended at %q", got)
		}
		names[got] = true
		b, err := os.ReadFile(filepath.Clean(filepath.Join(dstDir, got)))
		if err != nil {
			t.Fatal(err)
		}
		contents[string(b)] = true
	}
	if len(contents) != n {
		t.Errorf("%d distinct contents survived, want %d: a concurrent publication overwrote another", len(contents), n)
	}
	if !names["same.bin"] {
		t.Error("one publication must keep the original name")
	}
}
