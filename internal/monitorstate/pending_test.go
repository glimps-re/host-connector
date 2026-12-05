package monitorstate

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// slowBatches keeps the writer waiting for more operations: what is queued
// stays pending until Close.
func slowBatches(tu *tuning) { tu.batchInterval = time.Hour }

func TestLookupSeesQueuedWrites(t *testing.T) {
	t.Run("put", func(t *testing.T) {
		path := filepath.Join(tempDir(t), "state.db")
		s, b := newBound(t, path, fpOf(1), slowBatches)
		b.Put("/in/a", record(1))
		r, found, err := b.Lookup(context.Background(), "/in/a")
		if err != nil || !found || r != record(1) {
			t.Fatalf("Lookup = %+v, %t, %v; want the queued record", r, found, err)
		}
		mustClose(t, s)
		_, b2 := newBound(t, path, fpOf(1))
		if r, found := mustLookup(t, b2, "/in/a"); !found || r != record(1) {
			t.Errorf("after Close: %+v, %t; want the record written", r, found)
		}
	})
	t.Run("delete after put", func(t *testing.T) {
		_, b := newBound(t, filepath.Join(tempDir(t), "state.db"), fpOf(1))
		b.Put("/in/a", record(1))
		settle(t, b)
		s := b.s
		release := holdGate(t, s)
		b.Delete("/in/a")
		release()
		if _, found := mustLookup(t, b, "/in/a"); found {
			t.Error("a queued Delete must hide the row")
		}
	})
	t.Run("latest of several", func(t *testing.T) {
		_, b := newBound(t, filepath.Join(tempDir(t), "state.db"), fpOf(1), slowBatches)
		b.Put("/in/a", record(1))
		b.Delete("/in/a")
		b.Put("/in/a", record(2))
		if r, found := mustLookup(t, b, "/in/a"); !found || r != record(2) {
			t.Errorf("Lookup = %+v, %t; want the last Put", r, found)
		}
	})
}

func TestPendingOfAnotherGenerationIsNotSeen(t *testing.T) {
	s, old := newBound(t, filepath.Join(tempDir(t), "state.db"), fpOf(1), slowBatches)
	old.Put("/in/a", record(1))
	cur, err := s.Bind(context.Background(), fpOf(2))
	if err != nil {
		t.Fatal(err)
	}
	if n := pendingLen(s); n != 0 {
		t.Errorf("%d pending after a generation change, want 0", n)
	}
	old.Put("/in/b", record(2))
	for _, p := range []string{"/in/a", "/in/b"} {
		if _, found := mustLookup(t, cur, p); found {
			t.Errorf("%s: a Put of the previous generation is seen", p)
		}
	}
	t.Run("same fingerprint keeps them", func(t *testing.T) {
		cur.Put("/in/c", record(3))
		again, err := s.Bind(context.Background(), fpOf(2))
		if err != nil {
			t.Fatal(err)
		}
		if _, found := mustLookup(t, again, "/in/c"); !found {
			t.Error("a Bind of the same fingerprint lost a queued Put")
		}
	})
}

func TestPendingIsBoundedWhenTheQueueIsFull(t *testing.T) {
	s, b := newBound(t, filepath.Join(tempDir(t), "state.db"), fpOf(1))
	release := holdGate(t, s)
	const n = 3 * (writeQueue + batchMax)
	for i := range n {
		b.Put(fmt.Sprintf("/in/%06d", i), record(i))
		if got := pendingLen(s); got > writeQueue+batchMax {
			t.Fatalf("%d pending after %d Put, want at most %d", got, i+1, writeQueue+batchMax)
		}
	}
	if s.Stats().Dropped == 0 {
		t.Fatal("setup: the queue must overflow")
	}
	release()
	eventually(t, "the pending writes to be applied", func() bool { return pendingLen(s) == 0 })
}

func TestForgetAppliedKeepsALaterOperation(t *testing.T) {
	s, b := newBound(t, filepath.Join(tempDir(t), "state.db"), fpOf(1), slowBatches)
	b.Put("/in/a", record(1))
	first := op{b: b, p: "/in/a", seq: s.seq}
	b.Put("/in/a", record(2))
	s.forgetApplied([]op{first})
	if r, found := mustLookup(t, b, "/in/a"); !found || r != record(2) {
		t.Fatalf("Lookup = %+v, %t; the later Put must stay pending", r, found)
	}
	s.forgetApplied([]op{{b: b, p: "/in/a", seq: s.seq}})
	if pendingLen(s) != 0 {
		t.Error("the matching operation must be forgotten")
	}
}

func TestCloseAndFailureClearPending(t *testing.T) {
	t.Run("close", func(t *testing.T) {
		s, b := newBound(t, filepath.Join(tempDir(t), "state.db"), fpOf(1), slowBatches)
		b.Put("/in/a", record(1))
		mustClose(t, s)
		if n := pendingLen(s); n != 0 {
			t.Errorf("%d pending after Close", n)
		}
	})
	t.Run("failure", func(t *testing.T) {
		corrupt := corruptionError(t)
		s, b := newBound(t, filepath.Join(tempDir(t), "state.db"), fpOf(1), slowBatches)
		b.Put("/in/a", record(1))
		if err := s.noteError(corrupt); !errors.Is(err, corrupt) {
			t.Fatalf("noteError = %v", err)
		}
		if n := pendingLen(s); n != 0 {
			t.Errorf("%d pending after the store failed", n)
		}
		if _, _, err := b.Lookup(context.Background(), "/in/a"); err == nil {
			t.Error("Lookup on a failed store must fail")
		}
	})
}

// corruptionError is the error SQLite returns reading a damaged page.
func corruptionError(t *testing.T) error {
	t.Helper()
	path := filepath.Join(tempDir(t), "damaged.db")
	seedDB(t, path, 2000)
	data := readFile(t, path)
	for i := 2 * 4096; i < len(data); i++ {
		data[i] = 0xA5
	}
	writeBytes(t, path, data, 0o600)
	s, b := newBound(t, path, fpOf(1))
	if s.Recovered() != "" {
		t.Skip("damage detected at Open: no runtime corruption error")
	}
	_, _, err := b.Lookup(context.Background(), "/seed/000100")
	if !isCorrupt(err) {
		t.Fatalf("Lookup in a damaged page = %v, want a corruption error", err)
	}
	return err
}

// Concurrent Put, Delete, Lookup and batch writes: once the queue is applied,
// Lookup returns the last operation of each path, whatever was pending when.
func TestPendingConcurrentUse(t *testing.T) {
	s, b := newBound(t, filepath.Join(tempDir(t), "state.db"), fpOf(1))
	const writers, paths, rounds = 4, 64, 200
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 2 {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				if _, _, err := b.Lookup(context.Background(), fmt.Sprintf("/in/w%d/%03d", i%writers, i%paths)); err != nil {
					t.Error(err)
					return
				}
				if n := pendingLen(s); n > writeQueue+batchMax {
					t.Errorf("%d pending", n)
					return
				}
			}
		})
	}
	var writersWG sync.WaitGroup
	for w := range writers {
		writersWG.Go(func() {
			for r := range rounds {
				for p := range paths {
					path := fmt.Sprintf("/in/w%d/%03d", w, p)
					if (r+p)%3 == 0 {
						b.Delete(path)
					} else {
						b.Put(path, record(r*paths+p))
					}
				}
				waitRoom(s)
			}
		})
	}
	writersWG.Wait()
	close(stop)
	wg.Wait()
	settle(t, b)
	if s.Stats().Dropped != 0 {
		t.Skipf("%d writes dropped: the final state cannot be checked", s.Stats().Dropped)
	}
	last := rounds - 1
	for w := range writers {
		for p := range paths {
			path := fmt.Sprintf("/in/w%d/%03d", w, p)
			r, found := mustLookup(t, b, path)
			wantFound := (last+p)%3 != 0
			if found != wantFound || found && r != record(last*paths+p) {
				t.Errorf("%s = %+v, %t; want found %t", path, r, found, wantFound)
			}
		}
	}
}
