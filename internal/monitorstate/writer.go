package monitorstate

import (
	"context"
	"log/slog"
	"time"
)

func (s *Store) enqueue(o op) {
	if s.closing.Load() {
		s.dropped.Add(1)
		return
	}
	// pmu is held across the send: the writer cannot forget o before its
	// pending entry exists, which would leave a stale entry behind.
	s.pmu.Lock()
	defer s.pmu.Unlock()
	s.seq++
	o.seq = s.seq
	select {
	case s.ops <- o:
		s.pending[o.p] = pendingOp{seq: o.seq, del: o.del, fp: o.b.fp, r: o.r}
	default:
		s.dropped.Add(1)
	}
}

// forgetApplied forgets the pending entries of ops, applied or dropped, unless a
// later operation of the same path replaced them.
func (s *Store) forgetApplied(ops []op) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	for i := range ops {
		if p, ok := s.pending[ops[i].p]; ok && p.seq == ops[i].seq {
			delete(s.pending, ops[i].p)
		}
	}
}

func (s *Store) clearPending() {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	clear(s.pending)
}

// pendingLookup returns the queued operation of path for the bound
// generation; hit is false when there is none. Called with the gate held.
func (s *Store) pendingLookup(path string) (r Record, found, hit bool) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	p, ok := s.pending[path]
	if !ok || !s.bound || p.fp != s.fp {
		return Record{}, false, false
	}
	return p.r, !p.del, true
}

// run is the single writer: it applies the queue in order, by batches of at
// most batchMax operations or every batchInterval.
func (s *Store) run(ctx context.Context) {
	defer close(s.done)
	batch := make([]op, 0, batchMax)
	timer := time.NewTimer(s.batchInterval)
	timer.Stop()
	for {
		select {
		case o := <-s.ops:
			batch = append(batch, o)
		case <-s.stop:
			s.drain(ctx, batch)
			return
		}
		timer.Reset(s.batchInterval)
	fill:
		for len(batch) < batchMax {
			select {
			case o := <-s.ops:
				batch = append(batch, o)
			case <-timer.C:
				break fill
			case <-s.stop:
				timer.Stop()
				s.drain(ctx, batch)
				return
			}
		}
		timer.Stop()
		s.apply(ctx, batch)
		clear(batch)
		batch = batch[:0]
	}
}

// drain applies what is left until the queue is empty or the close deadline
// passes; what remains then is dropped.
func (s *Store) drain(ctx context.Context, batch []op) {
	ctx, cancel := context.WithDeadline(ctx, s.deadline)
	defer cancel()
	for {
	fill:
		for len(batch) < batchMax {
			select {
			case o := <-s.ops:
				batch = append(batch, o)
			default:
				break fill
			}
		}
		if len(batch) == 0 {
			return
		}
		if ctx.Err() != nil {
			s.dropped.Add(int64(len(batch) + len(s.ops)))
			s.forgetApplied(batch)
			return
		}
		s.apply(ctx, batch)
		clear(batch)
		batch = batch[:0]
	}
}

func (s *Store) apply(ctx context.Context, batch []op) {
	if err := s.lock(ctx); err != nil {
		s.dropped.Add(int64(len(batch)))
		s.forgetApplied(batch)
		return
	}
	defer s.unlock()
	// Settled once written or dropped: Lookup, waiting on the gate, then
	// finds the row in the file or treats the file as unknown.
	defer s.forgetApplied(batch)
	if s.usable() != nil {
		return
	}
	// Partition in place, the order of the live operations kept: forgetApplied
	// still needs every operation of batch.
	n := 0
	for i := range batch {
		if s.current(batch[i].b) {
			batch[i], batch[n] = batch[n], batch[i]
			n++
		}
	}
	live := batch[:n]
	if n == 0 {
		return
	}
	err := s.write(ctx, live)
	if isFull(err) {
		s.prune(ctx)
		err = s.write(ctx, live)
	}
	if err == nil {
		return
	}
	if isCorrupt(s.noteError(err)) {
		return
	}
	s.dropped.Add(int64(n))
	slog.Warn("cannot record analyzed files in the monitor state database: they will be analyzed again",
		slog.String("file", s.path), slog.Int("operations", n), slog.String("error", err.Error()))
}

// current is called with the gate held: only the bindings of the bound
// fingerprint may write.
func (s *Store) current(b *Binding) bool { return s.bound && b.fp == s.fp }

func (s *Store) write(ctx context.Context, batch []op) error {
	return s.inTx(ctx, func() error {
		for i := range batch {
			o := &batch[i]
			var err error
			if o.del {
				_, err = s.q.del.ExecContext(ctx, []byte(o.p))
			} else {
				r := o.r
				_, err = s.q.upsert.ExecContext(ctx, []byte(o.p), inoColumn(r.Ino), r.Size, r.ModTime, r.ChangeTime,
					r.Analyzed, r.RetryAt, int64(r.Attempts), int64(r.Resource))
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// prune removes pruneBatch rows in key order from the sweep cursor, in their
// own transaction so that the retried batch can reuse the freed pages; when
// nothing follows the cursor it starts again from the beginning. A table of
// fewer than pruneBatch rows after the cursor is emptied up to its end. It is
// called with the gate held.
func (s *Store) prune(ctx context.Context) {
	if s.pruneFromCursor(ctx) == 0 && s.cursor == nil {
		s.pruneFromCursor(ctx)
	}
}

func (s *Store) pruneFromCursor(ctx context.Context) (removed int64) {
	n, edge, err := s.lastValidKey(ctx, s.cursor, pruneBatch)
	if err != nil {
		slog.Warn("cannot prune the monitor state database", slog.String("file", s.path), slog.String("error", s.noteError(err).Error()))
		return 0
	}
	query, args := sqlAllRows, []any{}
	switch {
	case n < pruneBatch:
		edge = nil
	case edge == nil:
		// Only invalid rows in the window: no key bounds them, and the
		// sweep would delete them anyway. The DELETE has no upper bound and the
		// cursor reset sends the next prune back to the start: harmless, only
		// invalid rows go.
		query, args = sqlBadRows, []any{maxPath}
	}
	err = s.inTx(ctx, func() error {
		var err error
		removed, err = s.deleteRange(ctx, query, args, s.cursor, edge, "<=")
		return err
	})
	if err != nil {
		slog.Warn("cannot prune the monitor state database", slog.String("file", s.path), slog.String("error", s.noteError(err).Error()))
		return 0
	}
	s.cursor = edge
	if removed == 0 {
		return 0
	}
	level := slog.LevelDebug
	if s.pruned.Add(removed) == removed {
		level = slog.LevelWarn
	}
	slog.Log(ctx, level, "the monitor state database reached its cap: records were dropped, those files will be analyzed again",
		slog.String("file", s.path), slog.Int64("records", removed))
	return removed
}
