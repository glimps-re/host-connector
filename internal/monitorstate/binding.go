package monitorstate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
)

// Lookup returns the record of path. An error (including Stats.Failed) means
// the caller must treat the file as unknown. A Put or Delete of the bound
// generation still queued is seen before it reaches the file.
func (b *Binding) Lookup(ctx context.Context, path string) (r Record, found bool, err error) {
	if !storable(path) {
		return Record{}, false, nil
	}
	s := b.s
	if err := s.lock(ctx); err != nil {
		return Record{}, false, err
	}
	defer s.unlock()
	if err := s.usable(); err != nil {
		return Record{}, false, err
	}
	if r, found, hit := s.pendingLookup(path); hit {
		return r, found, nil
	}
	var ino, attempts, resource int64
	err = s.q.lookup.QueryRowContext(ctx, []byte(path)).Scan(
		&ino, &r.Size, &r.ModTime, &r.ChangeTime, &r.Analyzed, &r.RetryAt, &attempts, &resource)
	if errors.Is(err, sql.ErrNoRows) {
		return Record{}, false, nil
	}
	if err != nil {
		return Record{}, false, fmt.Errorf("cannot read the monitor state database: %w", s.noteError(err))
	}
	if attempts < 0 || attempts > math.MaxUint8 || resource < 0 || resource > math.MaxUint8 {
		return Record{}, false, fmt.Errorf("%w for %q", errBadRecord, path)
	}
	r.Ino = inoFromColumn(ino)
	r.Attempts = uint8(attempts)
	r.Resource = uint8(resource)
	if !r.valid() {
		return Record{}, false, fmt.Errorf("%w for %q", errBadRecord, path)
	}
	return r, true, nil
}

// valid tells whether r may be stored and trusted: without a ctime the
// identity could be forged (§ 2.2).
func (r Record) valid() bool {
	return r.ChangeTime != 0 && r.Size >= 0 && r.Analyzed >= 0 && r.RetryAt >= 0
}

// Put and Delete queue a write and never block: when the queue is full the
// operation is dropped and counted. Operations are applied in order.
// An invalid record (ChangeTime 0, negative Size, Analyzed or RetryAt) or path
// (empty, longer than maxPath) is ignored and not counted. A Put racing with
// Close may be neither written nor counted, so Dropped may undercount then.
func (b *Binding) Put(path string, r Record) {
	if !Storable(path, r) {
		return
	}
	b.s.enqueue(op{b: b, p: path, r: r})
}

// Delete queues the removal of the record of path; see Put.
func (b *Binding) Delete(path string) {
	if !storable(path) {
		return
	}
	b.s.enqueue(op{b: b, del: true, p: path})
}

// Storable reports whether Put accepts the record r of path.
func Storable(path string, r Record) bool { return storable(path) && r.valid() }

func storable(path string) bool { return path != "" && len(path) <= maxPath }

// Sweep reads at most budget paths after the previous sweep and removes those
// that are longer than maxPath or for which gone reports true. gone is called
// without any lock of the store held.
func (b *Binding) Sweep(ctx context.Context, budget int, gone func(path string) bool) (checked, removed int, err error) {
	for checked < budget {
		n, keys, bad, end, err := b.s.sweepRead(ctx, min(sweepChunk, budget-checked))
		checked += n
		removed += bad
		if err != nil {
			return checked, removed, err
		}
		var dead [][]byte
		for _, k := range keys {
			if gone(string(k)) {
				dead = append(dead, k)
			}
		}
		if len(dead) > 0 {
			n, err := b.s.sweepDelete(ctx, b, dead)
			removed += n
			if err != nil {
				return checked, removed, err
			}
		}
		if end {
			break
		}
	}
	return checked, removed, nil
}

// sweepRead reads the next keys from the cursor and moves it. Invalid rows
// (not a blob, longer than maxPath) cannot be addressed by their key without
// loading it: they are deleted by range, between the valid keys around them.
func (s *Store) sweepRead(ctx context.Context, limit int) (n int, keys [][]byte, bad int, end bool, err error) {
	if err := s.lock(ctx); err != nil {
		return 0, nil, 0, false, err
	}
	defer s.unlock()
	if err := s.usable(); err != nil {
		return 0, nil, 0, false, err
	}
	rows, err := s.keysAfter(ctx, s.cursor, limit)
	if err != nil {
		return 0, nil, 0, false, fmt.Errorf("cannot sweep the monitor state database: %w", s.noteError(err))
	}
	lo, pending := s.cursor, false
	keys = rows[:0]
	for _, k := range rows {
		if k == nil {
			pending = true
			continue
		}
		if pending {
			d, err := s.deleteBadInTx(ctx, lo, k)
			bad += d
			if err != nil {
				return len(rows), keys, bad, false, err
			}
			pending = false
		}
		keys = append(keys, k)
		lo = k
	}
	if pending {
		d, err := s.deleteBadInTx(ctx, lo, nil)
		bad += d
		if err != nil {
			return len(rows), keys, bad, false, err
		}
	}
	end = len(rows) < limit
	if end {
		s.cursor = nil
	} else {
		s.cursor = lo
	}
	return len(rows), keys, bad, end, nil
}

func (s *Store) deleteBadInTx(ctx context.Context, lo, hi []byte) (int, error) {
	var n int64
	err := s.inTx(ctx, func() error {
		var err error
		n, err = s.deleteBad(ctx, lo, hi)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("cannot sweep the monitor state database: %w", s.noteError(err))
	}
	return int(n), nil
}

// sweepDelete removes the gone keys. A key written again since it was read
// is removed too: that costs one analysis, never a skipped file.
func (s *Store) sweepDelete(ctx context.Context, b *Binding, keys [][]byte) (int, error) {
	if err := s.lock(ctx); err != nil {
		return 0, err
	}
	defer s.unlock()
	if err := s.usable(); err != nil {
		return 0, err
	}
	if !s.current(b) {
		return 0, nil
	}
	removed := 0
	err := s.inTx(ctx, func() error {
		for _, k := range keys {
			res, err := s.q.del.ExecContext(ctx, k)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			removed += int(n)
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("cannot sweep the monitor state database: %w", s.noteError(err))
	}
	return removed, nil
}

// The ino column is a signed INTEGER: an inode above 2^63 keeps its bit
// pattern, stored as a negative value.
func inoColumn(ino uint64) int64 { return int64(ino>>1)<<1 | int64(ino&1) }

func inoFromColumn(v int64) uint64 { return uint64(v>>1&math.MaxInt64)<<1 | uint64(v&1) }
