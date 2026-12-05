// Package monitorstate keeps, in a SQLite file, the files the monitor already
// processed, so that they are recognised after an eviction or a restart.
// Losing a record only costs an analysis: writes may be dropped, a read error
// means "unknown".
package monitorstate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// Record is what the store keeps of a processed file. ModTime and ChangeTime
// are Unix nanoseconds, Analyzed and RetryAt Unix seconds.
type Record struct {
	Ino        uint64
	Size       int64
	ModTime    int64
	ChangeTime int64 // never 0 in a stored record
	Analyzed   int64 // when the outcome came
	RetryAt    int64 // 0: final outcome
	Attempts   uint8
	Resource   uint8
}

// Options of Open. Path is absolute and clean; its location (outside the
// monitored paths, the move destination and the quarantine directory) is
// checked by the caller, the file and its folders by Open.
type Options struct {
	Path     string
	MaxBytes int64 // cap of the database file, at least MinMaxBytes
}

// MinMaxBytes is the smallest cap Open accepts.
const MinMaxBytes = 16 << 20

// Errors returned by Open. The file is left untouched for each of them.
var (
	ErrForeign = errors.New("the file is not a monitor state database")
	ErrNewer   = errors.New("the monitor state database was written by a newer version")
	ErrLocked  = errors.New("the monitor state database is used by another process")
	ErrUnsafe  = errors.New("the monitor state database is not private to the connector user")
)

// Stats are cumulative counters since Open.
type Stats struct {
	Dropped int64 // writes lost: queue full, write error, close timeout
	Pruned  int64 // records removed because the cap was reached
	Failed  bool  // the database is corrupt: every lookup misses until reopened
}

// MaxPath is the longest path the store keeps: a longer one is not written.
const MaxPath = maxPath

const (
	writeQueue    = 1024
	batchMax      = 1024
	batchInterval = time.Second
	closeTimeout  = 10 * time.Second
	pruneBatch    = 4096
	maxPath       = 4096
	cacheKiB      = 4096
	walLimit      = 64 << 20
	applicationID = 0x474D484D
	schemaVersion = 1

	sweepChunk = 256
	openBusyMS = 2000
	closeGrace = time.Second

	fingerprintKey = "fingerprint"
)

var (
	errClosed    = errors.New("the monitor state database is closed")
	errFailed    = errors.New("the monitor state database is corrupt")
	errBadRecord = errors.New("invalid record in the monitor state database")
)

// Store is an open database. Its methods are safe for concurrent use.
type Store struct {
	path      string
	recovered string

	db   *sql.DB
	conn *sql.Conn
	q    statements

	// gate serialises every use of conn; the fields below it are guarded by it.
	gate  chan struct{}
	fp    [32]byte
	bound bool
	// cursor is where the next sweep and the next prune start: both walk
	// the table in key order from the same point.
	cursor []byte
	closed bool

	ops      chan op
	stop     chan struct{}
	done     chan struct{}
	deadline time.Time
	cancel   context.CancelFunc

	dropped atomic.Int64
	pruned  atomic.Int64
	failed  atomic.Bool
	closing atomic.Bool

	closeOnce sync.Once
	closeErr  error

	// pending holds the operations sent to the writer and not applied yet,
	// latest per path, so that Lookup sees a record before it reaches the file:
	// the table evicts a done entry as soon as its Put is queued. An entry is
	// added only with a successful send and removed by the writer once its
	// operation is applied or dropped: it never holds more than writeQueue +
	// batchMax paths. pmu is taken after the gate, never the other way round.
	pmu     sync.Mutex
	pending map[string]pendingOp
	seq     uint64

	tuning
}

// pendingOp is the last operation queued for a path.
type pendingOp struct {
	seq uint64
	del bool
	fp  [32]byte
	r   Record
}

// tuning holds what tests shorten; Open uses defaultTuning.
type tuning struct {
	batchInterval time.Duration
	closeTimeout  time.Duration
}

var defaultTuning = tuning{batchInterval: batchInterval, closeTimeout: closeTimeout}

// Binding is the view of one monitor. Its methods are safe for concurrent use.
type Binding struct {
	s  *Store
	fp [32]byte
}

type op struct {
	b   *Binding
	del bool
	p   string
	r   Record
	seq uint64
}

// Recovered returns the name given to a corrupt database renamed by Open, or
// "" when none was.
func (s *Store) Recovered() string { return s.recovered }

// Stats returns the counters since Open.
func (s *Store) Stats() Stats {
	return Stats{Dropped: s.dropped.Load(), Pruned: s.pruned.Load(), Failed: s.failed.Load()}
}

// Stats returns the counters of the store of b.
func (b *Binding) Stats() Stats { return b.s.Stats() }

func (s *Store) lock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case s.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Store) unlock() { <-s.gate }

// usable is called with the gate held.
func (s *Store) usable() error {
	if s.closed {
		return errClosed
	}
	if s.failed.Load() {
		return errFailed
	}
	return nil
}

// noteError marks the store failed when err reports a corrupt database. It
// returns err unchanged.
func (s *Store) noteError(err error) error {
	if err != nil && isCorrupt(err) && s.failed.CompareAndSwap(false, true) {
		s.clearPending()
		slog.Error("the monitor state database is corrupt: every file it recorded will be analyzed again; it is renamed when it is closed",
			slog.String("file", s.path), slog.String("error", err.Error()))
	}
	return err
}

// Bind starts a generation for fingerprint: when it differs from the stored
// one, every record is removed first. From then on, the writes of bindings of
// another fingerprint are dropped.
func (s *Store) Bind(ctx context.Context, fingerprint [32]byte) (*Binding, error) {
	if err := s.lock(ctx); err != nil {
		return nil, err
	}
	defer s.unlock()
	if err := s.usable(); err != nil {
		return nil, err
	}
	stored, found, err := s.storedFingerprint(ctx)
	if err != nil {
		return nil, fmt.Errorf("cannot read the monitor state fingerprint: %w", s.noteError(err))
	}
	if s.bound && s.fp != fingerprint {
		// Every queued operation belongs to the previous generation now.
		s.clearPending()
	}
	if !found || stored != fingerprint {
		if err := s.inTx(ctx, func() error {
			if _, err := s.q.clear.ExecContext(ctx); err != nil {
				return err
			}
			_, err := s.q.setMeta.ExecContext(ctx, fingerprintKey, fingerprint[:])
			return err
		}); err != nil {
			return nil, fmt.Errorf("cannot reset the monitor state database: %w", s.noteError(err))
		}
		s.cursor = nil
	}
	s.fp = fingerprint
	s.bound = true
	return &Binding{s: s, fp: fingerprint}, nil
}

func (s *Store) storedFingerprint(ctx context.Context) (fp [32]byte, found bool, err error) {
	var v []byte
	err = s.q.getMeta.QueryRowContext(ctx, fingerprintKey, len(fp)).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return fp, false, nil
	}
	if err != nil {
		return fp, false, err
	}
	copy(fp[:], v)
	return fp, true, nil
}

// inTx runs fn in an immediate transaction; it is called with the gate held.
func (s *Store) inTx(ctx context.Context, fn func() error) error {
	return runTx(ctx, s.conn, fn)
}

// Close writes the queued operations, for at most closeTimeout, then closes.
// Idempotent. When the database is still in use at the deadline, it is closed
// in the background and every call returns the same error. A database found
// corrupt while open is renamed to Path+".corrupt" once closed.
func (s *Store) Close() error {
	s.closeOnce.Do(func() { s.closeErr = s.shutdown() })
	return s.closeErr
}

func (s *Store) shutdown() error {
	s.deadline = time.Now().Add(s.closeTimeout)
	s.closing.Store(true)
	close(s.stop)
	wait := time.NewTimer(time.Until(s.deadline) + closeGrace)
	defer wait.Stop()
	select {
	case <-s.done:
	case <-wait.C:
		s.cancel()
		go s.finishClose()
		return fmt.Errorf("the monitor state database %s is still in use: it is closed in the background", s.path)
	}
	ctx, cancel := context.WithDeadline(context.Background(), s.deadline.Add(closeGrace))
	defer cancel()
	if err := s.lock(ctx); err != nil {
		s.cancel()
		go s.finishClose()
		return fmt.Errorf("the monitor state database %s is still in use: it is closed in the background", s.path)
	}
	defer s.unlock()
	return s.release()
}

func (s *Store) finishClose() {
	<-s.done
	s.gate <- struct{}{}
	defer s.unlock()
	if err := s.release(); err != nil {
		slog.Error("cannot close the monitor state database", slog.String("file", s.path), slog.String("error", err.Error()))
	}
}

// release is called with the gate held, once the writer has stopped.
func (s *Store) release() error {
	s.closed = true
	s.clearPending()
	s.cancel()
	if n := len(s.ops); n > 0 {
		s.dropped.Add(int64(n))
	}
	err := closeAll(s.q.close(), s.conn, s.db)
	if !s.failed.Load() {
		return err
	}
	// Corrupt pages beyond what Open checks would mark the next store failed
	// again: set the file aside so that the next Open starts empty.
	to, aerr := setAside(s.path)
	if aerr != nil {
		return errors.Join(err, aerr)
	}
	slog.Warn("the corrupt monitor state database was renamed: the next start uses an empty one",
		slog.String("file", s.path), slog.String("renamed", to))
	return err
}

func closeAll(first error, conn *sql.Conn, db *sql.DB) error {
	errs := []error{first}
	if conn != nil {
		errs = append(errs, conn.Close())
	}
	if db != nil {
		errs = append(errs, db.Close())
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("cannot close the monitor state database: %w", err)
	}
	return nil
}
