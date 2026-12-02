package monitorstate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// The typeof and length guards keep a forged row (wrong type, huge value) out
// of Go memory: such a row reads as missing and the sweep deletes it.
const (
	sqlLookup = `SELECT ino, size, mtime_ns, ctime_ns, analyzed, retry_at, attempts, resource FROM done ` +
		`WHERE path = ? AND typeof(ino) = 'integer' AND typeof(size) = 'integer' AND typeof(mtime_ns) = 'integer' ` +
		`AND typeof(ctime_ns) = 'integer' AND typeof(analyzed) = 'integer' AND typeof(retry_at) = 'integer' ` +
		`AND typeof(attempts) = 'integer' AND typeof(resource) = 'integer'`
	sqlUpsert = `INSERT INTO done (path, ino, size, mtime_ns, ctime_ns, analyzed, retry_at, attempts, resource) ` +
		`VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(path) DO UPDATE SET ino = excluded.ino, size = excluded.size, ` +
		`mtime_ns = excluded.mtime_ns, ctime_ns = excluded.ctime_ns, analyzed = excluded.analyzed, ` +
		`retry_at = excluded.retry_at, attempts = excluded.attempts, resource = excluded.resource`
	sqlDelete  = `DELETE FROM done WHERE path = ?`
	sqlClear   = `DELETE FROM done`
	sqlGetMeta = `SELECT v FROM meta WHERE k = ? AND typeof(v) = 'blob' AND length(v) = ?`
	sqlSetMeta = `INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`

	// validKey is false for a NULL key too: typeof(NULL) is 'null'.
	validKey     = `typeof(path) = 'blob' AND length(path) <= ?`
	sqlKey       = `SELECT CASE WHEN ` + validKey + ` THEN path END FROM done `
	sqlScanFirst = sqlKey + `ORDER BY path LIMIT ?`
	sqlScanNext  = sqlKey + `WHERE path > ? ORDER BY path LIMIT ?`
	sqlBadRows   = `DELETE FROM done WHERE NOT (` + validKey + `)`
	sqlAllRows   = `DELETE FROM done WHERE 1`
)

type statements struct {
	lookup, upsert, del, clear, getMeta, setMeta *sql.Stmt
	scanFirst, scanNext                          *sql.Stmt
}

func prepare(ctx context.Context, conn *sql.Conn) (statements, error) {
	var q statements
	for _, p := range []struct {
		dst   **sql.Stmt
		query string
	}{
		{&q.lookup, sqlLookup},
		{&q.upsert, sqlUpsert},
		{&q.del, sqlDelete},
		{&q.clear, sqlClear},
		{&q.getMeta, sqlGetMeta},
		{&q.setMeta, sqlSetMeta},
		{&q.scanFirst, sqlScanFirst},
		{&q.scanNext, sqlScanNext},
	} {
		st, err := conn.PrepareContext(ctx, p.query)
		if err != nil {
			return q, fmt.Errorf("cannot prepare a monitor state statement: %w", err)
		}
		*p.dst = st
	}
	return q, nil
}

func (q statements) close() error {
	var errs []error
	for _, st := range []*sql.Stmt{
		q.lookup, q.upsert, q.del, q.clear, q.getMeta, q.setMeta,
		q.scanFirst, q.scanNext,
	} {
		if st != nil {
			errs = append(errs, st.Close())
		}
	}
	return errors.Join(errs...)
}

func (s *Store) scan(ctx context.Context, cursor []byte, limit int) (*sql.Rows, error) {
	if cursor == nil {
		return s.q.scanFirst.QueryContext(ctx, maxPath, limit)
	}
	return s.q.scanNext.QueryContext(ctx, maxPath, cursor, limit)
}

// keysAfter returns the keys of at most limit rows after cursor (from the
// start when cursor is nil), in order; a nil key stands for an invalid row.
func (s *Store) keysAfter(ctx context.Context, cursor []byte, limit int) ([][]byte, error) {
	rows, err := s.scan(ctx, cursor, limit)
	if err != nil {
		return nil, err
	}
	keys := make([][]byte, 0, limit)
	for rows.Next() {
		var k []byte
		if err := rows.Scan(&k); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		keys = append(keys, k)
	}
	return keys, errors.Join(rows.Err(), rows.Close())
}

// lastValidKey reads at most limit rows after cursor and returns how many it
// read and the last valid key among them (nil when none), holding one key at
// a time.
func (s *Store) lastValidKey(ctx context.Context, cursor []byte, limit int) (n int, last []byte, err error) {
	rows, err := s.scan(ctx, cursor, limit)
	if err != nil {
		return 0, nil, err
	}
	for rows.Next() {
		var k sql.RawBytes
		if err := rows.Scan(&k); err != nil {
			return n, nil, errors.Join(err, rows.Close())
		}
		n++
		if k != nil {
			last = append(last[:0], k...)
		}
	}
	return n, last, errors.Join(rows.Err(), rows.Close())
}

// deleteBad removes the invalid rows strictly between lo and hi (nil: no
// bound) and returns how many it removed.
func (s *Store) deleteBad(ctx context.Context, lo, hi []byte) (int64, error) {
	return s.deleteRange(ctx, sqlBadRows, []any{maxPath}, lo, hi, "<")
}

// deleteRange runs query (a DELETE on done with its WHERE clause) restricted
// to the keys after lo and before hi (cmp is "<" or "<="); a nil bound is
// open. NULL keys sort first: they belong to every range without lo.
func (s *Store) deleteRange(ctx context.Context, query string, args []any, lo, hi []byte, cmp string) (int64, error) {
	if lo != nil {
		query += ` AND path > ?`
		args = append(args, lo)
	}
	if hi != nil {
		query += ` AND (path IS NULL OR path ` + cmp + ` ?)`
		args = append(args, hi)
	}
	res, err := s.conn.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
