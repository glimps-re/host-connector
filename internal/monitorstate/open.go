package monitorstate

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

const (
	createMeta = `CREATE TABLE meta (k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID`
	createDone = `CREATE TABLE done (path BLOB PRIMARY KEY, ino INTEGER NOT NULL, size INTEGER NOT NULL, ` +
		`mtime_ns INTEGER NOT NULL, ctime_ns INTEGER NOT NULL, analyzed INTEGER NOT NULL, ` +
		`retry_at INTEGER NOT NULL, attempts INTEGER NOT NULL, resource INTEGER NOT NULL) WITHOUT ROWID`

	headerSize  = 100
	sqliteMagic = "SQLite format 3\x00"
)

var errCorruptDB = errors.New("the monitor state database is corrupt")

// Open checks, opens or creates the database. A database whose header
// is valid but whose content is corrupt is renamed to Path+".corrupt" and
// replaced by an empty one; Recovered then returns the new name of the old file.
// The owner and mode checks of the file and of its folders (ErrUnsafe) are
// made on Unix only.
func Open(ctx context.Context, o Options) (*Store, error) {
	if o.Path == "" || !filepath.IsAbs(o.Path) || filepath.Clean(o.Path) != o.Path {
		return nil, fmt.Errorf("the monitor state database path must be absolute and clean, got %q", o.Path)
	}
	if o.MaxBytes < MinMaxBytes {
		return nil, fmt.Errorf("the monitor state database cap must be at least %d bytes, got %d", MinMaxBytes, o.MaxBytes)
	}
	return openTuned(ctx, o, defaultTuning)
}

func openTuned(ctx context.Context, o Options, t tuning) (*Store, error) {
	s, err := openStore(ctx, o, t)
	if !errors.Is(err, errCorruptDB) {
		return s, err
	}
	recovered, rerr := setAside(o.Path)
	if rerr != nil {
		return nil, errors.Join(err, rerr)
	}
	slog.Warn("the monitor state database was corrupt: it was renamed and replaced by an empty one, every file will be analyzed again",
		slog.String("file", o.Path), slog.String("renamed", recovered), slog.String("error", err.Error()))
	if s, err = openStore(ctx, o, t); err != nil {
		return nil, err
	}
	s.recovered = recovered
	return s, nil
}

func openStore(ctx context.Context, o Options, t tuning) (*Store, error) {
	if err := checkDirs(o.Path); err != nil {
		return nil, err
	}
	for _, p := range companions(o.Path) {
		if err := checkFile(p); err != nil {
			return nil, err
		}
	}
	created, fresh, opened, err := readHeader(o.Path)
	if err != nil {
		return nil, err
	}
	if created {
		// A -wal or -journal left beside a file we just created belongs to
		// no database of ours; SQLite would replay it.
		for _, p := range companions(o.Path)[1:] {
			if err := removeIfExists(p); err != nil {
				return nil, err
			}
		}
	}

	db, err := sql.Open("sqlite", dsn(o.Path))
	if err != nil {
		return nil, fmt.Errorf("cannot open the monitor state database: %w", err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, classify(o.Path, err, closeAll(nil, nil, db))
	}
	if err := setup(ctx, conn, fresh, o.MaxBytes); err != nil {
		return nil, classify(o.Path, err, closeAll(nil, conn, db))
	}
	// SQLite opened the file by name: it must still be the file checked
	// above, now that the lock keeps it ours.
	if err := checkSame(o.Path, opened); err != nil {
		return nil, classify(o.Path, err, closeAll(nil, conn, db))
	}
	q, err := prepare(ctx, conn)
	if err != nil {
		return nil, classify(o.Path, err, closeAll(q.close(), conn, db))
	}

	s := &Store{
		path:    o.Path,
		db:      db,
		conn:    conn,
		q:       q,
		gate:    make(chan struct{}, 1),
		ops:     make(chan op, writeQueue),
		pending: make(map[string]pendingOp),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
		tuning:  t,
	}
	writerCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s.cancel = cancel
	go s.run(writerCtx)
	return s, nil
}

func companions(path string) []string {
	return []string{path, path + "-wal", path + "-journal"}
}

func dsn(path string) string {
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: "mode=rw"}
	return u.String()
}

// checkFile refuses a file that someone else than the connector user could
// have written: whoever writes the database can make a file look analyzed.
func checkFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot check the monitor state database: %w", err)
	}
	return checkPrivate(path, info)
}

// checkDirs refuses a path that someone else than root or the connector user
// could redirect: a writable or linked folder on the way lets a file be
// swapped between the checks and SQLite's own open. The immediate parent gets
// no sticky exception: in a shared folder another account can create
// <path>-wal or <path>-journal before SQLite does and have it replay forged
// pages.
func checkDirs(path string) error {
	var dirs []string
	for d := filepath.Dir(path); ; d = filepath.Dir(d) {
		dirs = append(dirs, d)
		if filepath.Dir(d) == d {
			break
		}
	}
	for _, d := range slices.Backward(dirs) {
		info, err := os.Lstat(d)
		if err != nil {
			return fmt.Errorf("cannot check the folder of the monitor state database: %w", err)
		}
		if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("%w: %q is not a folder (%s)", ErrUnsafe, d, info.Mode().Type())
		}
		if err := checkDirOwner(d, info, d == dirs[0]); err != nil {
			return err
		}
	}
	return nil
}

func checkSame(path string, opened fs.FileInfo) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("cannot check the monitor state database: %w", err)
	}
	if !os.SameFile(info, opened) {
		return fmt.Errorf("%w: %q was replaced while it was opened", ErrUnsafe, path)
	}
	return nil
}

func checkPrivate(path string, info fs.FileInfo) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %q is not a regular file (%s)", ErrUnsafe, path, info.Mode().Type())
	}
	return checkOwner(path, info)
}

// readHeader creates the file when it is missing and validates the first 100
// bytes of an existing one before SQLite parses anything. It returns the
// identity of the file it read.
func readHeader(path string) (created, fresh bool, info fs.FileInfo, err error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDONLY|os.O_CREATE|os.O_EXCL|openFlags, 0o600)
	created = err == nil
	if errors.Is(err, fs.ErrExist) {
		f, err = os.OpenFile(filepath.Clean(path), os.O_RDONLY|openFlags, 0)
	}
	if err != nil {
		return false, false, nil, fmt.Errorf("cannot open the monitor state database: %w", err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("cannot close the monitor state database: %w", cerr)
		}
	}()
	info, err = f.Stat()
	if err != nil {
		return created, false, nil, fmt.Errorf("cannot check the monitor state database: %w", err)
	}
	if err := checkPrivate(path, info); err != nil {
		return created, false, nil, err
	}
	var h [headerSize]byte
	n, err := io.ReadFull(f, h[:])
	switch {
	case n == 0 && errors.Is(err, io.EOF):
		return created, true, info, nil
	case errors.Is(err, io.ErrUnexpectedEOF):
		return created, false, nil, fmt.Errorf("%w: %q is %d bytes long", ErrForeign, path, n)
	case err != nil:
		return created, false, nil, fmt.Errorf("cannot read the monitor state database: %w", err)
	}
	return created, false, info, checkHeader(path, h[:])
}

func checkHeader(path string, h []byte) error {
	if !bytes.Equal(h[:len(sqliteMagic)], []byte(sqliteMagic)) {
		return fmt.Errorf("%w: %q is not a SQLite file", ErrForeign, path)
	}
	if id := binary.BigEndian.Uint32(h[68:72]); id != applicationID {
		return fmt.Errorf("%w: %q has application id %#x", ErrForeign, path, id)
	}
	return checkVersion(path, int64(binary.BigEndian.Uint32(h[60:64])))
}

func checkVersion(path string, v int64) error {
	switch {
	case v > schemaVersion:
		return fmt.Errorf("%w: %q has version %d, this connector reads version %d; remove the file to start again", ErrNewer, path, v, schemaVersion)
	case v < schemaVersion:
		return fmt.Errorf("%w: %q has version %d", errCorruptDB, path, v)
	}
	return nil
}

// setup must keep its order: the lock mode before WAL (no -shm file), the
// identity checks before anything is written, and application_id and
// user_version committed before WAL so that they are always in the main file
// header, which is what the next Open reads.
func setup(ctx context.Context, conn *sql.Conn, fresh bool, maxBytes int64) error {
	if err := execAll(ctx, conn,
		fmt.Sprintf("PRAGMA busy_timeout = %d", openBusyMS),
		"PRAGMA locking_mode = EXCLUSIVE",
		"PRAGMA trusted_schema = OFF",
		"PRAGMA cell_size_check = ON",
		"PRAGMA mmap_size = 0",
		fmt.Sprintf("PRAGMA cache_size = -%d", cacheKiB),
	); err != nil {
		return err
	}
	if fresh {
		if err := runTx(ctx, conn, func() error {
			return execAll(ctx, conn,
				fmt.Sprintf("PRAGMA application_id = %d", applicationID),
				fmt.Sprintf("PRAGMA user_version = %d", schemaVersion),
				createMeta, createDone)
		}); err != nil {
			return err
		}
	}
	if err := runTx(ctx, conn, func() error { return checkSchema(ctx, conn) }); err != nil {
		return err
	}
	var mode string
	if err := conn.QueryRowContext(ctx, "PRAGMA journal_mode = WAL").Scan(&mode); err != nil {
		return err
	}
	if mode != "wal" {
		return fmt.Errorf("the monitor state database stays in journal mode %q", mode)
	}
	var pageSize int64
	if err := conn.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil {
		return err
	}
	if pageSize <= 0 {
		return fmt.Errorf("%w: page size %d", errCorruptDB, pageSize)
	}
	return execAll(ctx, conn,
		"PRAGMA synchronous = NORMAL",
		fmt.Sprintf("PRAGMA journal_size_limit = %d", walLimit),
		fmt.Sprintf("PRAGMA max_page_count = %d", maxBytes/pageSize),
		"PRAGMA busy_timeout = 0",
	)
}

// checkSchema accepts only the exact tables this package creates: no view,
// trigger or index of the file can run.
func checkSchema(ctx context.Context, conn *sql.Conn) error {
	var id, version int64
	if err := conn.QueryRowContext(ctx, "PRAGMA application_id").Scan(&id); err != nil {
		return err
	}
	if id != applicationID {
		return fmt.Errorf("%w: application id %#x", ErrForeign, id)
	}
	if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if err := checkVersion("", version); err != nil {
		return err
	}
	var all, ours int64
	if err := conn.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema").Scan(&all); err != nil {
		return err
	}
	if err := conn.QueryRowContext(ctx,
		`SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = tbl_name AND `+
			`((name = 'meta' AND sql = ?) OR (name = 'done' AND sql = ?))`,
		createMeta, createDone).Scan(&ours); err != nil {
		return err
	}
	if all != 2 || ours != 2 {
		return fmt.Errorf("%w: unexpected schema (%d objects, %d expected tables)", errCorruptDB, all, ours)
	}
	return nil
}

func execAll(ctx context.Context, conn *sql.Conn, stmts ...string) error {
	for _, q := range stmts {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("%s: %w", q, err)
		}
	}
	return nil
}

func runTx(ctx context.Context, conn *sql.Conn, fn func() error) error {
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	if err := fn(); err != nil {
		rollback(ctx, conn)
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		rollback(ctx, conn)
		return err
	}
	return nil
}

// rollback runs even when ctx is done: an interrupted transaction must not
// stay open on the only connection.
func rollback(ctx context.Context, conn *sql.Conn) {
	// A failed statement may already have ended the transaction: "no
	// transaction is active" is expected then.
	if _, err := conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK"); err != nil {
		slog.Debug("monitor state rollback", slog.String("error", err.Error()))
	}
}

func classify(path string, err, closeErr error) error {
	if closeErr != nil {
		slog.Warn("cannot close the monitor state database after a failed open", slog.String("file", path), slog.String("error", closeErr.Error()))
	}
	switch {
	case errors.Is(err, ErrForeign), errors.Is(err, ErrNewer), errors.Is(err, errCorruptDB):
		return err
	case isBusy(err):
		return fmt.Errorf("%w: %s", ErrLocked, path)
	case isCorrupt(err):
		return fmt.Errorf("%w: %w", errCorruptDB, err)
	}
	return fmt.Errorf("cannot open the monitor state database %s: %w", path, err)
}

func sqliteCode(err error) int {
	if e, ok := errors.AsType[*sqlite.Error](err); ok {
		return e.Code() & 0xff
	}
	return 0
}

func isBusy(err error) bool {
	c := sqliteCode(err)
	return c == sqlite3.SQLITE_BUSY || c == sqlite3.SQLITE_LOCKED
}

func isCorrupt(err error) bool {
	c := sqliteCode(err)
	return c == sqlite3.SQLITE_CORRUPT || c == sqlite3.SQLITE_NOTADB
}

func isFull(err error) bool { return sqliteCode(err) == sqlite3.SQLITE_FULL }

// setAside renames a corrupt database; its journals go with it so that the
// new database does not replay them.
func setAside(path string) (string, error) {
	to := path + ".corrupt"
	if err := os.Rename(path, to); err != nil {
		return "", fmt.Errorf("cannot rename the corrupt monitor state database: %w", err)
	}
	for _, suffix := range []string{"-wal", "-journal"} {
		if err := removeIfExists(to + suffix); err != nil {
			return "", err
		}
		if err := os.Rename(path+suffix, to+suffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("cannot rename the journal of the corrupt monitor state database: %w", err)
		}
	}
	return to, nil
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("cannot remove %s: %w", path, err)
	}
	return nil
}
