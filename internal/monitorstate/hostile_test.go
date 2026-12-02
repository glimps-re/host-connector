package monitorstate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func sqliteHeader(appID, userVersion uint32, size int) []byte {
	h := make([]byte, size)
	copy(h, sqliteMagic)
	if size >= headerSize {
		binary.BigEndian.PutUint16(h[16:], 4096)
		binary.BigEndian.PutUint32(h[60:], userVersion)
		binary.BigEndian.PutUint32(h[68:], appID)
	}
	return h
}

func randomBytes(tb testing.TB, n int) []byte {
	tb.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		tb.Fatal(err)
	}
	return b
}

func TestOpenRefusesForeignFileUntouched(t *testing.T) {
	cases := map[string][]byte{
		"text":                      []byte("this is not a database, just a text file\n"),
		"50 bytes":                  bytes.Repeat([]byte("x"), 50),
		"99 bytes with magic":       sqliteHeader(applicationID, 1, 99),
		"100 bytes of text":         bytes.Repeat([]byte("y"), 100),
		"1 MiB random":              randomBytes(t, 1<<20),
		"magic, application id 0":   sqliteHeader(0, 1, 4096),
		"magic, other application":  sqliteHeader(0x41424344, 1, 4096),
		"application id off by one": sqliteHeader(applicationID+1, 1, 4096),
		"magic only":                []byte(sqliteMagic),
		"single byte":               {0},
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			dir := tempDir(t)
			path := filepath.Join(dir, "state.db")
			writeBytes(t, path, content, 0o600)
			before := snapshotDir(t, dir)
			s, err := openErr(path)
			if !errors.Is(err, ErrForeign) {
				closeIfOpen(t, s)
				t.Fatalf("Open = %v, want ErrForeign", err)
			}
			assertSnapshot(t, dir, before)
		})
	}
}

func TestOpenRefusesQuarantineRegistryLikeDatabase(t *testing.T) {
	dir := tempDir(t)
	path := filepath.Join(dir, "registry.db")
	rawExec(t, path, `CREATE TABLE entries (id INTEGER PRIMARY KEY, sha TEXT)`, `INSERT INTO entries VALUES (1, 'abc')`)
	before := snapshotDir(t, dir)
	if s, err := openErr(path); !errors.Is(err, ErrForeign) {
		closeIfOpen(t, s)
		t.Fatalf("Open = %v, want ErrForeign", err)
	}
	assertSnapshot(t, dir, before)
}

func TestOpenRefusesNewerVersionUntouched(t *testing.T) {
	for _, v := range []uint32{2, 3, 1 << 31, math32Max} {
		t.Run(strconv.FormatUint(uint64(v), 10), func(t *testing.T) {
			dir := tempDir(t)
			path := filepath.Join(dir, "state.db")
			if err := os.WriteFile(path, sqliteHeader(applicationID, v, 4096), 0o600); err != nil {
				t.Fatal(err)
			}
			before := snapshotDir(t, dir)
			s, err := openErr(path)
			if !errors.Is(err, ErrNewer) {
				closeIfOpen(t, s)
				t.Fatalf("Open = %v, want ErrNewer", err)
			}
			if errors.Is(err, ErrForeign) {
				t.Fatal("ErrNewer reported as ErrForeign")
			}
			assertSnapshot(t, dir, before)
		})
	}
}

const math32Max = 1<<32 - 1

func TestOpenRefusesNewerRealDatabaseUntouched(t *testing.T) {
	dir := tempDir(t)
	path := filepath.Join(dir, "state.db")
	seedDB(t, path, 5)
	rawExec(t, path, "PRAGMA user_version = 2")
	before := snapshotDir(t, dir)
	if s, err := openErr(path); !errors.Is(err, ErrNewer) {
		closeIfOpen(t, s)
		t.Fatalf("Open = %v, want ErrNewer", err)
	}
	assertSnapshot(t, dir, before)
}

func TestForgedSchemaIsTreatedAsCorrupt(t *testing.T) {
	marker := `CREATE TABLE IF NOT EXISTS loot (x)`
	cases := map[string][]string{
		"extra view":    {`CREATE VIEW v AS SELECT 1`},
		"extra index":   {`CREATE INDEX idx_forged ON done (analyzed)`},
		"extra table":   {`CREATE TABLE extra (a)`},
		"extra column":  {`ALTER TABLE done ADD COLUMN forged INTEGER`},
		"dropped table": {`DROP TABLE meta`},
		"after-insert trigger": {
			`CREATE TRIGGER t_forged AFTER INSERT ON done BEGIN INSERT INTO meta VALUES ('pwn', x'00'); END`,
		},
		"temp-writing trigger": {
			`CREATE TRIGGER t_forged AFTER INSERT ON meta BEGIN UPDATE done SET attempts = 0; END`,
		},
		"renamed done": {`ALTER TABLE done RENAME TO done_old`, `CREATE TABLE done (path BLOB PRIMARY KEY)`},
	}
	for name, stmts := range cases {
		t.Run(name, func(t *testing.T) {
			dir := tempDir(t)
			path := filepath.Join(dir, "state.db")
			seedDB(t, path, 3)
			rawExec(t, path, stmts...)
			rawExec(t, path, marker)
			s, err := openErr(path)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer mustClose(t, s)
			if s.Recovered() != path+".corrupt" {
				t.Fatalf("Recovered = %q", s.Recovered())
			}
			if _, err := os.Stat(path + ".corrupt"); err != nil {
				t.Fatalf("quarantined file: %v", err)
			}
			b, err := s.Bind(context.Background(), fpOf(1))
			if err != nil {
				t.Fatal(err)
			}
			if _, found := mustLookup(t, b, "/seed/000001"); found {
				t.Fatal("row of the forged database served")
			}
			b.Put("/fresh", record(1))
			settle(t, b)
			if _, found := mustLookup(t, b, "/fresh"); !found {
				t.Fatal("the replacement database does not work")
			}
			mustClose(t, s)
			if n := rawCount(t, path, "SELECT count(*) FROM meta WHERE k = 'pwn'"); n != 0 {
				t.Fatal("a trigger of the forged schema ran")
			}
			if n := rawCount(t, path, "SELECT count(*) FROM sqlite_schema"); n != 2 {
				t.Fatalf("%d schema objects in the replacement database", n)
			}
		})
	}
}

func TestDoneTableWithoutColumnsIsCorrupt(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	rawExec(t, path,
		fmt.Sprintf("PRAGMA application_id = %d", applicationID), "PRAGMA user_version = 1",
		`CREATE TABLE meta (k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID`,
		`CREATE TABLE done (path BLOB PRIMARY KEY) WITHOUT ROWID`)
	s, err := openErr(path)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, s)
	if s.Recovered() == "" {
		t.Fatal("a database whose done table lacks columns was accepted")
	}
}

func TestEmptyDatabaseWithOurHeaderIsCorrupt(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	rawExec(t, path, fmt.Sprintf("PRAGMA application_id = %d", applicationID), "PRAGMA user_version = 1", "CREATE TABLE t (a)", "DROP TABLE t")
	s, err := openErr(path)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, s)
	b, err := s.Bind(context.Background(), fpOf(1))
	if err != nil {
		t.Fatal(err)
	}
	b.Put("/a", record(1))
	settle(t, b)
}

func TestCorruptedPagesAtOpenAreSetAside(t *testing.T) {
	for name, damage := range map[string]func(data []byte){
		"first page after the header": func(d []byte) {
			for i := headerSize; i < 4096; i++ {
				d[i] = 0xA5
			}
		},
		"schema page zeroed": func(d []byte) { clear(d[headerSize:4096]) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := tempDir(t)
			path := filepath.Join(dir, "state.db")
			seedDB(t, path, 500)
			data := readFile(t, path)
			damage(data)
			writeBytes(t, path, data, 0o600)
			s, err := openErr(path)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer mustClose(t, s)
			if s.Recovered() != path+".corrupt" {
				t.Fatalf("Recovered = %q", s.Recovered())
			}
			if !bytes.Equal(readFile(t, path+".corrupt"), data) {
				t.Fatal("the corrupt file was not kept as it was")
			}
			b, err := s.Bind(context.Background(), fpOf(1))
			if err != nil {
				t.Fatal(err)
			}
			if _, found := mustLookup(t, b, "/seed/000001"); found {
				t.Fatal("row of the corrupt database served")
			}
		})
	}
}

func TestPreviousCorruptFileIsReplaced(t *testing.T) {
	dir := tempDir(t)
	path := filepath.Join(dir, "state.db")
	for range 2 {
		seedDB(t, path, 50)
		data := readFile(t, path)
		clear(data[headerSize:4096])
		writeBytes(t, path, data, 0o600)
		s, err := openErr(path)
		if err != nil || s.Recovered() != path+".corrupt" {
			t.Fatalf("Open = %v", err)
		}
		mustClose(t, s)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCorruptLeafPagesFailAtRuntime(t *testing.T) {
	dir := tempDir(t)
	path := filepath.Join(dir, "state.db")
	seedDB(t, path, 2000)
	data := readFile(t, path)
	if len(data) < 5*4096 {
		t.Fatalf("seed database too small: %d", len(data))
	}
	for i := 2 * 4096; i < len(data); i++ {
		data[i] = 0xA5
	}
	writeBytes(t, path, data, 0o600)
	s, b := newBound(t, path, fpOf(1))
	if s.Recovered() != "" {
		t.Skip("damage detected at Open, covered by the Open tests")
	}
	if _, _, err := b.Lookup(context.Background(), "/seed/000100"); err == nil {
		t.Fatal("Lookup in a corrupt page succeeded")
	}
	if !s.Stats().Failed {
		t.Fatal("Stats.Failed not set")
	}
	if _, found, err := b.Lookup(context.Background(), "/anything"); err == nil || found {
		t.Fatalf("Lookup on a failed store: found %v err %v", found, err)
	}
	b.Put("/new", record(1))
	b.Delete("/seed/000001")
	if _, _, err := b.Sweep(context.Background(), 100, func(string) bool { return true }); err == nil {
		t.Fatal("Sweep on a failed store succeeded")
	}
	if _, err := s.Bind(context.Background(), fpOf(1)); err == nil {
		t.Fatal("Bind on a failed store succeeded")
	}
	mustClose(t, s)

	if _, err := os.Stat(path + ".corrupt"); err != nil {
		t.Fatalf("the failed database was not set aside at Close: %v", err)
	}
	s2, b2 := newBound(t, path, fpOf(1))
	if _, found := mustLookup(t, b2, "/seed/000100"); found {
		t.Fatal("row of the corrupt database served after reopening")
	}
	if _, found := mustLookup(t, b2, "/new"); found {
		t.Fatal("Put on a failed store was stored")
	}
	mustClose(t, s2)
	if n := rawCount(t, path, "SELECT count(*) FROM done"); n != 0 {
		t.Fatalf("%d rows in the replacement database", n)
	}
}

func TestTruncatedDatabase(t *testing.T) {
	for name, size := range map[string]func(n int) int{
		"half":            func(n int) int { return n / 2 },
		"not a page size": func(n int) int { return n - 1000 },
		"header only":     func(int) int { return headerSize },
		"one page":        func(int) int { return 4096 },
		"page plus one":   func(int) int { return 4097 },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(tempDir(t), "state.db")
			seedDB(t, path, 1500)
			data := readFile(t, path)
			writeBytes(t, path, data[:size(len(data))], 0o600)
			s, err := openErr(path)
			if err != nil {
				t.Logf("Open refused: %v", err)
				return
			}
			defer mustClose(t, s)
			b, err := s.Bind(context.Background(), fpOf(1))
			if err != nil {
				t.Logf("Bind refused: %v", err)
				return
			}
			for i := 0; i < 1500; i += 37 {
				got, found, err := b.Lookup(context.Background(), fmt.Sprintf("/seed/%06d", i))
				if err == nil && found && got != record(i) {
					t.Fatalf("wrong record %+v served for %d", got, i)
				}
			}
			b.Put("/after", record(1))
		})
	}
}

func TestForgedRowsNeverServed(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	seedDB(t, path, 1)
	long := bytes.Repeat([]byte{'L'}, 1<<20)
	db := rawDB(t, path)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec("PRAGMA journal_mode = DELETE")
	ins := `INSERT INTO done VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	exec(ins, []byte("/text-ino"), "text", 1, 1, 1, 1, 0, 0, 0)
	exec(ins, []byte("/text-size"), 1, "text", 1, 1, 1, 0, 0, 0)
	exec(ins, []byte("/real-size"), 1, 1.5, 1, 1, 1, 0, 0, 0)
	exec(ins, []byte("/blob-ctime"), 1, 1, 1, []byte{1, 2}, 1, 0, 0, 0)
	exec(ins, []byte("/blob-numeric-ctime"), 1, 1, 1, []byte("7"), 1, 0, 0, 0)
	exec(ins, []byte("/blob-numeric-ino"), []byte("9"), 1, 1, 1, 1, 0, 0, 0)
	exec(ins, []byte("/blob-attempts"), 1, 1, 1, 1, 1, 0, []byte{9}, 0)
	exec(ins, []byte("/neg-size"), 1, -5, 1, 1, 1, 0, 0, 0)
	exec(ins, []byte("/neg-analyzed"), 1, 1, 1, 1, -1, 0, 0, 0)
	exec(ins, []byte("/neg-retry"), 1, 1, 1, 1, 1, -1, 0, 0)
	exec(ins, []byte("/neg-attempts"), 1, 1, 1, 1, 1, 0, -1, 0)
	exec(ins, []byte("/attempts-1000"), 1, 1, 1, 1, 1, 0, 1000, 0)
	exec(ins, []byte("/resource-256"), 1, 1, 1, 1, 1, 0, 0, 256)
	exec(ins, []byte("/zero-ctime"), 1, 1, 1, 0, 1, 0, 0, 0)
	exec(ins, []byte("/max-attempts"), 1, 1, 1, 1, 1, 0, 1<<62, 0)
	exec(ins, long, 1, 1, 1, 1, 1, 0, 0, 0)
	exec(ins, "/text-path", 1, 1, 1, 1, 1, 0, 0, 0)
	exec(`INSERT INTO done VALUES (zeroblob(100000), 1, 1, 1, 1, 1, 0, 0, 0)`)
	exec(`INSERT INTO done VALUES (X'', 1, 1, 1, 1, 1, 0, 0, 0)`)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}

	s, b := newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	for _, p := range []string{
		"/blob-numeric-ctime", "/blob-numeric-ino", "/text-ino", "/text-size", "/real-size", "/blob-ctime", "/blob-attempts", "/neg-size", "/neg-analyzed",
		"/neg-retry", "/neg-attempts", "/attempts-1000", "/resource-256", "/zero-ctime", "/max-attempts", "/text-path",
		string(long), string(make([]byte, 100000)),
	} {
		r, found, err := b.Lookup(ctx, p)
		if found {
			t.Errorf("Lookup(%.20q) = %+v: a forged row is served", p, r)
		}
		if err != nil && s.Stats().Failed {
			t.Errorf("Lookup(%.20q): a forged row marks the database failed: %v", p, err)
		}
	}
	if _, found := mustLookup(t, b, "/seed/000000"); !found {
		t.Fatal("the legitimate row is not served")
	}

	var called []string
	swept := make(chan error, 1)
	go func() {
		for range 5 {
			if _, _, err := b.Sweep(ctx, 1000, func(p string) bool { called = append(called, p); return false }); err != nil {
				swept <- err
				return
			}
		}
		swept <- nil
	}()
	select {
	case err := <-swept:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Sweep does not end with an empty key in the table")
	}
	if _, found := mustLookup(t, b, "/seed/000000"); !found {
		t.Fatal("Sweep deleted valid rows")
	}
	for _, p := range called {
		if len(p) > maxPath || p == "/text-path" || p == "" {
			t.Fatalf("gone called with an invalid key (len %d)", len(p))
		}
	}
	mustClose(t, s)
	if n := rawCount(t, path, "SELECT count(*) FROM done WHERE path = '/seed/000000' OR CAST(path AS TEXT) = '/seed/000000'"); n != 1 {
		t.Fatalf("legitimate row count = %d", n)
	}
	if n := rawCount(t, path, fmt.Sprintf("SELECT count(*) FROM done WHERE typeof(path) <> 'blob' OR length(path) > %d", maxPath)); n != 0 {
		t.Fatalf("%d invalid-key rows left after Sweep", n)
	}
}

func TestSweepMemoryBoundedWithHugeKeys(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	seedDB(t, path, 2000)
	rawExec(t, path,
		`WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 40)
		 INSERT INTO done SELECT CAST('/huge/' || i || '/' AS BLOB) || zeroblob(1 << 20), 1, 1, 1, 1, 1, 0, 0, 0 FROM c`)
	s, b := newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	var before, after runtimeMem
	before.read()
	calls := 0
	_, removed, err := b.Sweep(context.Background(), 100_000, func(string) bool { calls++; return false })
	after.read()
	if err != nil {
		t.Fatal(err)
	}
	if removed != 40 || calls != 2000 {
		t.Fatalf("removed %d huge rows, gone called %d times", removed, calls)
	}
	if grown := after.total - before.total; grown > 24<<20 {
		t.Fatalf("Sweep allocated %d MiB with 40 MiB of huge keys in the table", grown>>20)
	}
}

func TestStaleCompanionFilesBesideNewFileAreNotReplayed(t *testing.T) {
	for _, suffix := range []string{"-wal", "-journal"} {
		t.Run(suffix, func(t *testing.T) {
			srcDir, dir := tempDir(t), tempDir(t)
			src := filepath.Join(srcDir, "src.db")
			s, b := newBound(t, src, fpOf(1), func(tu *tuning) { tu.batchInterval = time.Millisecond })
			for i := range 200 {
				b.Put(fmt.Sprintf("/planted/%d", i), record(i))
			}
			settle(t, b)
			stale := readFile(t, src+"-wal")
			if len(stale) == 0 {
				t.Fatal("no -wal to plant")
			}
			mustClose(t, s)

			path := filepath.Join(dir, "state.db")
			writeBytes(t, path+suffix, stale, 0o600)
			s2, b2 := newBound(t, path, fpOf(1))
			defer mustClose(t, s2)
			if s2.Recovered() != "" {
				t.Fatalf("Recovered = %q", s2.Recovered())
			}
			for i := range 200 {
				if _, found := mustLookup(t, b2, fmt.Sprintf("/planted/%d", i)); found {
					t.Fatalf("/planted/%d replayed from a stale %s", i, suffix)
				}
			}
			if n := rawCountClosed(t, s2, path); n != 0 {
				t.Fatalf("%d rows", n)
			}
		})
	}
}

func rawCountClosed(t *testing.T, s *Store, path string) int64 {
	t.Helper()
	mustClose(t, s)
	return rawCount(t, path, "SELECT count(*) FROM done")
}

func TestGarbageWalBesideExistingDatabase(t *testing.T) {
	dir := tempDir(t)
	path := filepath.Join(dir, "state.db")
	seedDB(t, path, 10)
	if err := os.WriteFile(path+"-wal", randomBytes(t, 5000), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := openErr(path)
	if err != nil {
		t.Logf("Open refused: %v", err)
		return
	}
	defer mustClose(t, s)
	b, err := s.Bind(context.Background(), fpOf(1))
	if err != nil {
		t.Logf("Bind refused: %v", err)
		return
	}
	if got, found, err := b.Lookup(context.Background(), "/seed/000003"); err == nil && found && got != record(3) {
		t.Fatalf("wrong record %+v", got)
	}
}

func TestOpenCancelledContext(t *testing.T) {
	dir := tempDir(t)
	path := filepath.Join(dir, "state.db")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if s, err := Open(ctx, Options{Path: path, MaxBytes: MinMaxBytes}); err == nil {
		closeIfOpen(t, s)
		t.Fatal("Open with a cancelled context succeeded")
	}
}

func TestCheckSameDetectsAReplacedFile(t *testing.T) {
	dir := tempDir(t)
	path := filepath.Join(dir, "state.db")
	writeBytes(t, path, []byte("original"), 0o600)
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}()
	opened, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkSame(path, opened); err != nil {
		t.Fatalf("untouched file: %v", err)
	}
	swapped := filepath.Join(dir, "swapped")
	writeBytes(t, swapped, []byte("forged"), 0o600)
	if err := os.Rename(swapped, path); err != nil {
		t.Fatal(err)
	}
	if err := checkSame(path, opened); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("replaced file: %v, want ErrUnsafe", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := checkSame(path, opened); err == nil {
		t.Fatal("removed file accepted")
	}
}
