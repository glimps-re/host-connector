//go:build linux

package handler

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/internal/monitorstate"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

// stateRig drives a Monitor over a real SQLite store with a simulated clock,
// and "restarts" it: stop closes the monitor then the store (which writes the
// pending outcomes), start opens the same file again.
type stateRig struct {
	t      *testing.T
	events *eventLog
	root   string
	owner  string
	db     string
	clock  time.Time
	step   time.Duration
	kind   scanner.OutcomeKind
	move   bool
	counts map[string]int
	at     map[string][]time.Time
	// fake replaces the store, and maxBytes is the table size (0: default).
	fake     *fakeBinding
	maxBytes int64
	// external is a binding opened by the test, which closes its store.
	external *monitorstate.Binding
	pending  []scanner.FileOutcome

	store   *monitorstate.Store
	binding *monitorstate.Binding
	mon     *Monitor
}

func newStateRig(t *testing.T) *stateRig {
	t.Helper()
	root := t.TempDir()
	r := &stateRig{
		t:      t,
		events: recordEvents(t),
		root:   root,
		owner:  filepath.Join(root, "u"),
		db:     filepath.Join(privateDir(t), "monitor.db"),
		clock:  time.Now().Add(time.Hour),
		step:   time.Hour,
		kind:   scanner.OutcomeFinal,
		counts: map[string]int{},
		at:     map[string][]time.Time{},
	}
	t.Cleanup(r.stop)
	return r
}

func (r *stateRig) start(fp [32]byte, reanalyze time.Duration) {
	r.t.Helper()
	var s *monitorstate.Store
	var b *monitorstate.Binding
	if r.external != nil {
		b = r.external
	} else if r.fake == nil {
		var err error
		if s, err = monitorstate.Open(r.t.Context(), monitorstate.Options{Path: r.db, MaxBytes: monitorstate.MinMaxBytes}); err != nil {
			r.t.Fatalf("Open() error = %v", err)
		}
		if b, err = s.Bind(r.t.Context(), fp); err != nil {
			r.t.Fatalf("Bind() error = %v", err)
		}
	}
	m, err := NewMonitor(r.accept, Config{
		DisableWatcher:  true,
		Period:          sdk.Duration(time.Hour),
		Watched:         []string{r.root},
		MaxTrackedBytes: r.maxBytes,
		state:           b,
		statePath:       r.db,
		reanalyze:       reanalyze,
		moveProcessed:   r.move,
	})
	if err != nil {
		r.t.Fatalf("NewMonitor() error = %v", err)
	}
	if r.fake != nil {
		m.state, m.reanalyze = r.fake, reanalyze
		m.table.setState(r.fake, reanalyze, m.seed)
	}
	m.now = func() time.Time { return r.clock }
	m.paths.Store(r.root, struct{}{})
	r.store, r.binding, r.mon = s, b, m
}

func (r *stateRig) stop() {
	if r.mon == nil {
		return
	}
	if err := r.mon.Close(); err != nil {
		r.t.Errorf("monitor Close() error = %v", err)
	}
	if r.store != nil {
		if err := r.store.Close(); err != nil {
			r.t.Errorf("store Close() error = %v", err)
		}
	}
	r.mon, r.store, r.binding = nil, nil, nil
}

func (r *stateRig) restart(fp [32]byte, reanalyze time.Duration) {
	r.t.Helper()
	r.stop()
	r.start(fp, reanalyze)
}

func (r *stateRig) accept(path string, id scanner.FileIdentity) (bool, error) {
	r.counts[path]++
	r.at[path] = append(r.at[path], r.clock)
	r.pending = append(r.pending, scanner.FileOutcome{Location: path, Identity: id, Kind: r.kind})
	return true, nil
}

func (r *stateRig) write(name, content string) string {
	r.t.Helper()
	path := filepath.Join(r.owner, name)
	writeTestFile(r.t, path)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
	return path
}

func (r *stateRig) writeN(n int) []string {
	paths := make([]string, n)
	for i := range n {
		paths[i] = r.write(fmt.Sprintf("f%02d", i), fmt.Sprintf("content %d", i))
	}
	return paths
}

// round is one rescan after step: the files found are submitted, and their
// outcomes arrive.
func (r *stateRig) round() {
	r.t.Helper()
	r.submit()
	r.finish()
}

func (r *stateRig) submit() {
	r.t.Helper()
	r.clock = r.clock.Add(r.step)
	r.mon.rescan()
	r.mon.processDue()
}

func (r *stateRig) finish() {
	r.t.Helper()
	for _, o := range r.pending {
		r.mon.FileDone(o)
	}
	r.pending = nil
}

func (r *stateRig) assertCounts(want int, paths ...string) {
	r.t.Helper()
	for _, p := range paths {
		if got := r.counts[p]; got != want {
			r.t.Errorf("%s was submitted %d times, want %d", filepath.Base(p), got, want)
		}
	}
}

func (r *stateRig) lookup(path string) bool {
	r.t.Helper()
	_, found, err := r.binding.Lookup(r.t.Context(), path)
	if err != nil {
		r.t.Fatalf("Lookup(%s) error = %v", path, err)
	}
	return found
}

// sharedDir is the mode of the monitored folder before the test hides it.
const sharedDir os.FileMode = 0o750

// waitStored waits for the writer of the store to have written the rows (a
// batch is written within a second).
func (r *stateRig) waitStored(paths ...string) {
	r.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for _, p := range paths {
		for !r.lookup(p) {
			if time.Now().After(deadline) {
				r.t.Fatalf("the row of %s was not written", filepath.Base(p))
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

func TestStateRestart_analyzedFilesAreNotSubmittedAgain(t *testing.T) {
	r := newStateRig(t)
	fp := stateFingerprint(validConf(t, r.root), nil, "1.0.0")
	paths := r.writeN(8)
	r.start(fp, 0)
	r.round()
	r.round()
	r.assertCounts(1, paths...)

	r.restart(fp, 0)
	r.round()
	r.round()
	r.assertCounts(1, paths...)

	fresh := r.write("fresh", "a file the previous run never saw")
	r.round()
	r.assertCounts(1, fresh)
	r.assertCounts(1, paths...)
}

func TestStateRestart_configurationChange(t *testing.T) {
	tests := []struct {
		name   string
		before func(r *stateRig) [32]byte
		after  func(r *stateRig) [32]byte
		want   int
	}{
		{
			name:   "same configuration keeps the base",
			before: func(r *stateRig) [32]byte { return stateFingerprint(validConf(t, r.root), nil, "1.0.0") },
			after:  func(r *stateRig) [32]byte { return stateFingerprint(validConf(t, r.root), nil, "1.0.0") },
			want:   1,
		},
		{
			name:   "another API key alone keeps the base",
			before: func(r *stateRig) [32]byte { return stateFingerprint(validConf(t, r.root), nil, "1.0.0") },
			after: func(r *stateRig) [32]byte {
				conf := validConf(t, r.root)
				conf.GMalwareAPIToken = "98765432-89abcdef-01234567-89abcdef-01234567"
				return stateFingerprint(conf, nil, "1.0.0")
			},
			want: 1,
		},
		{
			name:   "another quarantine password alone keeps the base",
			before: func(r *stateRig) [32]byte { return stateFingerprint(validConf(t, r.root), nil, "1.0.0") },
			after: func(r *stateRig) [32]byte {
				conf := validConf(t, r.root)
				conf.Quarantine.Password = "another"
				return stateFingerprint(conf, nil, "1.0.0")
			},
			want: 1,
		},
		{
			name:   "another setting clears the base",
			before: func(r *stateRig) [32]byte { return stateFingerprint(validConf(t, r.root), nil, "1.0.0") },
			after: func(r *stateRig) [32]byte {
				conf := validConf(t, r.root)
				conf.MaxFileSize = "1MiB"
				return stateFingerprint(conf, nil, "1.0.0")
			},
			want: 2,
		},
		{
			name:   "another monitored path clears the base",
			before: func(r *stateRig) [32]byte { return stateFingerprint(validConf(t, r.root), nil, "1.0.0") },
			after: func(r *stateRig) [32]byte {
				return stateFingerprint(validConf(t, filepath.Join(r.root, "other")), nil, "1.0.0")
			},
			want: 2,
		},
		{
			name:   "another version clears the base",
			before: func(r *stateRig) [32]byte { return stateFingerprint(validConf(t, r.root), nil, "1.0.0") },
			after:  func(r *stateRig) [32]byte { return stateFingerprint(validConf(t, r.root), nil, "1.0.1") },
			want:   2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newStateRig(t)
			paths := r.writeN(6)
			r.start(tt.before(r), 0)
			r.round()
			r.assertCounts(1, paths...)

			r.restart(tt.after(r), 0)
			r.round()
			r.round()
			r.assertCounts(tt.want, paths...)
		})
	}
}

func TestStateRestart_outcomeDrainedAfterTheStoreWasBoundAgainIsNotKept(t *testing.T) {
	r := newStateRig(t)
	old := stateFingerprint(validConf(t, r.root), nil, "1.0.0")
	current := stateFingerprint(validConf(t, filepath.Join(r.root, "other")), nil, "1.0.0")
	paths := r.writeN(4)
	r.start(old, 0)
	r.submit()

	if _, err := r.store.Bind(t.Context(), current); err != nil {
		t.Fatalf("Bind() error = %v", err)
	}
	r.finish()

	r.restart(current, 0)
	for _, p := range paths {
		if r.lookup(p) {
			t.Errorf("%s: a row written by the previous configuration survived", filepath.Base(p))
		}
	}
	r.round()
	r.assertCounts(2, paths...)
}

func TestStateRestart_modifiedFileIsAnalyzedAgain(t *testing.T) {
	r := newStateRig(t)
	fp := stateFingerprint(validConf(t, r.root), nil, "1.0.0")
	untouched := r.write("untouched", "same content")
	victim := r.write("victim", "AAAAAAAA")
	info, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	r.start(fp, 0)
	r.round()
	r.stop()

	// Same size, same mtime: only the change time and the inode tell.
	time.Sleep(50 * time.Millisecond)
	if err := os.WriteFile(victim, []byte("BBBBBBBB"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(victim, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	r.start(fp, 0)
	r.round()
	r.round()
	r.assertCounts(2, victim)
	r.assertCounts(1, untouched)
}

func TestStateRestart_replacedFileIsAnalyzedAgain(t *testing.T) {
	r := newStateRig(t)
	fp := stateFingerprint(validConf(t, r.root), nil, "1.0.0")
	victim := r.write("victim", "AAAAAAAA")
	info, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	r.start(fp, 0)
	r.round()
	r.stop()

	time.Sleep(50 * time.Millisecond)
	other := victim + ".new"
	if err := os.WriteFile(other, []byte("BBBBBBBB"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(other, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, victim); err != nil {
		t.Fatal(err)
	}
	r.start(fp, 0)
	r.round()
	r.assertCounts(2, victim)
}

func TestStateRestart_reanalysisComesDueAfterARestart(t *testing.T) {
	r := newStateRig(t)
	fp := stateFingerprint(validConf(t, r.root), nil, "1.0.0")
	paths := r.writeN(6)
	const period = 2 * time.Hour
	r.start(fp, period)
	r.round()
	r.assertCounts(1, paths...)

	r.restart(fp, period)
	r.round()
	r.assertCounts(1, paths...)
	r.round()
	r.assertCounts(2, paths...)
	r.round()
	r.assertCounts(2, paths...)
}

func TestStateRestart_reanalysisDueDuringTheDowntimeHappensAtOnce(t *testing.T) {
	r := newStateRig(t)
	fp := stateFingerprint(validConf(t, r.root), nil, "1.0.0")
	paths := r.writeN(6)
	const period = 2 * time.Hour
	r.start(fp, period)
	r.round()

	r.stop()
	r.clock = r.clock.Add(10 * period)
	r.start(fp, period)
	r.round()
	r.assertCounts(2, paths...)
}

func TestStateRestart_givenUpFileStartsFromZero(t *testing.T) {
	r := newStateRig(t)
	r.kind = scanner.OutcomeRetry
	r.step = 100 * time.Hour
	fp := stateFingerprint(validConf(t, r.root), nil, "1.0.0")
	victim := r.write("victim", "a file whose processing keeps failing")

	roundsUntilQuiet := func() {
		t.Helper()
		for range 2*maxAttempts + 2 {
			r.round()
		}
	}
	r.start(fp, 0)
	for range 7 {
		r.round()
	}
	r.assertCounts(7, victim)

	r.restart(fp, 0)
	roundsUntilQuiet()
	r.assertCounts(maxAttempts, victim)

	r.restart(fp, 0)
	if r.lookup(victim) {
		t.Fatal("a file given up left a row in the store")
	}
	roundsUntilQuiet()
	r.assertCounts(2*maxAttempts, victim)
}

func TestStateRestart_retryKeepsItsCounters(t *testing.T) {
	r := newStateRig(t)
	r.kind = scanner.OutcomeRetry
	r.step = 100 * time.Hour
	fp := stateFingerprint(validConf(t, r.root), nil, "1.0.0")
	victim := r.write("victim", "a file that fails three times")
	r.start(fp, 0)
	for range 3 {
		r.round()
	}
	r.assertCounts(3, victim)

	r.restart(fp, 0)
	r.round()
	r.assertCounts(4, victim)
	if f, ok := r.mon.table.Get(victim); !ok || f.attempts != 4 {
		t.Errorf("entry = %+v, %t; want the 4th attempt", f, ok)
	}
}

func TestStateRestart_lostPlaceKeepsTheRows(t *testing.T) {
	tests := []struct {
		name    string
		skip    func(t *testing.T)
		hide    func(t *testing.T, r *stateRig)
		restore func(t *testing.T, r *stateRig)
	}{
		{
			name: "root renamed then put back",
			hide: func(t *testing.T, r *stateRig) {
				if err := os.Rename(r.root, r.root+".away"); err != nil {
					t.Fatal(err)
				}
			},
			restore: func(t *testing.T, r *stateRig) {
				if err := os.Rename(r.root+".away", r.root); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "folder unreadable then readable",
			skip: func(t *testing.T) {
				if os.Geteuid() == 0 {
					t.Skip("permission denied cannot be triggered as root")
				}
			},
			hide: func(t *testing.T, r *stateRig) {
				if err := os.Chmod(r.owner, 0o000); err != nil {
					t.Fatal(err)
				}
			},
			restore: func(t *testing.T, r *stateRig) {
				if err := os.Chmod(r.owner, sharedDir); err != nil { //nolint:gosec // G302: the loose mode is the case under test
					t.Fatal(err)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.skip != nil {
				tt.skip(t)
			}
			r := newStateRig(t)
			fp := stateFingerprint(validConf(t, r.root), nil, "1.0.0")
			paths := r.writeN(5)
			r.start(fp, 0)
			r.round()
			r.assertCounts(1, paths...)
			r.waitStored(paths...)
			t.Cleanup(func() {
				if err := os.Chmod(r.owner, sharedDir); err != nil && !os.IsNotExist(err) { //nolint:gosec // G302: the loose mode is the case under test
					t.Error(err)
				}
				if _, err := os.Stat(r.root); err != nil {
					if err := os.Rename(r.root+".away", r.root); err != nil {
						t.Error(err)
					}
				}
			})

			tt.hide(t, r)
			for range maxProtectedScans + 2 {
				r.round()
			}
			tt.restore(t, r)
			r.round()
			r.assertCounts(1, paths...)

			r.restart(fp, 0)
			for _, p := range paths {
				if !r.lookup(p) {
					t.Errorf("%s: the row was deleted while the place was out of reach", filepath.Base(p))
				}
			}
			r.round()
			r.assertCounts(1, paths...)
		})
	}
}

func TestStateRestart_deletedFileLosesItsRow(t *testing.T) {
	r := newStateRig(t)
	fp := stateFingerprint(validConf(t, r.root), nil, "1.0.0")
	paths := r.writeN(4)
	gone := paths[0]
	r.start(fp, 0)
	r.round()

	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	r.round()
	r.round()

	r.restart(fp, 0)
	if r.lookup(gone) {
		t.Error("the row of a deleted file was kept")
	}
	for _, p := range paths[1:] {
		if !r.lookup(p) {
			t.Errorf("%s: the row of a file still there was removed", filepath.Base(p))
		}
	}
}

func TestStateRestart_rowOfAFileNoLongerWatchedIsSwept(t *testing.T) {
	r := newStateRig(t)
	fp := stateFingerprint(validConf(t, r.root), nil, "1.0.0")
	r.start(fp, 0)
	elsewhere := filepath.Join(t.TempDir(), "f")
	writeTestFile(t, elsewhere)
	info, err := os.Lstat(elsewhere)
	if err != nil {
		t.Fatal(err)
	}
	id := scanner.IdentityOf(info)
	rec, ok := recordOf(id, r.clock, time.Time{}, 0, 0)
	if !ok {
		t.Fatal("setup: record not storable")
	}
	r.binding.Put(elsewhere, rec)
	r.restart(fp, 0)
	if !r.lookup(elsewhere) {
		t.Fatal("setup: the row was not written")
	}
	r.round()
	r.restart(fp, 0)
	if r.lookup(elsewhere) {
		t.Error("a row outside the monitored paths survived the sweep")
	}
}

func TestStateRestart_moveModeWritesNoRow(t *testing.T) {
	r := newStateRig(t)
	r.move = true
	fp := stateFingerprint(validConf(t, r.root), nil, "1.0.0")
	paths := r.writeN(4)
	out := t.TempDir()
	r.start(fp, 0)
	r.submit()
	for _, p := range paths {
		if err := os.Rename(p, filepath.Join(out, filepath.Base(p))); err != nil {
			t.Fatal(err)
		}
	}
	r.finish()

	r.restart(fp, 0)
	for _, p := range paths {
		if r.lookup(p) {
			t.Errorf("%s: a row for a file that left INPUT", filepath.Base(p))
		}
	}
}
