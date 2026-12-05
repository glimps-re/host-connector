package handler

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/internal/monitorstate"
	"github.com/glimps-re/host-connector/pkg/config"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

// fakeBinding is a store for the monitor: lookups answer from the rows of the
// sink, Sweep offers sweepPaths to gone.
type fakeBinding struct {
	*logSink
	lookupErr  error
	block      bool // Lookup waits for its context to end
	lookups    atomic.Int32
	stats      monitorstate.Stats
	sweepPaths []string
	sweeps     int
	removed    []string
}

func newFakeBinding() *fakeBinding { return &fakeBinding{logSink: newLogSink()} }

func (f *fakeBinding) Lookup(ctx context.Context, path string) (monitorstate.Record, bool, error) {
	f.lookups.Add(1)
	if f.block {
		<-ctx.Done()
		return monitorstate.Record{}, false, ctx.Err()
	}
	if f.lookupErr != nil {
		return monitorstate.Record{}, false, f.lookupErr
	}
	r, ok := f.rows[path]
	return r, ok, nil
}

func (f *fakeBinding) Sweep(_ context.Context, _ int, gone func(string) bool) (checked, removed int, err error) {
	f.sweeps++
	for _, p := range f.sweepPaths {
		checked++
		if gone(p) {
			f.removed = append(f.removed, p)
		}
	}
	return checked, len(f.removed), nil
}

func (f *fakeBinding) Stats() monitorstate.Stats { return f.stats }

func newStateMonitor(t *testing.T, b *fakeBinding, reanalyze time.Duration) *Monitor {
	t.Helper()
	m := newTestMonitor(t, time.Hour, func(string, scanner.FileIdentity) (bool, error) { return true, nil })
	m.state, m.reanalyze, m.statePath = b, reanalyze, "/var/lib/gmhost/monitor.db"
	m.table.setState(b, reanalyze, m.seed)
	return m
}

func TestReanalyzePeriod(t *testing.T) {
	cases := []struct {
		name              string
		reanalyze, period time.Duration
		want              time.Duration
		wantErr           error
	}{
		{name: "zero", period: time.Hour},
		{name: "zero without period"},
		{name: "negative", reanalyze: -time.Hour, period: time.Hour, wantErr: errReanalyzeNegative},
		{name: "without period", reanalyze: time.Hour, wantErr: errReanalyzeNeedsPeriod},
		{name: "shorter than period", reanalyze: time.Minute, period: time.Hour, wantErr: errReanalyzeTooShort},
		{name: "equal to period", reanalyze: time.Hour, period: time.Hour, want: time.Hour},
		{name: "longer", reanalyze: 168 * time.Hour, period: time.Hour, want: 168 * time.Hour},
		{name: "at the bound", reanalyze: maxReanalyzePeriod, period: time.Hour, want: maxReanalyzePeriod},
		{name: "above the bound is capped", reanalyze: math.MaxInt64, period: time.Hour, want: maxReanalyzePeriod},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conf := &config.Config{}
			conf.Monitoring.ReanalyzePeriod = sdk.Duration(tc.reanalyze)
			conf.Monitoring.Period = sdk.Duration(tc.period)
			got, err := reanalyzePeriod(conf)
			if !errors.Is(err, tc.wantErr) || got != tc.want {
				t.Errorf("reanalyzePeriod() = %v, %v; want %v, %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestStateFingerprint(t *testing.T) {
	base := func() *config.Config {
		conf := validConf(t, "/in")
		conf.Quarantine.Password = "secret"
		return conf
	}
	ref := stateFingerprint(base(), nil, "1.0.0")
	if again := stateFingerprint(base(), nil, "1.0.0"); again != ref {
		t.Fatal("fingerprint not stable")
	}
	same := map[string]func(*config.Config){
		"api token":           func(c *config.Config) { c.GMalwareAPIToken = "other" },
		"quarantine password": func(c *config.Config) { c.Quarantine.Password = "other" },
		"console api key":     func(c *config.Config) { c.Console.APIKey = "key" },
		"shutdown timeout":    func(c *config.Config) { c.ShutdownTimeout = sdk.Duration(time.Minute) },
		"configuration file":  func(c *config.Config) { c.Config = "/etc/other.yml" },
	}
	for name, mutate := range same {
		t.Run("unchanged by "+name, func(t *testing.T) {
			conf := base()
			mutate(conf)
			if stateFingerprint(conf, nil, "1.0.0") != ref {
				t.Error("fingerprint changed")
			}
		})
	}
	changed := map[string]func(*config.Config){
		"monitored paths": func(c *config.Config) { c.Paths = []string{"/other"} },
		"max file size":   func(c *config.Config) { c.MaxFileSize = "1MiB" },
		"api url":         func(c *config.Config) { c.GMalwareAPIURL = "https://other.example" },
		"reanalyze":       func(c *config.Config) { c.Monitoring.ReanalyzePeriod = sdk.Duration(time.Hour) },
	}
	for name, mutate := range changed {
		t.Run("changed by "+name, func(t *testing.T) {
			conf := base()
			mutate(conf)
			if stateFingerprint(conf, nil, "1.0.0") == ref {
				t.Error("fingerprint unchanged")
			}
		})
	}
	t.Run("changed by the version", func(t *testing.T) {
		if stateFingerprint(base(), nil, "1.0.1") == ref {
			t.Error("fingerprint unchanged")
		}
	})
	t.Run("the configuration keeps its secrets", func(t *testing.T) {
		conf := base()
		stateFingerprint(conf, nil, "1.0.0")
		if conf.Quarantine.Password != "secret" || conf.GMalwareAPIToken == "" {
			t.Errorf("secrets cleared in the configuration: %q, %q", conf.Quarantine.Password, conf.GMalwareAPIToken)
		}
	})
}

func TestStateFingerprint_plugins(t *testing.T) {
	conf := validConf(t, "/in")
	bin := filepath.Join(t.TempDir(), "plugin.so")
	if err := os.WriteFile(bin, []byte("plugin"), 0o600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(bin, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	plugins := func(rule any) []scanner.PluginConfig {
		return []scanner.PluginConfig{{Name: "p", File: bin, Config: map[string]any{"b": 1, "a": map[string]any{"rule": rule}}}}
	}
	ref := stateFingerprint(conf, plugins("x"), "1.0.0")
	if stateFingerprint(conf, plugins("x"), "1.0.0") != ref {
		t.Fatal("same plugins: fingerprint changed")
	}
	if stateFingerprint(conf, nil, "1.0.0") == ref {
		t.Error("no plugin: fingerprint unchanged")
	}
	if stateFingerprint(conf, plugins("y"), "1.0.0") == ref {
		t.Error("other plugin rule: fingerprint unchanged")
	}
	renamed := plugins("x")
	renamed[0].Name = "q"
	if stateFingerprint(conf, renamed, "1.0.0") == ref {
		t.Error("other plugin name: fingerprint unchanged")
	}
	if stateFingerprint(conf, plugins(math.NaN()), "1.0.0") == stateFingerprint(conf, plugins(math.Inf(1)), "1.0.0") {
		t.Error("values JSON refuses are not told apart")
	}
	if err := os.Chtimes(bin, stamp.Add(time.Second), stamp.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if stateFingerprint(conf, plugins("x"), "1.0.0") == ref {
		t.Error("plugin binary touched: fingerprint unchanged")
	}
	if err := os.Chtimes(bin, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if stateFingerprint(conf, plugins("x"), "1.0.0") != ref {
		t.Fatal("setup: the time was not restored")
	}
	if err := os.WriteFile(bin, []byte("plugin, replaced"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(bin, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if stateFingerprint(conf, plugins("x"), "1.0.0") == ref {
		t.Error("plugin binary of another size: fingerprint unchanged")
	}
}

func TestClearSecrets(t *testing.T) {
	type inner struct {
		Secret string `password:"true"`
		Plain  string
	}
	type outer struct {
		In     inner
		Ptr    *inner
		List   []inner
		Secret []byte `password:"true"`
		hidden string
	}
	v := outer{
		In: inner{"a", "b"}, Ptr: &inner{"c", "d"}, List: []inner{{"e", "f"}},
		Secret: []byte("g"), hidden: "h",
	}
	clearSecrets(reflect.ValueOf(&v).Elem())
	if v.In.Secret != "" || v.Ptr.Secret != "" || v.List[0].Secret != "" || v.Secret != nil {
		t.Errorf("secrets left: %+v %+v %+v", v.In, *v.Ptr, v.List)
	}
	if v.In.Plain != "b" || v.Ptr.Plain != "d" || v.List[0].Plain != "f" || v.hidden != "h" {
		t.Errorf("plain fields changed: %+v %+v %+v %q", v.In, *v.Ptr, v.List, v.hidden)
	}
}

func TestStateMaxBytes(t *testing.T) {
	cases := map[string]struct {
		tracked string
		want    int64
	}{
		"default":      {"", defaultMaxTracked * stateCapFactor},
		"set":          {"2MiB", monitorstate.MinMaxBytes * 2},
		"small":        {"512KiB", monitorstate.MinMaxBytes},
		"overflowing":  {"4EiB", math.MaxInt64},
		"unparseable":  {"lots", defaultMaxTracked * stateCapFactor},
		"16 times 1Gi": {"1GiB", 16 << 30},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			conf := &config.Config{}
			conf.Monitoring.MaxTrackedMemory = tc.tracked
			if got := stateMaxBytes(conf); got != tc.want {
				t.Errorf("stateMaxBytes(%q) = %d, want %d", tc.tracked, got, tc.want)
			}
		})
	}
}

func TestFileTable_protectedPurgeKeepsTheRecord(t *testing.T) {
	now := time.Unix(5000, 0)
	for name, end := range map[string]func(*fileTable){
		"unreadable folder": func(tab *fileTable) { tab.EndRescan([]string{"/in/a"}, false) },
		"overflow":          func(tab *fileTable) { tab.EndRescan(nil, true) },
	} {
		t.Run(name, func(t *testing.T) {
			sink := newLogSink()
			tab := newStateTable(1<<20, sink, 0)
			p := tp("a", 1)
			completeFinal(t, tab, p, ident(1), now)
			for range maxProtectedScans + 2 {
				tab.BeginRescan()
				end(tab)
			}
			if _, ok := tab.Get(p); ok {
				t.Fatal("setup: the entry must leave the table after maxProtectedScans")
			}
			if n := sink.count("delete", p); n != 0 {
				t.Errorf("%d Delete for a file the rescans could not see", n)
			}
		})
	}
}

func TestMonitor_lookupsSuspendedUntilTheNextRescan(t *testing.T) {
	const files = 20
	write := func(t *testing.T, root, prefix string) {
		t.Helper()
		for i := range files {
			writeTestFile(t, filepath.Join(root, fmt.Sprintf("%s%02d", prefix, i)))
		}
	}
	walk := func(t *testing.T, b *fakeBinding) (*Monitor, string) {
		t.Helper()
		root := t.TempDir()
		write(t, root, "f")
		m := newStateMonitor(t, b, 0)
		m.paths.Store(root, struct{}{})
		return m, root
	}
	t.Run("timeout", func(t *testing.T) {
		b := newFakeBinding()
		b.block = true
		m, root := walk(t, b)
		start := time.Now()
		m.rescan()
		if d := time.Since(start); d >= 2*lookupTimeout {
			t.Errorf("rescan of %d files took %s with a store that does not answer", files, d)
		}
		if n := b.lookups.Load(); n != 1 {
			t.Errorf("%d lookups, want 1 before the suspension", n)
		}
		b.block = false
		write(t, root, "g")
		m.rescan()
		if n := b.lookups.Load(); n != 1+files {
			t.Errorf("%d lookups, want the next rescan to read the store again", n)
		}
	})
	t.Run("failed store", func(t *testing.T) {
		b := newFakeBinding()
		b.stats.Failed = true
		m, _ := walk(t, b)
		m.rescan()
		if n := b.lookups.Load(); n != 0 {
			t.Errorf("%d lookups in a failed store", n)
		}
	})
}

func TestMonitor_recall(t *testing.T) {
	now := time.Unix(10_000_000, 0)
	p := "/in/a/f"
	rec := func(analyzed, retryAt time.Time, attempts uint8) monitorstate.Record {
		r, ok := recordOf(ident(1), analyzed, retryAt, attempts, 1)
		if !ok {
			t.Fatal("setup: record not storable")
		}
		return r
	}
	t.Run("memory mode", func(t *testing.T) {
		m := newTestMonitor(t, time.Hour, func(string, scanner.FileIdentity) (bool, error) { return true, nil })
		if m.recall(p, ident(1), true, now) {
			t.Error("handled without a store")
		}
	})
	unknown := map[string]func(*fakeBinding){
		"not found":     func(*fakeBinding) {},
		"lookup error":  func(b *fakeBinding) { b.rows[p] = rec(now, time.Time{}, 0); b.lookupErr = errors.New("boom") },
		"changed":       func(b *fakeBinding) { r := rec(now, time.Time{}, 0); r.ChangeTime++; b.rows[p] = r },
		"final now due": func(b *fakeBinding) { b.rows[p] = rec(now.Add(-2*time.Hour), time.Time{}, 0) },
	}
	for name, seed := range unknown {
		t.Run(name, func(t *testing.T) {
			b := newFakeBinding()
			seed(b)
			m := newStateMonitor(t, b, time.Hour)
			if m.recall(p, ident(1), true, now) {
				t.Error("handled, want tracked as unknown")
			}
			if _, ok := m.table.Get(p); ok {
				t.Error("recall must not track an unknown file")
			}
		})
	}
	t.Run("final not due: recalled as done", func(t *testing.T) {
		b := newFakeBinding()
		b.rows[p] = rec(now.Add(-time.Minute), time.Time{}, 0)
		m := newStateMonitor(t, b, time.Hour)
		if !m.recall(p, ident(1), true, now) {
			t.Fatal("not handled")
		}
		if f, ok := m.table.Get(p); !ok || f.phase != phaseDone || !f.retryAt.IsZero() {
			t.Errorf("entry = %+v, %t; want a final done entry", f, ok)
		}
	})
	t.Run("analysis date in the future is taken as now", func(t *testing.T) {
		b := newFakeBinding()
		b.rows[p] = rec(now.Add(365*24*time.Hour), time.Time{}, 0)
		m := newStateMonitor(t, b, time.Hour)
		if !m.recall(p, ident(1), true, now) {
			t.Fatal("not handled")
		}
		if f, _ := m.table.Get(p); f.analyzed != now.Unix() {
			t.Errorf("analyzed = %d, want %d", f.analyzed, now.Unix())
		}
	})
	t.Run("retry not due: recalled with its date", func(t *testing.T) {
		b := newFakeBinding()
		b.rows[p] = rec(now, now.Add(10*time.Minute), 3)
		m := newStateMonitor(t, b, 0)
		if !m.recall(p, ident(1), false, now) {
			t.Fatal("not handled")
		}
		if f, ok := m.table.Get(p); !ok || f.phase != phaseDone || f.retryAt.Unix() != now.Add(10*time.Minute).Unix() || f.attempts != 3 {
			t.Errorf("entry = %+v, %t", f, ok)
		}
	})
	t.Run("retry date in the future is capped", func(t *testing.T) {
		b := newFakeBinding()
		b.rows[p] = rec(now, now.Add(365*24*time.Hour), 3)
		m := newStateMonitor(t, b, 0)
		if !m.recall(p, ident(1), false, now) {
			t.Fatal("not handled")
		}
		if f, _ := m.table.Get(p); f.retryAt.After(now.Add(maxRetryDelay)) {
			t.Errorf("retryAt = %v, want at most %v", f.retryAt, now.Add(maxRetryDelay))
		}
	})
	t.Run("retry due: resumed with its counters", func(t *testing.T) {
		b := newFakeBinding()
		b.rows[p] = rec(now.Add(-time.Hour), now.Add(-time.Minute), 3)
		m := newStateMonitor(t, b, 0)
		if !m.recall(p, ident(1), true, now) {
			t.Fatal("not handled")
		}
		if f, ok := m.table.Get(p); !ok || f.phase != phaseWaiting || f.attempts != 3 || f.resource != 1 {
			t.Errorf("entry = %+v, %t; want a waiting entry with its counters", f, ok)
		}
	})
}

type statResult struct {
	info fs.FileInfo
	err  error
}

func TestMonitor_sweepState(t *testing.T) {
	tmp := t.TempDir()
	plain := filepath.Join(tmp, "f")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Lstat(plain)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.Lstat(tmp)
	if err != nil {
		t.Fatal(err)
	}
	stats := map[string]statResult{
		"/in/a/kept":     {info: file},
		"/in/a/missing":  {err: fs.ErrNotExist},
		"/in/a/folder":   {info: dir},
		"/in/a/denied":   {err: fs.ErrPermission},
		"/in/a/skipped":  {info: file},
		"/in/lost/f":     {err: fs.ErrNotExist},
		"/in/lost/sub/g": {err: fs.ErrNotExist},
		"/elsewhere/f":   {info: file},
	}
	newSwept := func(t *testing.T) (*Monitor, *fakeBinding, map[string]int) {
		b := newFakeBinding()
		for p := range stats {
			b.sweepPaths = append(b.sweepPaths, p)
		}
		m := newStateMonitor(t, b, 0)
		m.paths.Store("/in", struct{}{})
		m.skip = func(p string) bool { return strings.HasSuffix(p, "skipped") }
		calls := map[string]int{}
		m.stat = func(p string) (fs.FileInfo, error) {
			calls[p]++
			r := stats[p]
			return r.info, r.err
		}
		return m, b, calls
	}
	t.Run("removes the gone, keeps the unreadable without a stat", func(t *testing.T) {
		m, b, calls := newSwept(t)
		m.sweepState([]string{"/in/lost"}, false)
		want := map[string]bool{"/in/a/missing": true, "/in/a/folder": true, "/in/a/skipped": true, "/elsewhere/f": true}
		got := map[string]bool{}
		for _, p := range b.removed {
			got[p] = true
		}
		for p := range stats {
			if got[p] != want[p] {
				t.Errorf("%s removed = %t, want %t", p, got[p], want[p])
			}
		}
		if calls["/in/lost/f"]+calls["/in/lost/sub/g"]+calls["/elsewhere/f"] != 0 {
			t.Errorf("stat calls = %v: no stat under an unreadable folder or out of the roots", calls)
		}
	})
	t.Run("overflow: no sweep", func(t *testing.T) {
		m, b, _ := newSwept(t)
		m.sweepState(nil, true)
		if b.sweeps != 0 {
			t.Errorf("Sweep called %d times", b.sweeps)
		}
	})
	t.Run("memory mode: no sweep", func(t *testing.T) {
		m := newTestMonitor(t, time.Hour, func(string, scanner.FileIdentity) (bool, error) { return true, nil })
		m.sweepState(nil, false)
	})
}

func TestMonitor_statePressure(t *testing.T) {
	rec := recordEvents(t)
	b := newFakeBinding()
	m := newStateMonitor(t, b, 0)
	m.reportPressure(0)
	if n := len(rec.find("error", HostMonitorPressure)) + len(rec.find("error", HostMonitorStateError)); n != 0 {
		t.Fatalf("%d events for a healthy store", n)
	}

	b.stats = monitorstate.Stats{Dropped: 3, Pruned: 4096}
	m.reportPressure(0)
	errs := rec.find("error", HostMonitorPressure)
	if len(errs) != 1 || !strings.Contains(errs[0].msg, "3 analyzed file(s) could not be recorded") || !strings.Contains(errs[0].msg, "4096 records were dropped") {
		t.Fatalf("pressure events = %+v", errs)
	}
	m.reportPressure(0)
	if len(rec.find("error", HostMonitorPressure)) != 1 || len(rec.find("resolution", HostMonitorPressure)) != 1 {
		t.Errorf("unchanged counters must end the pressure: %+v", rec.records)
	}

	b.stats.Failed = true
	m.reportPressure(0)
	m.reportPressure(0)
	failed := rec.find("error", HostMonitorStateError)
	if len(failed) != 1 || !strings.Contains(failed[0].msg, m.statePath+".corrupt") {
		t.Fatalf("state errors = %+v, want one naming the .corrupt file", failed)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if n := len(rec.find("resolution", HostMonitorStateError)); n != 1 {
		t.Errorf("%d resolutions at close, want 1", n)
	}
}
