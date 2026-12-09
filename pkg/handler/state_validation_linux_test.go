//go:build linux

package handler

import (
	"crypto/sha256"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/internal/monitorstate"
)

// worldWritable is the mode of a database any account can change.
const worldWritable os.FileMode = 0o666

func TestPrepare_reanalyzePeriod(t *testing.T) {
	tests := []struct {
		name      string
		period    time.Duration
		reanalyze time.Duration
		want      time.Duration
		wantErr   error
		refused   bool
	}{
		{name: "without period", reanalyze: time.Hour, wantErr: errReanalyzeNeedsPeriod},
		{name: "shorter than the period", period: time.Hour, reanalyze: time.Minute, wantErr: errReanalyzeTooShort},
		{name: "negative", period: time.Hour, reanalyze: -time.Hour, refused: true},
		{name: "equal to the period", period: time.Hour, reanalyze: time.Hour, want: time.Hour},
		{name: "a week", period: time.Hour, reanalyze: 168 * time.Hour, want: 168 * time.Hour},
		{name: "the largest duration is capped, not refused", period: time.Hour, reanalyze: math.MaxInt64, want: maxReanalyzePeriod},
		{name: "off", period: time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conf := validConf(t, t.TempDir())
			conf.Monitoring.Period = sdk.Duration(tt.period)
			conf.Monitoring.ReanalyzePeriod = sdk.Duration(tt.reanalyze)
			p, err := new(Handler).prepare(conf)
			if tt.refused {
				if err == nil {
					t.Fatal("prepare() error = nil, want a refusal")
				}
				return
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("prepare() error = %v, want %v", err, tt.wantErr)
			}
			if err == nil && p.reanalyze != tt.want {
				t.Errorf("reanalyze = %v, want %v", p.reanalyze, tt.want)
			}
		})
	}
}

func TestPrepare_stateDBInAMonitoredPathIsRefused(t *testing.T) {
	conf := validConf(t, t.TempDir())
	conf.Monitoring.StateDB = filepath.Join(conf.Paths[0], "monitor.db")
	if _, err := new(Handler).prepare(conf); err == nil {
		t.Fatal("prepare() error = nil, want a refusal")
	}
}

func TestApply_stateDBRefusalKeepsTheRunningConnector(t *testing.T) {
	rec := recordEvents(t)
	good := validConf(t, t.TempDir())
	h := newRunningHandler(t, good)
	conn, mon := h.Conn, h.monitor

	bad := validConf(t, t.TempDir())
	bad.Monitoring.StateDB = filepath.Join(bad.Paths[0], "monitor.db")
	if err := h.Configure(t.Context(), rawConf(t, bad)); err == nil {
		t.Fatal("Configure() error = nil, want a refusal")
	}
	if h.Conn != conn || h.monitor != mon || h.state.store != nil {
		t.Error("a refused configuration must leave the running connector in place")
	}
	if n := len(rec.find("error", HostConfigRejected)); n != 1 {
		t.Errorf("%d host-config-rejected events, want 1", n)
	}
}

func TestOpenState_locationAndRights(t *testing.T) {
	sticky := os.ModeSticky | 0o777
	type setup func(t *testing.T) string
	dirWith := func(mode os.FileMode) setup {
		return func(t *testing.T) string {
			dir := t.TempDir()
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(dir, "monitor.db")
		}
	}
	refused := map[string]setup{
		"folder 0o777":               dirWith(0o777),
		"folder 0o770":               dirWith(0o770),
		"folder 0o707":               dirWith(0o707),
		"folder 1777, as /tmp is":    dirWith(sticky),
		"folder 1777 below a root":   dirWith(0o1777),
		"grandparent writable":       func(t *testing.T) string { return grandchildOf(t, 0o777) },
		"grandparent group writable": func(t *testing.T) string { return grandchildOf(t, 0o770) },
		"folder reached by a link": func(t *testing.T) string {
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(privateDir(t), link); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(link, "monitor.db")
		},
		"file is a link": func(t *testing.T) string {
			dir := privateDir(t)
			target := filepath.Join(dir, "target.db")
			if err := os.WriteFile(target, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "monitor.db")
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			return path
		},
		"file readable by others": func(t *testing.T) string {
			path := filepath.Join(privateDir(t), "monitor.db")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, worldWritable); err != nil { //nolint:gosec // G302: the loose mode is the case under test
				t.Fatal(err)
			}
			return path
		},
	}
	for name, build := range refused {
		t.Run("refused: "+name, func(t *testing.T) {
			recordEvents(t)
			path := build(t)
			conf := stateConf(t, path)
			before := dirSnapshot(t, filepath.Dir(path))
			h := new(Handler)
			t.Cleanup(h.closeState)
			if err := checkStateLocation(conf); err != nil {
				t.Fatalf("checkStateLocation() = %v: the folder rights belong to the opening", err)
			}
			b, err := h.openState(t.Context(), conf, nil)
			if !errors.Is(err, monitorstate.ErrUnsafe) || b != nil || h.state.store != nil {
				t.Fatalf("openState() = %v, %v, state %v; want ErrUnsafe and no store", b, err, h.state.store)
			}
			if after := dirSnapshot(t, filepath.Dir(path)); after != before {
				t.Errorf("the folder changed:\nbefore %s\nafter  %s", before, after)
			}
		})
	}
	t.Run("accepted: private folder created by the check, then used", func(t *testing.T) {
		recordEvents(t)
		path := filepath.Join(privateDir(t), "state", "monitor.db")
		conf := stateConf(t, path)
		if err := checkStateLocation(conf); err != nil {
			t.Fatal(err)
		}
		h := new(Handler)
		t.Cleanup(h.closeState)
		if b, err := h.openState(t.Context(), conf, nil); err != nil || b == nil {
			t.Fatalf("openState() = %v, %v", b, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Errorf("the database is %v, want private to its owner", info.Mode().Perm())
		}
	})
	t.Run("a foreign file is refused and left as it was", func(t *testing.T) {
		recordEvents(t)
		dir := privateDir(t)
		path := filepath.Join(dir, "monitor.db")
		if err := os.WriteFile(path, []byte(strings.Repeat("not a database ", 20)), 0o600); err != nil {
			t.Fatal(err)
		}
		before := dirSnapshot(t, dir)
		h := new(Handler)
		if _, err := h.openState(t.Context(), stateConf(t, path), nil); !errors.Is(err, monitorstate.ErrForeign) {
			t.Fatalf("openState() = %v, want ErrForeign", err)
		}
		if after := dirSnapshot(t, dir); after != before {
			t.Errorf("the folder changed:\nbefore %s\nafter  %s", before, after)
		}
	})
}

// grandchildOf returns the path of a database in a private folder below a
// folder of mode.
func grandchildOf(t *testing.T, mode os.FileMode) string {
	t.Helper()
	grand := t.TempDir()
	parent := filepath.Join(grand, "state")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(grand, mode); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(parent, "monitor.db")
}

// dirSnapshot describes a folder: the names, modes and contents of its files.
func dirSnapshot(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range entries {
		info, err := os.Lstat(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		sum := [32]byte{}
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(filepath.Clean(filepath.Join(dir, e.Name())))
			if err != nil {
				t.Fatal(err)
			}
			sum = sha256.Sum256(data)
		}
		b.WriteString(e.Name() + " " + info.Mode().String() + " " + string(sum[:4]) + ";")
	}
	return b.String()
}
