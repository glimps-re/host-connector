//go:build linux

package handler

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/internal/monitorstate"
	"github.com/glimps-re/host-connector/pkg/config"
)

func stateConf(t *testing.T, state string) *config.Config {
	t.Helper()
	return stateConfAt(t, filepath.Join(t.TempDir(), "in"), state)
}

func stateConfAt(t *testing.T, root, state string) *config.Config {
	t.Helper()
	conf := validConf(t, root)
	conf.WorkDir = t.TempDir()
	conf.Monitoring.StateDB = state
	return conf
}

// privateDir is t.TempDir() without the group and others rights a umask of
// 002 leaves, which the store refuses.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	private := os.FileMode(0o700)
	if err := os.Chmod(dir, private); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCheckStateLocation(t *testing.T) {
	refused := map[string]func(t *testing.T) *config.Config{
		"relative": func(t *testing.T) *config.Config { return stateConf(t, "state/monitor.db") },
		"not clean": func(t *testing.T) *config.Config {
			return stateConf(t, t.TempDir()+"/x/../monitor.db")
		},
		"in a monitored path": func(t *testing.T) *config.Config {
			conf := stateConf(t, "")
			conf.Monitoring.StateDB = filepath.Join(conf.Paths[0], "monitor.db")
			return conf
		},
		"in a monitored path reached by a link": func(t *testing.T) *config.Config {
			conf := stateConf(t, "")
			if err := os.MkdirAll(conf.Paths[0], 0o750); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(conf.Paths[0], link); err != nil {
				t.Fatal(err)
			}
			conf.Monitoring.StateDB = filepath.Join(link, "monitor.db")
			return conf
		},
		"in move.destination": func(t *testing.T) *config.Config {
			conf := stateConf(t, "")
			conf.Move.Destination = t.TempDir()
			conf.Monitoring.StateDB = filepath.Join(conf.Move.Destination, "monitor.db")
			return conf
		},
		"in the quarantine": func(t *testing.T) *config.Config {
			conf := stateConf(t, "")
			conf.Actions.Quarantine = true
			conf.Quarantine.Location = t.TempDir()
			conf.Monitoring.StateDB = filepath.Join(conf.Quarantine.Location, "monitor.db")
			return conf
		},
		"is print.location": func(t *testing.T) *config.Config {
			conf := stateConf(t, filepath.Join(t.TempDir(), "monitor.db"))
			conf.Print.Location = conf.Monitoring.StateDB
			return conf
		},
		"its journal is print.location": func(t *testing.T) *config.Config {
			conf := stateConf(t, filepath.Join(t.TempDir(), "monitor.db"))
			conf.Print.Location = conf.Monitoring.StateDB + "-wal"
			return conf
		},
		"is quarantine.registry": func(t *testing.T) *config.Config {
			conf := stateConf(t, filepath.Join(t.TempDir(), "monitor.db"))
			conf.Quarantine.Registry = conf.Monitoring.StateDB
			return conf
		},
		"under quarantine.registry": func(t *testing.T) *config.Config {
			conf := stateConf(t, "")
			conf.Quarantine.Registry = t.TempDir()
			conf.Monitoring.StateDB = filepath.Join(conf.Quarantine.Registry, "monitor.db")
			return conf
		},
		"in the private folder of the connector": func(t *testing.T) *config.Config {
			conf := stateConf(t, "")
			conf.Monitoring.StateDB = filepath.Join(conf.WorkDir, "gmhost-1234", "monitor.db")
			return conf
		},
		"is the work directory": func(t *testing.T) *config.Config {
			conf := stateConf(t, "")
			conf.Monitoring.StateDB = conf.WorkDir
			return conf
		},
		"missing grandparent": func(t *testing.T) *config.Config {
			return stateConf(t, filepath.Join(t.TempDir(), "a", "b", "monitor.db"))
		},
	}
	for name, build := range refused {
		t.Run("refused: "+name, func(t *testing.T) {
			if err := checkStateLocation(build(t)); err == nil {
				t.Error("checkStateLocation() = nil, want a refusal")
			}
		})
	}
	t.Run("missing grandparent: nothing created", func(t *testing.T) {
		dir := t.TempDir()
		if err := checkStateLocation(stateConf(t, filepath.Join(dir, "a", "b", "monitor.db"))); err == nil {
			t.Fatal("accepted")
		}
		if _, err := os.Lstat(filepath.Join(dir, "a")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("Lstat(a) = %v, want nothing created", err)
		}
	})
	t.Run("missing parent created 0o750", func(t *testing.T) {
		parent := filepath.Join(t.TempDir(), "state")
		if err := checkStateLocation(stateConf(t, filepath.Join(parent, "monitor.db"))); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(parent)
		if err != nil || !info.IsDir() || info.Mode().Perm()&^0o750 != 0 {
			t.Errorf("parent = %v, %v; want a folder within 0o750", info, err)
		}
	})
	t.Run("accepted beside the private folders in work_dir", func(t *testing.T) {
		conf := stateConf(t, "")
		conf.Monitoring.StateDB = filepath.Join(conf.WorkDir, "monitor.db")
		if err := checkStateLocation(conf); err != nil {
			t.Error(err)
		}
	})
	t.Run("accepted beside print.location and quarantine.registry", func(t *testing.T) {
		dir := t.TempDir()
		conf := stateConf(t, filepath.Join(dir, "monitor.db"))
		conf.Print.Location = filepath.Join(dir, "report.log")
		conf.Quarantine.Registry = filepath.Join(dir, "registry.db")
		if err := checkStateLocation(conf); err != nil {
			t.Error(err)
		}
	})
	t.Run("empty: nothing checked", func(t *testing.T) {
		if err := checkStateLocation(stateConf(t, "")); err != nil {
			t.Error(err)
		}
	})
}

// fakeStore is a stateStore that is corrupt.
type fakeStore struct {
	closed, binds int
}

func (f *fakeStore) Bind(context.Context, [32]byte) (*monitorstate.Binding, error) {
	f.binds++
	return nil, errors.New("failed")
}
func (f *fakeStore) Stats() monitorstate.Stats { return monitorstate.Stats{Failed: true} }
func (f *fakeStore) Recovered() string         { return "" }
func (f *fakeStore) Close() error              { f.closed++; return nil }

func TestHandler_openState(t *testing.T) {
	ctx := t.Context()
	recordEvents(t)
	newPath := func(t *testing.T) string { return filepath.Join(privateDir(t), "monitor.db") }

	t.Run("empty: memory mode", func(t *testing.T) {
		h := new(Handler)
		b, err := h.openState(ctx, stateConf(t, ""), nil)
		if err != nil || b != nil || h.state.store != nil {
			t.Errorf("openState() = %v, %v, state %v", b, err, h.state.store)
		}
	})
	t.Run("kept while the path does not change, replaced when it does", func(t *testing.T) {
		h := new(Handler)
		t.Cleanup(h.closeState)
		first := newPath(t)
		conf := stateConf(t, first)
		if b, err := h.openState(ctx, conf, nil); err != nil || b == nil {
			t.Fatalf("openState() = %v, %v", b, err)
		}
		kept := h.state.store
		if _, err := h.openState(ctx, conf, nil); err != nil || h.state.store != kept {
			t.Fatalf("same path: store replaced (%v)", err)
		}
		second := newPath(t)
		if _, err := h.openState(ctx, stateConf(t, second), nil); err != nil || h.state.store == kept || h.state.path != second {
			t.Fatalf("new path: store kept (%v)", err)
		}
		// The first store is closed: its lock is free.
		// Typed as the interface: contextcheck flags Store.Close, which
		// takes no context, when called on *monitorstate.Store.
		var s stateStore
		s, err := monitorstate.Open(ctx, monitorstate.Options{Path: first, MaxBytes: monitorstate.MinMaxBytes})
		if err != nil {
			t.Fatalf("the replaced store was not closed: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := h.openState(ctx, stateConf(t, ""), nil); err != nil || h.state.store != nil {
			t.Fatalf("state_db cleared: store kept (%v)", err)
		}
	})
	t.Run("replaced when the cap changes", func(t *testing.T) {
		h := new(Handler)
		t.Cleanup(h.closeState)
		conf := stateConf(t, newPath(t))
		if _, err := h.openState(ctx, conf, nil); err != nil {
			t.Fatal(err)
		}
		kept := h.state.store
		conf.Monitoring.MaxTrackedMemory = "64MiB"
		if _, err := h.openState(ctx, conf, nil); err != nil || h.state.store == kept || h.state.max != stateMaxBytes(conf) {
			t.Fatalf("new cap: store kept or cap %d not applied (%v)", h.state.max, err)
		}
	})
	t.Run("a failed store is closed and opened again", func(t *testing.T) {
		h := new(Handler)
		t.Cleanup(h.closeState)
		path := newPath(t)
		failed := &fakeStore{}
		conf := stateConf(t, path)
		h.state = openStore{store: failed, path: path, max: stateMaxBytes(conf)}
		b, err := h.openState(ctx, conf, nil)
		if err != nil || b == nil || failed.closed != 1 || failed.binds != 0 || h.state.store == stateStore(failed) {
			t.Errorf("openState() = %v, %v; closed %d, bound %d; want closed once, never bound", b, err, failed.closed, failed.binds)
		}
	})
	t.Run("a store used by another process refuses the configuration", func(t *testing.T) {
		path := newPath(t)
		var other stateStore // see s above: contextcheck
		other, err := monitorstate.Open(ctx, monitorstate.Options{Path: path, MaxBytes: monitorstate.MinMaxBytes})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := other.Close(); err != nil {
				t.Error(err)
			}
		})
		h := new(Handler)
		if _, err := h.openState(ctx, stateConf(t, path), nil); !errors.Is(err, monitorstate.ErrLocked) || h.state.store != nil {
			t.Errorf("openState() = %v, state %v; want ErrLocked and no store", err, h.state.store)
		}
	})
	t.Run("a foreign file refuses the configuration", func(t *testing.T) {
		path := newPath(t)
		if err := os.WriteFile(path, []byte(strings.Repeat("not a database ", 10)), 0o600); err != nil {
			t.Fatal(err)
		}
		h := new(Handler)
		if _, err := h.openState(ctx, stateConf(t, path), nil); !errors.Is(err, monitorstate.ErrForeign) {
			t.Errorf("openState() = %v, want ErrForeign", err)
		}
	})
}
