package handler

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/pkg/config"
	"github.com/glimps-re/host-connector/pkg/scanner"
	"github.com/glimps-re/rfsnotify"
)

func runningMonitor(t *testing.T, h *Handler) *Monitor {
	t.Helper()
	h.mu.RLock()
	defer h.mu.RUnlock()
	mon, _ := h.monitor.(*Monitor)
	if mon == nil {
		t.Fatal("no running monitor")
	}
	return mon
}

// runningWatcher is the watcher of the monitor h runs.
func runningWatcher(t *testing.T, h *Handler) *rfsnotify.RWatcher {
	t.Helper()
	w := runningMonitor(t, h).watcher
	if w == nil {
		t.Fatal("the running monitor has no watcher")
	}
	return w
}

// watcherClosed must only be called on a watcher expected closed: on a live
// one it adds a watch.
func watcherClosed(t *testing.T, w *rfsnotify.RWatcher) bool {
	t.Helper()
	return errors.Is(w.Add(t.TempDir()), rfsnotify.ErrClosed)
}

func pendingHandoff(h *Handler) *watchHandoff {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.handoff
}

// loadHook runs at the next load of the plugins, once; its error fails it.
type loadHook = atomic.Pointer[func(h *Handler) error]

// newHookedHandler is a running handler whose next load of the plugins runs
// the hook stored in the returned pointer, once, and fails with its error.
func newHookedHandler(t *testing.T, conf *config.Config) (*Handler, *loadHook) {
	t.Helper()
	var hook loadHook
	var h *Handler
	h = newRunningHandler(t, conf, func(hh *Handler) {
		hh.loadPlugins = func(conn *scanner.Connector, p []scanner.PluginConfig) error {
			if f := hook.Swap(nil); f != nil {
				if err := (*f)(h); err != nil {
					return err
				}
			}
			return conn.LoadPlugins(p)
		}
	})
	return h, &hook
}

// bridgedHandoff is a handoff of a real watcher whose bridge noted paths.
func bridgedHandoff(t *testing.T, paths ...string) *watchHandoff {
	t.Helper()
	w := newWatchHandoff(realWatcher(t), nil)
	for _, p := range paths {
		w.seen[p] = struct{}{}
	}
	go w.bridge()
	return w
}

func TestHandlerHandoff_reconfigurationKeepsTheWatcher(t *testing.T) {
	watched := t.TempDir()
	h := newRunningHandler(t, validConf(t, watched))
	before := runningWatcher(t, h)

	reconfigure(t, h, validConf(t, watched))
	if got := runningWatcher(t, h); got != before {
		t.Error("the next monitor must take the watcher of the closed one")
	}
	if pendingHandoff(h) != nil {
		t.Error("the handoff must be taken by the install")
	}
}

var errLoadOnce = errors.New("plugins load failure")

// An install that fails, before or after NewMonitor, keeps the watcher for
// the replay of the previous configuration. Before NewMonitor, a file written
// once the previous monitor is closed is noted by the bridge only: the replay
// must track it from the paths take returns.
func TestHandlerHandoff_replayTakesTheHandoff(t *testing.T) {
	tests := []struct {
		name     string
		failing  func(t *testing.T) *config.Config
		failLoad bool
	}{
		{name: "failure before NewMonitor", failLoad: true},
		{name: "failure after NewMonitor", failing: func(t *testing.T) *config.Config {
			return validConf(t, filepath.Join(t.TempDir(), "missing"))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recordEvents(t)
			watched := t.TempDir()
			conf := validConf(t, watched)
			// The file stays tracked, not analyzed: the submitter is not mocked.
			conf.Monitoring.ModificationDelay = sdk.Duration(time.Hour)
			h, hook := newHookedHandler(t, conf)
			before := runningWatcher(t, h)
			written := filepath.Join(watched, "x")
			failing := validConf(t, watched)
			if tt.failLoad {
				f := func(h *Handler) error {
					if err := os.WriteFile(written, []byte("x"), 0o600); err != nil {
						t.Error(err)
					}
					// h.mu is held by Configure, which runs this hook.
					waitFor(t, "the bridge to note the file", func() bool { return noted(h.handoff, written) })
					return errLoadOnce
				}
				hook.Store(&f)
			} else {
				failing = tt.failing(t)
			}

			if err := h.Configure(t.Context(), rawConf(t, failing)); err == nil {
				t.Fatal("Configure() error = nil, want a failure")
			}
			if got := h.Status(); got != sdk.Started {
				t.Fatalf("Status() = %v, want Started after the replay", got)
			}
			if got := runningWatcher(t, h); got != before {
				t.Error("the replay must take the watcher of the closed monitor")
			}
			if pendingHandoff(h) != nil {
				t.Error("the handoff must be taken by the replay")
			}
			if tt.failLoad {
				if !isTracked(runningMonitor(t, h), written) {
					t.Errorf("%s noted by the bridge is not tracked by the replayed monitor", written)
				}
			}
		})
	}
}

// A connector stopped, or whose monitor is installed without being started,
// watches nothing.
func TestHandlerHandoff_unwatchedConnectorClosesTheWatcher(t *testing.T) {
	tests := []struct {
		name   string
		stop   func(t *testing.T, h *Handler, hook *loadHook, watched string)
		status sdk.ConnectorStatus
	}{
		{name: "install that does not start", status: sdk.Started, stop: func(t *testing.T, h *Handler, _ *loadHook, watched string) {
			h.mu.Lock()
			h.wantStopped = true
			h.mu.Unlock()
			if err := h.Configure(t.Context(), rawConf(t, validConf(t, watched))); err != nil {
				t.Fatalf("Configure() error = %v", err)
			}
		}},
		{name: "signal", status: sdk.Stopped, stop: func(t *testing.T, h *Handler, _ *loadHook, _ string) {
			if _, err := h.Shutdown(t.Context(), t.Context()); err != nil {
				t.Fatalf("Shutdown() error = %v", err)
			}
		}},
		{name: "console Stop", status: sdk.Stopped, stop: func(t *testing.T, h *Handler, _ *loadHook, _ string) {
			within(t, consoleStopBound, func() error { return h.Stop(t.Context()) })
		}},
		{name: "interrupted", status: sdk.Stopped, stop: func(t *testing.T, h *Handler, hook *loadHook, watched string) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := func(*Handler) error {
				cancel()
				return errLoadOnce
			}
			hook.Store(&f)
			if err := h.Configure(ctx, rawConf(t, validConf(t, watched))); !errors.Is(err, errStopping) {
				t.Fatalf("Configure() error = %v, want errStopping", err)
			}
		}},
		{name: "replay that fails", status: sdk.Stopped, stop: func(t *testing.T, h *Handler, _ *loadHook, watched string) {
			if err := os.RemoveAll(watched); err != nil {
				t.Fatal(err)
			}
			failing := validConf(t, filepath.Join(t.TempDir(), "missing"))
			if err := h.Configure(t.Context(), rawConf(t, failing)); err == nil {
				t.Fatal("Configure() error = nil, want a failure")
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recordEvents(t)
			watched := t.TempDir()
			h, hook := newHookedHandler(t, validConf(t, watched))
			before := runningWatcher(t, h)

			tt.stop(t, h, hook, watched)
			if got := h.Status(); got != tt.status {
				t.Fatalf("Status() = %v, want %v", got, tt.status)
			}
			if pendingHandoff(h) != nil {
				t.Error("a connector that watches nothing must not keep a handoff")
			}
			if !watcherClosed(t, before) {
				t.Error("the watcher must be closed once nothing watches")
			}
		})
	}
}

// The paths the bridge noted are carried: a console Stop resumes them at the
// next Start, the signal stop counts them in its warning.
func TestHandlerHandoff_dropKeepsTheNotedPaths(t *testing.T) {
	tests := []struct {
		name     string
		console  bool
		wantWarn bool
	}{
		{name: "signal", wantWarn: true},
		{name: "console Stop", console: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureAttrs(t)
			w := bridgedHandoff(t, "/in/a")
			h := &Handler{conf: &config.Config{}, stopped: true, handoff: w}

			if tt.console {
				if err := h.Stop(t.Context()); err != nil {
					t.Fatalf("Stop() error = %v", err)
				}
			} else if _, err := h.Shutdown(t.Context(), t.Context()); err != nil {
				t.Fatalf("Shutdown() error = %v", err)
			}
			if pendingHandoff(h) != nil || len(h.carried) != 1 || h.carried[0].path != "/in/a" || !h.carried[0].examine {
				t.Errorf("handoff = %v, carried = %+v, want the noted path carried as examine", pendingHandoff(h), h.carried)
			}
			checkUnresumableWarn(t, logs, tt.wantWarn)
			if n := len(logs.find(slog.LevelWarn, handoffDroppedMsg)); n != 0 {
				t.Errorf("%d handoff warnings, want none: nothing was dropped", n)
			}
		})
	}
}

func TestHandlerHandoff_dropClosesAndRepeatIsNoop(t *testing.T) {
	w := bridgedHandoff(t)
	h := &Handler{handoff: w}
	h.dropHandoff()
	if pendingHandoff(h) != nil || !watcherClosed(t, w.watcher) {
		t.Error("dropHandoff must close the watcher and forget the handoff")
	}
	h.dropHandoff()
	if h.takeHandoff() != nil {
		t.Error("takeHandoff without a handoff must return nil")
	}
}

func openFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("cannot count the open descriptors: %v", err)
	}
	return len(entries)
}

const reconfigurations = 20

// Each reconfiguration hands a watcher over and starts a bridge: none of them
// may outlive its reconfiguration.
func TestHandlerHandoff_reconfigurationsLeakNothing(t *testing.T) {
	watched := t.TempDir()
	h := newRunningHandler(t, validConf(t, watched))
	reconfigure(t, h, validConf(t, watched))
	goroutines, fds := runtime.NumGoroutine(), openFDs(t)

	for range reconfigurations {
		reconfigure(t, h, validConf(t, watched))
	}
	// Slack for goroutines of the runtime or the test framework that come and go.
	const slack = 3
	waitFor(t, "the goroutines of the closed monitors to end", func() bool {
		return runtime.NumGoroutine() <= goroutines+slack
	})
	if got := openFDs(t); got > fds+slack {
		t.Errorf("%d descriptors open after %d reconfigurations, %d before", got, reconfigurations, fds)
	}
}
