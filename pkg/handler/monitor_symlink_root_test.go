package handler

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/internal/pathutil"
	"github.com/glimps-re/host-connector/pkg/config"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

const symlinkRootMessage = "the watched path is a symbolic link, configure the folder it points to"

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}
}

func newSymlinkRootMonitor(t *testing.T, disableWatcher bool) *Monitor {
	t.Helper()
	cfg := Config{DisableWatcher: disableWatcher}
	if disableWatcher {
		cfg.Period = sdk.Duration(time.Hour)
	}
	m, err := NewMonitor(func(string, scanner.FileIdentity) (bool, error) { return true, nil }, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := m.Close(); e != nil {
			t.Errorf("Close() error = %v", e)
		}
	})
	return m
}

func eachWatcherMode(t *testing.T, fn func(t *testing.T, disabled bool)) {
	t.Helper()
	for _, disabled := range []bool{false, true} {
		name := "watcher"
		if disabled {
			name = "DisableFSWatcher"
		}
		t.Run(name, func(t *testing.T) { fn(t, disabled) })
	}
}

func withWatcherMode(conf *config.Config, disabled bool) *config.Config {
	if disabled {
		conf.Monitoring.DisableFSWatcher = true
		conf.Monitoring.Period = sdk.Duration(time.Hour)
	}
	return conf
}

func newLinkToDir(t *testing.T) (target, link string) {
	t.Helper()
	dir := t.TempDir()
	target = filepath.Join(dir, "real")
	if err := os.Mkdir(target, 0o750); err != nil {
		t.Fatal(err)
	}
	link = filepath.Join(dir, "link")
	symlinkOrSkip(t, target, link)
	return target, link
}

func isWatched(m *Monitor, path string) bool {
	_, ok := m.paths.Load(path)
	return ok
}

func TestMonitorAdd_symlinkRoot(t *testing.T) {
	eachWatcherMode(t, func(t *testing.T, disabled bool) {
		_, toDir := newLinkToDir(t)
		dir := filepath.Dir(toDir)
		file := filepath.Join(dir, "file.txt")
		writeTestFile(t, file)
		toFile := filepath.Join(dir, "to-file")
		broken := filepath.Join(dir, "broken")
		loop := filepath.Join(dir, "loop")
		symlinkOrSkip(t, file, toFile)
		symlinkOrSkip(t, filepath.Join(dir, "missing"), broken)
		symlinkOrSkip(t, loop, loop)

		cases := []struct {
			name string
			path string
		}{
			{"link to a folder", toDir},
			{"link to a folder with a trailing separator", toDir + string(filepath.Separator)},
			{"link to a file", toFile},
			{"broken link", broken},
			{"link to itself", loop},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				m := newSymlinkRootMonitor(t, disabled)
				err := m.Add(tc.path)
				if err == nil {
					t.Fatal("Add() error = nil, want a refusal")
				}
				abs := filepath.Clean(tc.path)
				want := "error watching " + abs + ": " + symlinkRootMessage
				if err.Error() != want {
					t.Errorf("Add() error = %q, want %q", err.Error(), want)
				}
				m.paths.Range(func(k, _ any) bool {
					t.Errorf("a refused root must not be registered, found %v", k)
					return true
				})
			})
		}
	})
}

func TestMonitorAdd_relativeSymlinkRootIsRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "real"), 0o750); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, "real", filepath.Join(dir, "link"))
	t.Chdir(dir)
	m := newSymlinkRootMonitor(t, false)
	err := m.Add("link")
	if err == nil || !strings.Contains(err.Error(), symlinkRootMessage) {
		t.Fatalf("Add() error = %v, want the symbolic link refusal", err)
	}
	if !strings.Contains(err.Error(), filepath.Join(dir, "link")) {
		t.Errorf("Add() error = %q, want the absolute path of the link", err)
	}
}

func TestMonitorAdd_realFolderBehindALinkedParentIsRefused(t *testing.T) {
	eachWatcherMode(t, func(t *testing.T, disabled bool) {
		dir := t.TempDir()
		sub := filepath.Join(dir, "real", "sub")
		if err := os.MkdirAll(sub, 0o750); err != nil {
			t.Fatal(err)
		}
		parent := filepath.Join(dir, "parent-link")
		symlinkOrSkip(t, filepath.Join(dir, "real"), parent)
		root := filepath.Join(parent, "sub")

		m := newSymlinkRootMonitor(t, disabled)
		if err := m.Add(root); !errors.Is(err, pathutil.ErrUnsafeAncestor) {
			t.Fatalf("Add() error = %v, want ErrUnsafeAncestor: the parent is a link that is not a system one", err)
		}
		if isWatched(m, root) {
			t.Error("the refused root must not be registered")
		}
	})
}

func TestMonitorAdd_regularFolderStillAccepted(t *testing.T) {
	eachWatcherMode(t, func(t *testing.T, disabled bool) {
		root := t.TempDir()
		m := newSymlinkRootMonitor(t, disabled)
		if err := m.Add(root); err != nil {
			t.Fatalf("Add() error = %v", err)
		}
		if !isWatched(m, root) {
			t.Error("root not registered")
		}
	})
}

func TestMonitorAdd_missingRootKeepsItsOwnError(t *testing.T) {
	eachWatcherMode(t, func(t *testing.T, disabled bool) {
		m := newSymlinkRootMonitor(t, disabled)
		err := m.Add(filepath.Join(t.TempDir(), "missing"))
		if err == nil {
			t.Fatal("Add() error = nil")
		}
		if strings.Contains(err.Error(), "symbolic link") {
			t.Errorf("a missing folder is not a link: %v", err)
		}
	})
}

func TestMonitorAdd_replacingTheLinkByTheFolderItPointsToIsAccepted(t *testing.T) {
	target, link := newLinkToDir(t)
	m := newSymlinkRootMonitor(t, false)
	if err := m.Add(link); err == nil {
		t.Fatal("Add(link) error = nil")
	}
	if err := m.Add(target); err != nil {
		t.Fatalf("Add(target) error = %v, want nil: this is what the message tells to do", err)
	}
}

func TestApplySymlinkRoot_startIsRefused(t *testing.T) {
	eachWatcherMode(t, func(t *testing.T, disabled bool) {
		rec := recordEvents(t)
		_, link := newLinkToDir(t)

		conf := validConf(t, link)
		if disabled {
			conf.Monitoring.DisableFSWatcher = true
			conf.Monitoring.Period = sdk.Duration(time.Hour)
		}
		h := new(Handler)
		h.stopped = true
		h.submitter = newRunningHandler(t, validConf(t, t.TempDir())).submitter
		if err := h.setup(t.Context(), conf); err == nil {
			t.Error("setup() error = nil, want the refusal on reception")
		}
		err := h.Start(t.Context())
		if err == nil {
			t.Cleanup(func() {
				if e := h.Stop(context.Background()); e != nil {
					t.Errorf("Stop() error = %v", e)
				}
			})
			t.Fatal("Start() error = nil, want a refusal")
		}
		if !strings.Contains(err.Error(), symlinkRootMessage) || !strings.Contains(err.Error(), link) {
			t.Errorf("Start() error = %q, want the link path and %q", err, symlinkRootMessage)
		}
		if got := h.Status(); got == sdk.Started {
			t.Errorf("Status() = %v, a refused start must not run", got)
		}
		if got := len(rec.find("error", HostConfigError)); got != 2 {
			t.Errorf("host-bad-config events = %d, want 2 (setup and Start)", got)
		}
		if got := len(rec.find("error", HostConfigRejected)); got != 0 {
			t.Errorf("host-config-rejected events = %d, want 0 on the start path", got)
		}
	})
}

func TestApplySymlinkRoot_reconfigurationIsRefusedAndPreviousConfigurationKept(t *testing.T) {
	eachWatcherMode(t, func(t *testing.T, disabled bool) {
		rec := recordEvents(t)
		watched := t.TempDir()
		good := withWatcherMode(validConf(t, watched), disabled)
		h := newRunningHandler(t, good)

		_, link := newLinkToDir(t)
		bad := validConf(t, link)
		bad.Monitoring = good.Monitoring

		err := h.Configure(t.Context(), rawConf(t, bad))
		if err == nil {
			t.Fatal("Configure() error = nil, want a refusal")
		}
		if !strings.Contains(err.Error(), symlinkRootMessage) || !strings.Contains(err.Error(), link) {
			t.Errorf("Configure() error = %q, want the link path and %q", err, symlinkRootMessage)
		}
		if got := h.Status(); got != sdk.Started {
			t.Errorf("Status() = %v, want Started (previous configuration resumed)", got)
		}
		if h.conf != good {
			t.Error("h.conf must be the previous configuration")
		}
		mon, ok := h.monitor.(*Monitor)
		if !ok {
			t.Fatalf("monitor is %T", h.monitor)
		}
		if !isWatched(mon, filepath.Clean(watched)) {
			t.Error("the previous root must be watched again after the rollback")
		}
		if isWatched(mon, link) {
			t.Error("the link must not be watched")
		}
		if len(rec.find("error", HostConfigRejected)) != 1 {
			t.Errorf("host-config-rejected events = %v, want exactly one", rec.find("error", HostConfigRejected))
		}
	})
}

func TestApplySymlinkRoot_stoppedConnectorRefusesOnReception(t *testing.T) {
	eachWatcherMode(t, func(t *testing.T, disabled bool) {
		recordEvents(t)
		good := withWatcherMode(validConf(t, t.TempDir()), disabled)
		h := newRunningHandler(t, good)
		if err := h.Stop(t.Context()); err != nil {
			t.Fatal(err)
		}

		_, link := newLinkToDir(t)
		broken := filepath.Join(filepath.Dir(link), "broken")
		symlinkOrSkip(t, filepath.Join(filepath.Dir(link), "missing"), broken)

		for _, root := range []string{link, broken} {
			bad := validConf(t, root)
			bad.Monitoring = good.Monitoring
			err := h.Configure(t.Context(), rawConf(t, bad))
			if err == nil {
				t.Fatalf("Configure(%s) on a stopped connector: error = nil, want a refusal", filepath.Base(root))
			}
			if !strings.Contains(err.Error(), symlinkRootMessage) || !strings.Contains(err.Error(), root) {
				t.Errorf("Configure(%s) error = %q, want the link path and %q", filepath.Base(root), err, symlinkRootMessage)
			}
			if h.conf != good {
				t.Error("h.conf must stay the previous configuration")
			}
		}
		if err := h.Start(t.Context()); err != nil {
			t.Fatalf("Start() with the previous configuration error = %v", err)
		}
		if got := h.Status(); got != sdk.Started {
			t.Errorf("Status() = %v, want Started", got)
		}
	})
}

func TestApplySymlinkRoot_stoppedConnectorRefusesRealFolderBehindLinkedParent(t *testing.T) {
	recordEvents(t)
	good := validConf(t, t.TempDir())
	h := newRunningHandler(t, good)
	if err := h.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "real", "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(dir, "parent-link")
	symlinkOrSkip(t, filepath.Join(dir, "real"), parent)
	next := validConf(t, filepath.Join(parent, "sub"))
	if err := h.Configure(t.Context(), rawConf(t, next)); !errors.Is(err, pathutil.ErrUnsafeAncestor) {
		t.Fatalf("Configure() error = %v, want ErrUnsafeAncestor: the parent is a link that is not a system one", err)
	}
	if h.conf != good {
		t.Error("h.conf must stay the previous configuration")
	}
}
