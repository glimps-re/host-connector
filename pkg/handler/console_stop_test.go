package handler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/go-gdetect/pkg/gdetect"
	gdetectMock "github.com/glimps-re/go-gdetect/pkg/gdetect/mock"
	"github.com/glimps-re/host-connector/pkg/config"
	"github.com/glimps-re/host-connector/pkg/plugins"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

const consoleStopTimeout = 2 * time.Second

// consoleStopBound is the longest a console stop may take with
// consoleStopTimeout: the closing deadline, the grace of the plugins, a margin.
const consoleStopBound = consoleStopTimeout + plugins.CloseGrace + 500*time.Millisecond

// stuckAnalysis makes every analysis of h block, ignoring its context, until
// the end of the test: only a deadline on the closing phase ends a stop.
// started receives one value per analysis that began.
func stuckAnalysis(t *testing.T, h *Handler) (started <-chan struct{}) {
	t.Helper()
	mock, ok := h.submitter.(*gdetectMock.MockGDetectSubmitter)
	if !ok {
		t.Fatalf("submitter is %T", h.submitter)
	}
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	ch := make(chan struct{}, 64)
	block := func() {
		select {
		case ch <- struct{}{}:
		default:
		}
		<-release
	}
	mock.ExtractExpertViewURLMock = func(*gdetect.Result) (string, error) { return "", nil }
	mock.WaitForFileMock = func(context.Context, string, gdetect.WaitForOptions) (gdetect.Result, error) {
		block()
		return gdetect.Result{}, errors.New("released")
	}
	mock.GetResultBySHA256Mock = func(context.Context, string) (gdetect.Result, error) {
		block()
		return gdetect.Result{}, errors.New("released")
	}
	return ch
}

func boundedConf(t *testing.T, watched string) *config.Config {
	t.Helper()
	conf := validConf(t, watched)
	conf.ShutdownTimeout = sdk.Duration(consoleStopTimeout)
	return conf
}

func deposit(t *testing.T, dir string, n int) {
	t.Helper()
	for i := range n {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%02d.bin", i)), []byte(fmt.Sprintf("content %d", i)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func waitStarted(t *testing.T, started <-chan struct{}) {
	t.Helper()
	select {
	case <-started:
	case <-time.After(15 * time.Second):
		t.Fatal("no analysis started")
	}
}

// within runs order and fails the test when it does not return within bound.
// An order still running is left to finish once the test released the
// analyses.
func within(t *testing.T, bound time.Duration, order func() error) {
	t.Helper()
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- order() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("order failed: %v", err)
		}
		if took := time.Since(start); took > bound {
			t.Errorf("took %s, want at most %s", took, bound)
		}
	case <-time.After(bound + time.Second):
		t.Fatalf("still running after %s, want at most %s", bound+time.Second, bound)
	}
}

func TestConsoleStop_configureIsBoundedByShutdownTimeout(t *testing.T) {
	watched := t.TempDir()
	h := newRunningHandler(t, boundedConf(t, watched))
	started := stuckAnalysis(t, h)
	deposit(t, watched, 1)
	waitStarted(t, started)

	within(t, consoleStopBound, func() error {
		return h.Configure(t.Context(), rawConf(t, boundedConf(t, watched)))
	})
	if h.Status() != sdk.Started {
		t.Errorf("status %v after the reconfiguration, want Started", h.Status())
	}
}

func TestConsoleStop_stopIsBoundedByShutdownTimeout(t *testing.T) {
	watched := t.TempDir()
	h := newRunningHandler(t, boundedConf(t, watched))
	started := stuckAnalysis(t, h)
	deposit(t, watched, 1)
	waitStarted(t, started)

	within(t, consoleStopBound, func() error { return h.Stop(t.Context()) })
	if h.Status() != sdk.Stopped {
		t.Errorf("status %v after Stop, want Stopped", h.Status())
	}
}

// blockedInSubmit tells whether a goroutine waits in Connector.SubmitFile: the
// monitor hands a file over while the queue is full.
func blockedInSubmit() bool {
	buf := make([]byte, 1<<20)
	return strings.Contains(string(buf[:runtime.Stack(buf, true)]), "(*Connector).SubmitFile")
}

// waitBlockedInSubmit waits until a goroutine stays in SubmitFile across two
// looks 100 ms apart: one that is only passing through is not blocked, and the
// stack is read again at each look.
func waitBlockedInSubmit(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if blockedInSubmit() {
			time.Sleep(100 * time.Millisecond)
			if blockedInSubmit() {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the monitor never blocked in SubmitFile")
}

// A monitor goroutine blocked in SubmitFile on a full queue must not hold
// Monitor.Close, which comes before the Connector stops taking files.
func TestConsoleStop_monitorBlockedInSubmitDoesNotHoldTheStop(t *testing.T) {
	for _, order := range []string{"configure", "stop"} {
		t.Run(order, func(t *testing.T) {
			watched := t.TempDir()
			conf := boundedConf(t, watched)
			h := newRunningHandler(t, conf)
			started := stuckAnalysis(t, h)
			deposit(t, watched, conf.Workers+5)
			waitStarted(t, started)
			waitBlockedInSubmit(t)

			within(t, consoleStopBound, func() error {
				if order == "stop" {
					return h.Stop(t.Context())
				}
				return h.Configure(t.Context(), rawConf(t, boundedConf(t, watched)))
			})
		})
	}
}

func TestConsoleStop_consoleShutdownTimeoutIsIgnored(t *testing.T) {
	for name, sent := range map[string]time.Duration{"absent": 0, "other value": time.Minute} {
		t.Run(name, func(t *testing.T) {
			watched := t.TempDir()
			h := newRunningHandler(t, boundedConf(t, watched))
			pushed := validConf(t, watched)
			pushed.ShutdownTimeout = sdk.Duration(sent)
			if err := h.Configure(t.Context(), rawConf(t, pushed)); err != nil {
				t.Fatal(err)
			}
			if got := time.Duration(h.conf.ShutdownTimeout); got != consoleStopTimeout {
				t.Errorf("shutdown_timeout = %s after the console sent %s, want the local %s", got, sent, consoleStopTimeout)
			}
		})
	}
}

func TestConsoleStop_stopBounds(t *testing.T) {
	h := &Handler{conf: boundedConf(t, t.TempDir())}
	parent, cancelParent := context.WithCancel(t.Context())
	defer cancelParent()
	before := time.Now()
	drain, closing, cancel := h.stopBounds(parent)
	defer cancel()

	d, ok := drain.Deadline()
	if !ok || d.Before(before.Add(consoleStopTimeout/2)) || d.After(time.Now().Add(consoleStopTimeout/2)) {
		t.Errorf("drain deadline %v (set %v), want half of %s from now", d, ok, consoleStopTimeout)
	}
	c, ok := closing.Deadline()
	if !ok || c.Before(before.Add(consoleStopTimeout)) || c.After(time.Now().Add(consoleStopTimeout)) {
		t.Errorf("closing deadline %v (set %v), want %s from now: the plugins anchor their fallbacks on it", c, ok, consoleStopTimeout)
	}
	cancelParent()
	if drain.Err() == nil {
		t.Error("the drain must end with the context of the order")
	}
	if closing.Err() != nil {
		t.Error("the closing phase must not end with the context of the order")
	}
	cancel()
	if closing.Err() == nil {
		t.Error("cancel must release the closing phase")
	}
}

func TestConsoleStop_stopBoundsFallsBackOnAnInvalidTimeout(t *testing.T) {
	logs := captureAttrs(t)
	conf := validConf(t, t.TempDir())
	conf.ShutdownTimeout = sdk.Duration(time.Second)
	h := &Handler{conf: conf}
	before := time.Now()
	_, closing, cancel := h.stopBounds(t.Context())
	defer cancel()
	if c, ok := closing.Deadline(); !ok || c.Before(before.Add(config.DefaultShutdownTimeout)) {
		t.Errorf("closing deadline %v (set %v), want the default %s", c, ok, config.DefaultShutdownTimeout)
	}
	if len(logs.find(slog.LevelWarn, "")) == 0 {
		t.Error("no warning for an invalid shutdown_timeout")
	}

	h = &Handler{}
	_, closing, cancel = h.stopBounds(t.Context())
	defer cancel()
	if _, ok := closing.Deadline(); !ok {
		t.Error("a handler without configuration must still bound its stop")
	}
}

// A stop of the process during a Configure (the console ctx is cancelled) must
// not be taken for a configuration the connector refuses, whether it comes
// during the install of the new configuration or during the replay of the
// previous one after a failed install.
func TestConsoleStop_cancelledDuringInstallIsNotARejection(t *testing.T) {
	for name, cancelAt := range map[string]int32{"install": 1, "replay": 2} {
		t.Run(name, func(t *testing.T) { checkCancelledInstall(t, cancelAt) })
	}
}

// checkCancelledInstall fails the first cancelAt installs of the plugins after
// the start, and cancels the console ctx at the last of them.
func checkCancelledInstall(t *testing.T, cancelAt int32) {
	rec := recordEvents(t)
	var (
		armed  atomic.Bool
		loads  atomic.Int32
		cancel context.CancelFunc
	)
	load := func(conn *scanner.Connector, pcs []scanner.PluginConfig) error {
		if armed.Load() {
			n := loads.Add(1)
			if n == cancelAt {
				armed.Store(false)
				cancel()
			}
			if n <= cancelAt {
				return errors.New("install failed")
			}
		}
		return sealOnly(conn, pcs)
	}
	watched := t.TempDir()
	h := newPluginHandler(t, boundedConf(t, watched), load)

	var ctx context.Context
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	armed.Store(true)
	pushed := boundedConf(t, watched)
	pushed.Workers = 2
	err := h.Configure(ctx, rawConf(t, pushed))
	if !errors.Is(err, errStopping) {
		t.Fatalf("Configure() error = %v, want errStopping", err)
	}
	if n := loads.Load(); n != cancelAt {
		t.Errorf("%d installs, want %d: nothing is installed again once stopping", n, cancelAt)
	}
	h.remindMu.Lock()
	reminding := h.remindStop != nil
	h.remindMu.Unlock()
	if reminding {
		t.Error("a rejection reminder was started while stopping")
	}
	rec.mu.Lock()
	records := append([]eventRecord(nil), rec.records...)
	rec.mu.Unlock()
	for _, r := range records {
		if r.kind == "error" {
			t.Errorf("console event %q raised while stopping: %s", r.key, r.msg)
		}
	}
	if h.Status() != sdk.Stopped {
		t.Errorf("status %v, want Stopped: nothing runs any more", h.Status())
	}
	if h.conf.Workers != 1 {
		t.Errorf("workers = %d: the configuration not applied must not replace the running one", h.conf.Workers)
	}
}

func TestConsoleStop_logs(t *testing.T) {
	logs := captureAttrs(t)
	watched := t.TempDir()
	h := newRunningHandler(t, boundedConf(t, watched))
	if err := h.Configure(t.Context(), rawConf(t, boundedConf(t, watched))); err != nil {
		t.Fatal(err)
	}
	if len(logs.find(slog.LevelInfo, "received Configure action from connector-manager")) != 1 {
		t.Error("the receipt of Configure must be logged once at Info")
	}
	completed := logs.find(slog.LevelInfo, "Configure action completed")
	if len(completed) != 1 || !completed[0].keys["duration"] {
		t.Errorf("Configure completion = %+v, want one Info line with its duration", completed)
	}

	if err := h.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	stopped := logs.find(slog.LevelInfo, "connector stopped")
	if len(stopped) != 1 || !stopped[0].keys["duration"] {
		t.Errorf("Stop completion = %+v, want one Info line with its duration", stopped)
	}
	if n := len(logs.find(slog.LevelInfo, "Stop action completed")); n != 0 {
		t.Errorf("%d Info lines \"Stop action completed\": connector stopped already tells it", n)
	}
}

type attrLog struct {
	level slog.Level
	msg   string
	keys  map[string]bool
	vals  map[string]string
}

type attrCapture struct {
	mu   sync.Mutex
	rows []attrLog
}

func (c *attrCapture) Enabled(context.Context, slog.Level) bool { return true }
func (c *attrCapture) WithGroup(string) slog.Handler            { return c }

func (c *attrCapture) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &attrView{c: c, with: attrs}
}

func (c *attrCapture) Handle(_ context.Context, r slog.Record) error {
	return c.record(r, nil)
}

func (c *attrCapture) record(r slog.Record, with []slog.Attr) error {
	row := attrLog{level: r.Level, msg: r.Message, keys: map[string]bool{}, vals: map[string]string{}}
	for _, a := range with {
		row.keys[a.Key] = true
		row.vals[a.Key] = a.Value.String()
	}
	r.Attrs(func(a slog.Attr) bool {
		row.keys[a.Key] = true
		row.vals[a.Key] = a.Value.String()
		return true
	})
	c.mu.Lock()
	c.rows = append(c.rows, row)
	c.mu.Unlock()
	return nil
}

// find returns the rows at level whose message is msg, or every row at level
// when msg is empty.
func (c *attrCapture) find(level slog.Level, msg string) []attrLog {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []attrLog
	for _, r := range c.rows {
		if r.level == level && (msg == "" || r.msg == msg) {
			out = append(out, r)
		}
	}
	return out
}

type attrView struct {
	c    *attrCapture
	with []slog.Attr
}

func (v *attrView) Enabled(context.Context, slog.Level) bool { return true }
func (v *attrView) WithGroup(string) slog.Handler            { return v }
func (v *attrView) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &attrView{c: v.c, with: append(append([]slog.Attr(nil), v.with...), attrs...)}
}
func (v *attrView) Handle(_ context.Context, r slog.Record) error { return v.c.record(r, v.with) }

// captureAttrs replaces the package logger: a test that uses it must not run in
// parallel with another.
func captureAttrs(t *testing.T) *attrCapture {
	t.Helper()
	c := &attrCapture{}
	prev := logger
	logger = slog.New(c)
	t.Cleanup(func() { logger = prev })
	return c
}
