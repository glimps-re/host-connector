//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk/events"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

var allSessionEvents = []string{fallbackEvent, lostEvent, backlogEvent, spoolEvent, pendingEvent}

// recordingNotifier is what the SDK handler sends its events to.
type recordingNotifier struct {
	mu          sync.Mutex
	errors      []events.ErrorEventType
	resolutions [][]events.ErrorEventType
}

func (n *recordingNotifier) Notify(_ context.Context, event any) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch e := event.(type) {
	case events.ErrorEvent:
		n.errors = append(n.errors, e.Type)
	case events.ResolutionEvent:
		n.resolutions = append(n.resolutions, e.Types)
	}
	return nil
}

func (n *recordingNotifier) resolved(key string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	count := 0
	for _, types := range n.resolutions {
		for _, ty := range types {
			if string(ty) == key {
				count++
			}
		}
	}
	return count
}

func (n *recordingNotifier) total() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.errors) + len(n.resolutions)
}

// resolutionRun is a plugin started through Init, over a real SDK event
// handler seeded with the unresolved errors a console reports at a restart.
type resolutionRun struct {
	p        *SessionPlugin
	notifier *recordingNotifier
	root     string
	gen      uint64

	mu           sync.Mutex
	raisedCalls  map[string]int
	resolveCalls map[string]int
}

func startResolutionRun(t *testing.T, seeded []string, generate plugins.GenerateReport) *resolutionRun {
	t.Helper()
	prev := previousRunWait
	previousRunWait = 150 * time.Millisecond
	t.Cleanup(func() { previousRunWait = prev })

	unresolved := map[events.ErrorEventType]string{}
	for _, key := range seeded {
		unresolved[events.ErrorEventType(key)] = "raised before the restart"
	}
	r := &resolutionRun{notifier: &recordingNotifier{}, root: t.TempDir(), raisedCalls: map[string]int{}, resolveCalls: map[string]int{}}
	handler := events.NewHandler(r.notifier, slog.LevelInfo, unresolved, nil)

	hcc := newMockHCC(t)
	hcc.WorkDir = filepath.Join(t.TempDir(), "gmhost-x")
	hcc.GenerateReportFunc = generate
	hcc.NotifyErrorFunc = func(ctx context.Context, key string, err error) {
		r.mu.Lock()
		r.raisedCalls[key]++
		r.mu.Unlock()
		if e := handler.NotifyError(ctx, events.ErrorEventType(key), err); e != nil {
			t.Errorf("NotifyError(%s) = %v", key, e)
		}
	}
	hcc.NotifyResolutionFunc = func(ctx context.Context, key, message string) {
		r.mu.Lock()
		r.resolveCalls[key]++
		r.mu.Unlock()
		if e := handler.NotifyResolution(ctx, message, events.ErrorEventType(key)); e != nil {
			t.Errorf("NotifyResolution(%s) = %v", key, e)
		}
	}
	cfg := &Config{
		ReportTimeout: time.Minute, MaxDuration: 24 * time.Hour, MaxSpoolSize: "1GiB", InflightTimeout: 24 * time.Hour,
		Depth: 1, RootFolder: r.root, Delay: 1, Exports: []string{t.TempDir()},
	}
	r.p = &SessionPlugin{tickEvery: time.Hour}
	if err := r.p.Init(cfg, hcc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := r.p.Close(ctx); err != nil {
			t.Errorf("Close = %v", err)
		}
	})
	r.gen = r.p.runGeneration()
	return r
}

func (r *resolutionRun) deposit(user, name string) {
	file := filepath.Join(r.root, user, name)
	r.p.OnStartScanFile(file, "h-"+name)
	r.p.OnFileScanned(file, "h-"+name, datamodel.Result{})
	r.p.OnReport(&datamodel.Report{Filename: file, SHA256: "h-" + name})
}

func (r *resolutionRun) tick(t *testing.T) {
	t.Helper()
	r.p.checkSessions(t.Context(), r.gen)
}

func (r *resolutionRun) raised(key string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.raisedCalls[key]
}

func (r *resolutionRun) resolved(key string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.resolveCalls[key]
}

func failingGenerator(context.Context, datamodel.ScanContext, iter.Seq2[datamodel.Report, error]) (plugins.GeneratedReport, error) {
	return plugins.GeneratedReport{}, errors.New("no browser")
}

func TestResolutions_aFreshRunResolvesEachSeededEventOnce(t *testing.T) {
	r := startResolutionRun(t, allSessionEvents, workingGenerator)
	for i := range 20 {
		for j := range 3 {
			r.deposit(fmt.Sprintf("user%d", i*3+j), "a.txt")
		}
		r.tick(t)
	}
	for _, key := range allSessionEvents {
		if got := r.resolved(key); got != 1 {
			t.Errorf("%s resolved %d times by the plugin, want once per run", key, got)
		}
		if got := r.notifier.resolved(key); got != 1 {
			t.Errorf("%s resolution reached the console %d times, want once", key, got)
		}
		if got := r.raised(key); got != 0 {
			t.Errorf("%s raised %d times with a healthy run, want 0", key, got)
		}
	}
}

func TestResolutions_nothingUnresolvedSendsNothing(t *testing.T) {
	r := startResolutionRun(t, nil, workingGenerator)
	for i := range 20 {
		for j := range 3 {
			r.deposit(fmt.Sprintf("user%d", i*3+j), "a.txt")
		}
		r.tick(t)
	}
	if n := r.notifier.total(); n != 0 {
		t.Errorf("the notifier got %d events, want 0", n)
	}
	for _, key := range allSessionEvents {
		if got := r.resolved(key); got != 1 {
			t.Errorf("%s resolved %d times by the plugin, want once per run even when the SDK drops it", key, got)
		}
	}
}

// With a generator that fails, the JSON report is the first report written: it
// resolves session-report-lost, not session-report-fallback.
func TestResolutions_aJSONReportResolvesTheLostEvent(t *testing.T) {
	r := startResolutionRun(t, allSessionEvents, failingGenerator)
	r.deposit("tom", "a.txt")
	r.tick(t)
	if got := r.notifier.resolved(lostEvent); got != 1 {
		t.Errorf("%s resolved %d times after a JSON report, want once", lostEvent, got)
	}
	if got := r.resolved(fallbackEvent); got != 0 {
		t.Errorf("%s resolved %d times though the generator failed, want 0", fallbackEvent, got)
	}
	if got := r.raised(fallbackEvent); got != 1 {
		t.Errorf("%s raised %d times, want once", fallbackEvent, got)
	}
}

// A failure of the first report of a run raises the event even though the
// plugin does not know yet whether the console holds it.
func TestResolutions_aFailureBeforeAnySuccessIsRaised(t *testing.T) {
	r := startResolutionRun(t, nil, failingGenerator)
	r.deposit("tom", "a.txt")
	r.tick(t)
	if got := r.raised(fallbackEvent); got != 1 {
		t.Errorf("%s raised %d times, want once", fallbackEvent, got)
	}
	r.deposit("jerry", "a.txt")
	r.tick(t)
	if got := r.raised(fallbackEvent); got != 1 {
		t.Errorf("%s raised %d times after a second failure, want once", fallbackEvent, got)
	}
}

// A report lost raises the event, and the next report written resolves it, in
// the run that raised it.
func TestResolutions_aLostReportIsResolvedByTheNextReportWritten(t *testing.T) {
	r := startResolutionRun(t, nil, workingGenerator)
	var lost lostSessions
	lost.add("tom")
	r.p.notifyLost(t.Context(), lost)
	if got := r.raised(lostEvent); got != 1 {
		t.Fatalf("%s raised %d times, want once", lostEvent, got)
	}
	r.deposit("jerry", "a.txt")
	r.tick(t)
	if got := r.notifier.resolved(lostEvent); got != 1 {
		t.Errorf("%s resolved %d times, want once", lostEvent, got)
	}
	r.deposit("spike", "a.txt")
	r.tick(t)
	if got := r.resolved(lostEvent); got != 1 {
		t.Errorf("%s resolved %d times by the plugin after a second report, want once", lostEvent, got)
	}
}

// The first healthy tick resolves the backlog, only after it left maxClosing.
func TestResolutions_theBacklogIsResolvedAtTheFirstHealthyTick(t *testing.T) {
	r := startResolutionRun(t, []string{backlogEvent}, workingGenerator)
	if got := r.resolved(backlogEvent); got != 0 {
		t.Fatalf("%s resolved %d times before any tick, want 0", backlogEvent, got)
	}
	r.tick(t)
	if got := r.notifier.resolved(backlogEvent); got != 1 {
		t.Errorf("%s resolved %d times at the first tick, want once", backlogEvent, got)
	}
	for range 20 {
		r.tick(t)
	}
	if got := r.resolved(backlogEvent); got != 1 {
		t.Errorf("%s resolved %d times over 21 ticks, want once", backlogEvent, got)
	}
}

// brokenSpool makes the spool folder a regular file, as a disk that cannot be
// written: no spool can be created any more.
func (r *resolutionRun) brokenSpool(t *testing.T) {
	t.Helper()
	dir := r.p.spoolDir()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A spool that keeps failing never resolves session-spool-error, which is raised
// once.
func TestResolutions_aSpoolThatKeepsFailingIsNeverResolved(t *testing.T) {
	r := startResolutionRun(t, []string{spoolEvent}, workingGenerator)
	r.brokenSpool(t)
	for i := range 3 {
		r.deposit(fmt.Sprintf("user%d", i), "a.txt")
	}
	if got := r.raised(spoolEvent); got != 1 {
		t.Errorf("%s raised %d times, want once", spoolEvent, got)
	}
	if got := r.resolved(spoolEvent); got != 0 {
		t.Errorf("%s resolved %d times while the disk keeps failing, want 0", spoolEvent, got)
	}
	for range 5 {
		r.tick(t)
	}
	if got := r.resolved(spoolEvent); got != 0 {
		t.Errorf("%s resolved %d times by ticks, want 0: only a write to disk resolves it", spoolEvent, got)
	}
}

// A first spool failure of a run is raised even when the console did not hold
// the event, and the first write that reaches the disk resolves it.
func TestResolutions_aSpoolFailureIsRaisedThenResolvedByTheNextWrite(t *testing.T) {
	r := startResolutionRun(t, nil, workingGenerator)
	r.brokenSpool(t)
	r.deposit("tom", "a.txt")
	if got := r.raised(spoolEvent); got != 1 {
		t.Fatalf("%s raised %d times, want once", spoolEvent, got)
	}
	if err := os.Remove(r.p.spoolDir()); err != nil {
		t.Fatal(err)
	}
	r.deposit("jerry", "a.txt")
	if got := r.notifier.resolved(spoolEvent); got != 1 {
		t.Errorf("%s resolved %d times after a write to disk, want once", spoolEvent, got)
	}
}

func TestResolveEvent_aEndedContextKeepsTheGatePending(t *testing.T) {
	r := startResolutionRun(t, []string{backlogEvent}, workingGenerator)
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	r.p.resolveEvent(ended, &r.p.backlog, backlogEvent, "done")
	if got := r.resolved(backlogEvent); got != 0 || !r.p.backlog.pending() {
		t.Fatalf("an ended ctx sent %d resolutions, pending = %v, want 0 and pending", got, r.p.backlog.pending())
	}
	for range 3 {
		r.p.resolveEvent(t.Context(), &r.p.backlog, backlogEvent, "done")
	}
	if got := r.resolved(backlogEvent); got != 1 {
		t.Errorf("live calls sent %d resolutions, want exactly one", got)
	}
	if got := r.notifier.resolved(backlogEvent); got != 1 {
		t.Errorf("the console got %d resolutions, want one", got)
	}
}

func TestResolveEvent_noConnectorSendsNothing(t *testing.T) {
	var p SessionPlugin
	p.backlog.arm()
	p.resolveEvent(t.Context(), &p.backlog, backlogEvent, "done")
	if !p.backlog.pending() {
		t.Error("the gate was resolved without a connector")
	}
}
