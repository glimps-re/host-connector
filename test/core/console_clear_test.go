//go:build linux && (e2e || e2e_core)

package core

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

const (
	clearDelay = 2 * time.Second
	// backlogTick bounds the first check without backlog.
	backlogTick = 5 * time.Second
	// backlogMargin covers the resolution reaching the console after the check.
	backlogMargin = 2 * time.Second
	pollMargin    = 500 * time.Millisecond
)

var sessionErrorTypes = []string{"session-report-fallback", "session-report-lost", "session-report-backlog", "session-spool-error", "session-report-pending"}

// resolvedAt records when each error type was first seen resolved.
type resolvedAt map[string]time.Time

func (r resolvedAt) update(in *harness.Instance) {
	for _, typ := range in.Console.ResolvedTypes() {
		if _, ok := r[typ]; !ok {
			r[typ] = time.Now()
		}
	}
}

func (r resolvedAt) watch(in *harness.Instance, d time.Duration) {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		r.update(in)
	}
}

func seededSessionInstance(t *testing.T) *harness.Instance {
	t.Helper()
	gm := gmalware.New(t)
	in := harness.Start(t, gm, harness.Options{
		Agent:   true,
		Plugins: map[string]map[string]any{"report": {}, "session": {"delay": clearDelay.String()}},
	})
	in.WaitMonitoring(t)
	seed := map[string]string{}
	for _, typ := range sessionErrorTypes {
		seed[typ] = "seeded " + typ
	}
	in.Console.SeedUnresolved(seed)
	return in
}

// The errors seeded before a restart clear as the
// README says (the old version never cleared them: tmp/t164-old.log).
func TestE2E_seededSessionErrorsClearAsDocumented(t *testing.T) {
	in := seededSessionInstance(t)
	in.RestartIdle(t, nil)
	started := time.Now()
	got := resolvedAt{}
	served := in.Console.TasksServed()
	in.WaitFor(t, "two polls", func() bool { return in.Console.TasksServed() >= served+2 })

	got.watch(in, backlogTick+3*time.Second)
	t.Logf("after restart, idle %s: resolved %v", time.Since(started).Round(time.Second), got.keys())
	at, ok := got["session-report-backlog"]
	if !ok || at.Sub(started) > backlogTick+backlogMargin {
		t.Errorf("README: session-report-backlog clears at the first check (at most %s) without backlog: resolved %v (%v)", backlogTick, ok, at.Sub(started))
	}
	for _, typ := range []string{"session-report-fallback", "session-report-lost", "session-spool-error"} {
		if _, ok := got[typ]; ok {
			t.Errorf("%s resolved before any write or report", typ)
		}
	}

	drop := time.Now()
	in.Expect.CrashLost([]byte("content of a session"))
	dropFor(t, in, "tom", "a.txt", []byte("content of a session"))
	in.WaitFor(t, "a session report", func() bool { got.update(in); return len(reportsOf(t, in, "tom")) > 0 })
	reportAt := time.Now()
	got.watch(in, 4*time.Second)
	for typ, at := range got {
		t.Logf("%-26s resolved %6s after the drop (report at %s)", typ, at.Sub(drop).Round(100*time.Millisecond), reportAt.Sub(drop).Round(100*time.Millisecond))
	}
	for _, typ := range sessionErrorTypes {
		if _, ok := got[typ]; !ok {
			t.Errorf("README: %s should be cleared, resolved: %v", typ, got.keys())
		}
	}
	if at, ok := got["session-spool-error"]; ok && at.After(reportAt) {
		t.Errorf("session-spool-error resolved %s after the report: README says at the first successful write", at.Sub(reportAt))
	}
	for _, typ := range []string{"session-report-fallback", "session-report-lost"} {
		if at, ok := got[typ]; ok && at.Before(reportAt.Add(-pollMargin)) {
			t.Errorf("%s resolved %s before the report", typ, reportAt.Sub(at))
		}
	}
	if reports := reportsOf(t, in, "tom"); !strings.HasSuffix(reports[0], ".pdf") {
		t.Errorf("report %v is not a PDF", reports)
	}
}

func (r resolvedAt) keys() []string {
	ks := make([]string, 0, len(r))
	for k := range r {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	return ks
}
