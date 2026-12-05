//go:build linux && (e2e || e2e_core)

package core

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

const (
	sessionsCut  = 6
	stopTimeout  = 2 * time.Second
	stopAckBound = stopTimeout + 3*time.Second
)

// A configuration push with open sessions, while the generator outlasts the
// stop (the slowreport plugin blocks until the stop ends it), is acknowledged
// in bound, the reports are JSON with one console WARN per session, and no
// session-report-fallback is raised.
func TestE2E_pushWithOpenSessionsWritesJSONWithOneWarnPerSession(t *testing.T) {
	gm := gmalware.New(t)
	slow := filepath.Join(t.TempDir(), "slowreport.so")
	if err := harness.GoBuild(harness.RepoRoot(t), slow, "-buildmode=plugin", "./test/internal/fixtures/slowreport"); err != nil {
		t.Fatal(err)
	}
	in := startLoaded(t, gm, "", func(o *harness.Options) {
		o.PluginFiles = map[string]string{"report": slow}
		o.Timeout = stopTimeout.String()
	})
	users := make([]string, sessionsCut)
	for i := range users {
		users[i] = fmt.Sprintf("user%02d", i)
		content := []byte("first of " + users[i])
		in.Expect.CrashLost(content)
		dropFor(t, in, users[i], "first.txt", content)
	}
	in.WaitFor(t, "every file delivered", func() bool {
		return !slices.ContainsFunc(users, func(u string) bool { return !deliveredFor(in, u, "first.txt") })
	})

	in.Console.SetConfig(in.WithConf(t, nil))
	ackErr, took := pushAndTime(t, in, "update-config", 3*stopAckBound)
	sum, found := lastStopSummary(in)
	if !found {
		t.Fatal("no \"sessions closed at stop\" line: the session plugin was not closed")
	}
	var jsonN, other int
	for _, u := range users {
		for _, f := range reportsOf(t, in, u) {
			if strings.HasSuffix(f, ".json") {
				jsonN++
			} else {
				other++
			}
		}
	}
	warns := 0
	for _, raw := range in.Console.EventsOfType("log") {
		var ev struct{ Level, Message string }
		if json.Unmarshal(raw, &ev) == nil && strings.EqualFold(ev.Level, "warn") && strings.Contains(ev.Message, "reported as JSON: the stop left no time to generate its report") {
			warns++
		}
	}
	t.Logf("ack %q in %s (shutdown_timeout %s); stop summary %+v: %d JSON, %d PDF, %d console WARN, error events %v",
		ackErr, took.Round(time.Millisecond), stopTimeout, sum, jsonN, other, warns, in.Console.ErrorTypes())
	if ackErr != "" || took > stopAckBound {
		t.Errorf("ack %q after %s, want no error within %s", ackErr, took, stopAckBound)
	}
	if sum.Sessions != sessionsCut {
		t.Errorf("%d sessions closed at stop, want %d", sum.Sessions, sessionsCut)
	}
	if jsonN == 0 {
		t.Error("the stop left time for every PDF: the scenario does not exercise the cut, raise sessionsCut")
	}
	if jsonN != warns {
		t.Errorf("%d JSON reports but %d console WARN: README says one per session reported as JSON", jsonN, warns)
	}
	if sum.Written != jsonN+other {
		t.Errorf("%d reports on disk, summary says %d written", jsonN+other, sum.Written)
	}
	if slices.Contains(in.Console.ErrorTypes(), "session-report-fallback") {
		t.Error("session-report-fallback raised")
	}
}
