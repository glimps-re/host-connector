//go:build linux && (e2e || e2e_core)

package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

const (
	reconfigureTimeout = 4 * time.Second
	// ackBound is the longest the acknowledgement of a reconfiguration may take
	// with reconfigureTimeout, polls of the fake console included.
	ackBound = reconfigureTimeout + 3*time.Second
	// slowService is how long the fake service holds a result: longer than a
	// stop, short enough for the fake to close at the end of the test.
	slowService  = 10 * time.Second
	sessionUsers = 10
	queuedPerOne = 5
)

func dropFor(t *testing.T, in *harness.Instance, user, name string, content []byte) {
	t.Helper()
	dir := filepath.Join(in.Input, user)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	harness.Write(t, filepath.Join(dir, name), content)
}

func deliveredFor(in *harness.Instance, user, name string) bool {
	_, err := os.Stat(filepath.Join(in.Output, user, name))
	return err == nil
}

func logCount(in *harness.Instance, msg string) int {
	return strings.Count(in.Stderr.String(), `"msg":"`+msg+`"`)
}

// pushAndTime pushes the task and returns the error text of its acknowledgement
// and how long the acknowledgement took; it fails when none comes within limit.
func pushAndTime(t *testing.T, in *harness.Instance, action string, limit time.Duration) (ackErr string, took time.Duration) {
	t.Helper()
	start := time.Now()
	id := in.Console.Push(t, action, nil)
	for time.Since(start) < limit {
		if errText, acked := in.Console.Ack(id); acked {
			return errText, time.Since(start)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s not acknowledged after %s (want at most %s): the console task is stuck", action, time.Since(start).Round(time.Millisecond), limit)
	return "", 0
}

type stopSummary struct {
	Sessions, Written, Kept, Failures int
}

// lastStopSummary reads the last "sessions closed at stop" line of the log.
func lastStopSummary(in *harness.Instance) (s stopSummary, found bool) {
	for line := range strings.SplitSeq(in.Stderr.String(), "\n") {
		var l struct {
			Msg      string `json:"msg"`
			Sessions int    `json:"sessions"`
			Written  int    `json:"reports_written"`
			Kept     int    `json:"kept"`
			Failures int    `json:"failures"`
		}
		if json.Unmarshal([]byte(line), &l) == nil && l.Msg == "sessions closed at stop" {
			s, found = stopSummary{l.Sessions, l.Written, l.Kept, l.Failures}, true
		}
	}
	return s, found
}

func reportsOf(t *testing.T, in *harness.Instance, user string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(in.Export, user, datamodel.SessionReportPrefix+"*"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// startLoaded starts an agent that watches without pre_scan, with a report
// plugin (the template of which is the default one when template is empty) and
// sessions that stay open. Each tune changes the options before the start.
func startLoaded(t *testing.T, gm *gmalware.GMalware, template string, tune ...func(*harness.Options)) *harness.Instance {
	t.Helper()
	report := map[string]any{}
	if template != "" {
		report["template_path"] = template
	}
	opt := harness.Options{
		Agent:   true,
		Timeout: reconfigureTimeout.String(),
		Config:  map[string]any{"monitoring": map[string]any{"prescan": false, "modification_delay": "1s"}},
		Plugins: map[string]map[string]any{"report": report, "session": {"delay": "1h"}},
	}
	for _, f := range tune {
		f(&opt)
	}
	in := harness.Start(t, gm, opt)
	in.WaitMonitoring(t)
	return in
}

// openSessions drops a first file for n users, waits for it to be delivered and
// for the n sessions to be open, and returns the users.
func openSessions(t *testing.T, in *harness.Instance, n int) []string {
	t.Helper()
	users := make([]string, n)
	for i := range users {
		users[i] = fmt.Sprintf("user%02d", i)
		content := []byte("first of " + users[i])
		in.Expect.CrashLost(content)
		dropFor(t, in, users[i], "first.txt", content)
	}
	in.WaitFor(t, "every first file delivered", func() bool {
		return !slices.ContainsFunc(users, func(u string) bool { return !deliveredFor(in, u, "first.txt") })
	})
	in.WaitFor(t, "every session open", func() bool { return logCount(in, "new session created") >= n })
	return users
}

// pushAcked pushes the console action and requires its acknowledgement in
// bound without error.
func pushAcked(t *testing.T, in *harness.Instance, action string) {
	t.Helper()
	ackErr, took := pushAndTime(t, in, action, 3*ackBound)
	t.Logf("%s acknowledged in %s", action, took.Round(time.Millisecond))
	if ackErr != "" || took > ackBound {
		t.Fatalf("%s acknowledged after %s with %q, want at most %s and no error", action, took, ackErr, ackBound)
	}
}

// reconfigureUnderLoad opens sessionUsers sessions, queues queuedPerOne files
// per session behind a slow service, pushes update-config and checks what a
// bounded reconfiguration owes: an acknowledgement within shutdown_timeout +
// 3 s, every session written, kept or counted lost and logged, no fallback event for
// what the stop cut, and every cut file analyzed again without prescan.
//
// The files it drops are declared lost by crash: a session the stop could not
// report leaves its delivered files with no report, which is counted and logged.
// Every dropped file is analyzed again: the next monitor takes over the watcher,
// so even a file the old monitor had not seen yet is found.
func reconfigureUnderLoad(t *testing.T, gm *gmalware.GMalware, in *harness.Instance) {
	t.Helper()

	users := openSessions(t, in, sessionUsers)

	gm.DelayResults(slowService)
	submitted := gm.Submitted.Load()
	for _, u := range users {
		for j := range queuedPerOne {
			content := fmt.Appendf(nil, "queued %d of %s", j, u)
			in.Expect.CrashLost(content)
			dropFor(t, in, u, fmt.Sprintf("queued%d.txt", j), content)
		}
	}
	in.WaitFor(t, "analyses in flight", func() bool { return gm.Submitted.Load() > submitted })

	in.Console.SetConfig(in.WithConf(t, nil))
	ackErr, took := pushAndTime(t, in, "update-config", 3*ackBound)
	t.Logf("update-config acknowledged in %s", took.Round(time.Millisecond))
	if ackErr != "" {
		t.Fatalf("update-config refused: %s", ackErr)
	}
	if took > ackBound {
		t.Errorf("acknowledged after %s, want at most %s (shutdown_timeout + 3 s)", took, ackBound)
	}

	summary, found := lastStopSummary(in)
	if !found {
		t.Fatal("no \"sessions closed at stop\" line: the session plugin was not closed")
	}
	t.Logf("sessions closed at stop: %+v", summary)
	if summary.Sessions < sessionUsers {
		t.Errorf("%d sessions closed, want at least %d", summary.Sessions, sessionUsers)
	}
	if summary.Written+summary.Kept+summary.Failures != summary.Sessions {
		t.Errorf("written %d + kept %d + failures %d != sessions %d: a session is neither written, kept nor counted lost", summary.Written, summary.Kept, summary.Failures, summary.Sessions)
	}
	var onDisk int
	for _, u := range users {
		onDisk += len(reportsOf(t, in, u))
	}
	// The kept sessions are written once the plugin is opened again.
	if onDisk < summary.Written || onDisk > summary.Written+summary.Kept {
		t.Errorf("%d session reports on disk, %d reported written and %d kept", onDisk, summary.Written, summary.Kept)
	}
	losses := strings.Count(in.Stderr.String(), " is lost: ")
	if losses < summary.Failures {
		t.Errorf("%d \"is lost\" lines for %d failures: losses must be logged", losses, summary.Failures)
	}
	if summary.Failures > 0 && !slices.Contains(in.Console.ErrorTypes(), "session-report-lost") {
		t.Error("sessions lost but no session-report-lost event for the console")
	}
	if slices.Contains(in.Console.ErrorTypes(), "session-report-fallback") {
		t.Error("session-report-fallback raised for reports the stop cut: a Warn log only")
	}
	if slices.Contains(in.Console.ErrorTypes(), "host-bad-config") {
		t.Error("host-bad-config raised by a valid reconfiguration")
	}

	gm.DelayResults(0)
	in.WaitFor(t, "the files cut by the reconfiguration analyzed again, without pre_scan", func() bool {
		return !slices.ContainsFunc(users, func(u string) bool {
			for j := range queuedPerOne {
				if !deliveredFor(in, u, fmt.Sprintf("queued%d.txt", j)) {
					return true
				}
			}
			return false
		})
	})
}

func TestE2E_reconfigureWithOpenSessionsAndQueuedFilesIsAcknowledgedInBound(t *testing.T) {
	gm := gmalware.New(t)
	reconfigureUnderLoad(t, gm, startLoaded(t, gm, ""))
}

// The Stop action of the console is acknowledged in bound with an analysis in
// flight, and a Start afterwards analyzes the file the stop cut.
func TestE2E_consoleStopWithAnAnalysisInFlightIsAcknowledgedInBound(t *testing.T) {
	gm := gmalware.New(t)
	in := startLoaded(t, gm, "")
	// The invariant reads the JSON session reports only: the PDF of a session
	// closed by the stop holds these files, which it cannot see.
	in.Expect.CrashLost([]byte("first"), []byte("the file the stop cuts"))
	dropFor(t, in, "tom", "first.txt", []byte("first"))
	in.WaitFor(t, "the first file delivered", func() bool { return deliveredFor(in, "tom", "first.txt") })
	gm.DelayResults(slowService)
	submitted := gm.Submitted.Load()
	dropFor(t, in, "tom", "cut.txt", []byte("the file the stop cuts"))
	in.WaitFor(t, "the analysis in flight", func() bool { return gm.Submitted.Load() > submitted })

	pushAcked(t, in, "stop")
	gm.DelayResults(0)
	pushAcked(t, in, "start")
	in.WaitFor(t, "the cut file analyzed after the start", func() bool { return deliveredFor(in, "tom", "cut.txt") })
}

// A connector restarted with session errors the console still holds as raised
// resolves them with its first session report, whatever its format.
func TestE2E_seededSessionErrorsAreResolvedByTheFirstSessionReport(t *testing.T) {
	gm := gmalware.New(t)
	in := harness.Start(t, gm, harness.Options{
		Agent:   true,
		Plugins: map[string]map[string]any{"session": {"delay": "2s"}},
	})
	in.WaitMonitoring(t)
	in.Console.SeedUnresolved(map[string]string{
		"session-report-fallback": "a report was written as JSON",
		"session-report-lost":     "the report of a session is lost",
	})
	in.RestartIdle(t, nil)
	served := in.Console.TasksServed()
	in.WaitFor(t, "two polls of the new process", func() bool { return in.Console.TasksServed() >= served+2 })
	if got := in.Console.ResolvedTypes(); len(got) != 0 {
		t.Fatalf("%v resolved before any session report", got)
	}

	dropFor(t, in, "tom", "a.txt", []byte("content of a session"))
	in.WaitFor(t, "the first session report", func() bool { return len(reportsOf(t, in, "tom")) > 0 })
	in.WaitFor(t, "both errors resolved", func() bool {
		got := in.Console.ResolvedTypes()
		return slices.Contains(got, "session-report-fallback") && slices.Contains(got, "session-report-lost")
	})
	if n := countOf(in.Console.ResolvedTypes(), "session-report-lost"); n != 1 {
		t.Errorf("session-report-lost resolved %d times, want once per run", n)
	}
}
