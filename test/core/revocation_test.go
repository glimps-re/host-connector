//go:build linux && (e2e || e2e_core)

package core

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/test/internal/fakes/console"
	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

const (
	pausedMsg     = "analysis paused: files are no longer handed to analysis and wait in their folder until it resumes"
	keyRefusedLog = "the console refuses the API key (revoked or invalid), polling it again with backoff"
	resumedLog    = "analysis resumed: waiting files are handed to analysis again"
	stallEvent    = "host-monitor-stalled"
)

// A console that refuses the key once must not end the polling. The
// connector keeps calling it with backoff, polls it again once the key is
// accepted, and executes the orders it then gets. A 5xx is not a refusal: the
// analysis goes on meanwhile.
func TestE2E_consoleIsPolledAgainAfterAFailure(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		fail harness.Step
		// during is the outcome of a file dropped while the console fails.
		during     harness.Outcome
		heal       harness.Step
		wantPaused bool
	}{
		{
			name:       "revoked key, then accepted again",
			fail:       harness.RevokeKey(true),
			during:     harness.Outcome{In: harness.Input, NoReport: true},
			heal:       harness.RevokeKey(false),
			wantPaused: true,
		},
		{
			name:   "server error, then served again",
			fail:   harness.ConsoleFailsWith(http.StatusInternalServerError),
			during: harness.Outcome{In: harness.Output},
			heal:   harness.ConsoleFailsWith(0),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			steps := []harness.Step{
				harness.Await("before.txt", harness.Outcome{In: harness.Output}),
				harness.AwaitConsolePolled(),
				tt.fail,
				harness.AwaitConsoleRefusedAgain(),
				harness.AwaitConsoleRefusedAgain(),
				harness.AddFileToInput(harness.File{Path: "during.txt", Content: []byte("dropped while the console fails")}),
				harness.Await("during.txt", tt.during),
				tt.heal,
				harness.AwaitConsolePolled(),
				harness.UpdateConfig(nil, ""),
				harness.AddFileToInput(harness.File{Path: "after.txt", Content: []byte("dropped once the console serves again")}),
			}
			in := harness.Run(t, harness.Scenario{
				Agent: true,
				Wait:  harness.ConsolePollWait,
				Files: []harness.File{{Path: "before.txt", Content: []byte("before the failure")}},
				Steps: steps,
				Want: map[string]harness.Outcome{
					"before.txt": {In: harness.Output},
					"during.txt": {In: harness.Output},
					"after.txt":  {In: harness.Output},
				},
			})
			wantRefused := 0
			if tt.wantPaused {
				wantRefused = 1
			}
			if n := countLines(logLines(in), "WARN", keyRefusedLog); n != wantRefused {
				t.Errorf("%d log(s) %q for one failure, want %d", n, keyRefusedLog, wantRefused)
			}
		})
	}
}

// While the console refuses the key, a file dropped is not handed to the
// service and waits in INPUT; once the key is no longer refused it is analysed
// and delivered. The resume is told once to a console that serves (the logs of
// the pause and the resume are counted by
// TestHandler_PauseResumeLogsOnTransitionsOnly).
func TestE2E_revokedKeyPausesTheAnalysis(t *testing.T) {
	t.Parallel()
	accepted := harness.RevokeKey(false)
	tests := []struct {
		name  string
		files []harness.File
		heal  harness.Step
	}{
		{
			name:  "one file",
			files: []harness.File{{Path: "while-revoked.txt", Content: []byte("dropped while the key is revoked")}},
			heal:  accepted,
		},
		{
			name: "a clean file and a malware in a sub-folder",
			files: []harness.File{
				{Path: "while-revoked.txt", Content: []byte("clean, dropped while the key is revoked")},
				{Path: "sub/evil.bin", Content: []byte("malware, dropped while the key is revoked"), Verdict: harness.Malicious},
			},
			heal: accepted,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			paths := make([]string, 0, len(tt.files))
			waiting := map[string]harness.Outcome{}
			want := map[string]harness.Outcome{"before.txt": {In: harness.Output}}
			var mitigations []string
			for _, f := range tt.files {
				paths = append(paths, f.Path)
				waiting[f.Path] = harness.Outcome{In: harness.Input, NoReport: true}
				o := harness.Outcome{In: harness.Output, Submissions: 1}
				if f.Verdict == harness.Malicious {
					o = harness.Outcome{In: harness.Quarantine, Malware: datamodel.MalwareDetected, Submissions: 1}
					mitigations = append(mitigations, "malware")
				}
				want[f.Path] = o
			}
			steps := []harness.Step{
				harness.Await("before.txt", harness.Outcome{In: harness.Output}),
				harness.RevokeKey(true),
				harness.AwaitConsoleRefusedAgain(),
				harness.AddFileToInput(tt.files...),
			}
			for _, p := range paths {
				steps = append(steps, harness.Await(p, waiting[p]))
			}
			steps = append(steps,
				harness.NotSubmitted(paths...),
				tt.heal,
			)
			steps = append(steps, harness.AwaitConsolePolled())
			in := harness.Run(t, harness.Scenario{
				Agent:           true,
				Wait:            harness.ConsolePollWait,
				Files:           []harness.File{{Path: "before.txt", Content: []byte("before the revocation")}},
				Steps:           steps,
				Want:            want,
				WantMitigations: mitigations,
			})
			if n := countLines(logLines(in), "WARN", keyRefusedLog); n != 1 {
				t.Errorf("%d log(s) %q for one revocation, want 1", n, keyRefusedLog)
			}
			requireOneResumeLog(t, in)
		})
	}
}

// A table full of files waiting because the key is refused is a pause, not a
// stall: nothing is handed to the service over more than the window of the stall
// alert (1 min) and its check interval (1 min), the files are handed to it once
// the key is accepted, and the console never receives the alert. While the key
// is refused the console hears nothing: that no alert is raised meanwhile is
// covered by TestMonitor_stallMutedWhilePausedAndCountedFromTheResume.
// harness.Start is used because a scenario cannot wait that long.
func TestE2E_noStallAlertWhileTheKeyIsRevoked(t *testing.T) {
	t.Parallel()
	const files = 3000
	quiet := 2*time.Minute + 15*time.Second
	gm := gmalware.New(t)
	in := harness.Start(t, gm, harness.Options{Agent: true, Config: map[string]any{
		"monitoring": map[string]any{"max_tracked_memory": "1MiB", "modification_delay": "1s"},
	}})
	in.AwaitProbe(t)
	handed := gm.Submitted.Load()
	in.Console.Revoke(true)
	in.WaitForWithin(t, harness.ConsolePollWait, "the console to refuse the key", func() bool { return in.Console.Refused() > 0 })
	dropLongNamed(t, in, files)
	// Internal sync: the console refuses every event, nothing else tells the
	// table is full.
	in.WaitFor(t, "the table to be full", func() bool { return in.LogHas("monitoring table") })
	time.Sleep(quiet)
	if n := gm.Submitted.Load() - handed; n != 0 {
		t.Errorf("%d submission(s) while the key is revoked, want 0", n)
	}
	in.Console.Revoke(false)
	// After two minutes refused, the retry delay is at its cap: 60 s, which the
	// jitter only shortens.
	in.WaitForWithin(t, harness.ConsolePollWait, "a submission after the resume", func() bool { return gm.Submitted.Load() > handed })
	time.Sleep(5 * time.Second)
	for _, typ := range in.Console.ErrorTypes() {
		if typ == stallEvent {
			t.Errorf("the console received the stall alert %s", typ)
		}
	}
}

// outageEnv sets, as a Go duration, how long TestE2E_pauseSurvivesAConsoleOutage
// keeps the console failing (default 2m: the SDK retries at most every 60 s, so
// a pause that ended on a failure shows within it).
const outageEnv = "HC_E2E_OUTAGE"

const resumeDeadline = 90 * time.Second

func outageDuration(t *testing.T) time.Duration {
	t.Helper()
	d := 2 * time.Minute
	if raw := os.Getenv(outageEnv); raw != "" {
		var err error
		if d, err = time.ParseDuration(raw); err != nil {
			t.Fatalf("%s=%q is not a duration: %v", outageEnv, raw, err)
		}
		if d <= 0 {
			t.Fatalf("%s=%q is not a positive duration", outageEnv, raw)
		}
	}
	t.Logf("the console fails for %s (%s)", d, outageEnv)
	return d
}

type logLine struct {
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

func logLines(in *harness.Instance) (lines []logLine) {
	for raw := range strings.SplitSeq(in.Stderr.String(), "\n") {
		var l logLine
		if json.Unmarshal([]byte(raw), &l) == nil && l.Msg != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

func countLines(lines []logLine, level, msg string) (n int) {
	for _, l := range lines {
		if l.Level == level && l.Msg == msg {
			n++
		}
	}
	return n
}

// requireOneResumeLog waits for the log the console receives at the resume (the
// handler serves again before it sends it) and checks it is sent once.
func requireOneResumeLog(t *testing.T, in *harness.Instance) {
	t.Helper()
	in.WaitForWithin(t, 10*time.Second, "the console to receive the resume log", func() bool {
		return consoleLogCount(in, "INFO", resumedLog) >= 1
	})
	if n := consoleLogCount(in, "INFO", resumedLog); n != 1 {
		t.Errorf("%d console log(s) %q, want 1", n, resumedLog)
	}
}

// Only a request the console accepts ends the pause: a console that fails with
// a 5xx after the revocation proves nothing about the key. The files stay in
// INPUT, unsubmitted, however long the console fails, and are delivered after
// the first answer served. harness.Run runs the test in parallel.
func TestE2E_pauseSurvivesAConsoleOutage(t *testing.T) {
	outage := outageDuration(t)
	var served time.Time
	in := harness.Run(t, harness.Scenario{
		Agent: true,
		Wait:  harness.ConsolePollWait,
		Files: []harness.File{{Path: "before.txt", Content: []byte("before the revocation")}},
		Steps: []harness.Step{
			harness.Await("before.txt", harness.Outcome{In: harness.Output}),
			harness.AwaitConsolePolled(),
			harness.RevokeKey(true),
			harness.AwaitConsoleRefusedAgain(),
			harness.AddFileToInput(harness.File{Path: "during.txt", Content: []byte("dropped while the key is revoked")}),
			harness.Await("during.txt", harness.Outcome{In: harness.Input, NoReport: true}),
			harness.ConsoleFailsWith(http.StatusInternalServerError),
			harness.AwaitConsoleRefusedAgain(),
			harness.Sleep(outage),
			harness.NotSubmitted("during.txt"),
			harness.Await("during.txt", harness.Outcome{In: harness.Input, NoReport: true}),
			harness.Do(func(t *testing.T, in *harness.Instance) {
				t.Helper()
				in.Console.FailWith(0)
				served = time.Now()
				in.WaitForWithin(t, resumeDeadline, "during.txt to be delivered", func() bool { return in.InOutput("during.txt") })
				t.Logf("during.txt delivered %s after the console serves again", time.Since(served).Round(time.Second))
			}),
		},
		Want: map[string]harness.Outcome{
			"before.txt": {In: harness.Output},
			"during.txt": {In: harness.Output, Submissions: 1},
		},
	})
	lines := logLines(in)
	if n := countLines(lines, "ERROR", pausedMsg); n != 1 {
		t.Errorf("%d ERROR %q, want 1", n, pausedMsg)
	}
	if n := countLines(lines, "WARN", keyRefusedLog); n != 1 {
		t.Errorf("%d WARN %q, want 1: the outage is no transition", n, keyRefusedLog)
	}
	if n := countLines(lines, "INFO", resumedLog); n != 1 {
		t.Errorf("%d INFO %q, want 1", n, resumedLog)
	}
	requireOneResumeLog(t, in)
}

// A connector started with a key the console refuses does not run: it exits
// with an error and tells why, in the words of the console (D-264).
func TestE2E_refusedKeyAtStartExits(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		code int
		want string
	}{
		{"revoked", console.RevokedKeyCode, "The API key has been revoked."},
		{"invalid", console.InvalidKeyCode, "The API key is invalid. The connector may have been started with the wrong API key or has been deleted from the manager."},
		{"unauthorized", console.UnauthorizedCode, "Could not connect to connector manager, unauthorized"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := harness.Start(t, gmalware.New(t), harness.Options{
				Agent:        true,
				ConsoleSetup: func(c *console.Console) { c.Refuse(tt.code) },
			})
			_, err := in.Wait(t, 30*time.Second)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() == 0 {
				t.Errorf("exit = %v, want a non-zero exit code", err)
			}
			if n := countLines(logLines(in), "ERROR", tt.want); n < 1 {
				t.Errorf("no ERROR %q in:\n%s", tt.want, in.Stderr.String())
			}
		})
	}
}
