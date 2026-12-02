//go:build linux && (e2e || e2e_core)

package core

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

const (
	keyRefusedLog = "the console refuses the API key (revoked or invalid), polling it again with backoff"
	pausedLog     = "analysis paused: files are no longer handed to analysis"
	resumedLog    = "analysis resumed: waiting files are handed to analysis again"
	stallLog      = "wait for analysis and none was handed to it"
	stallEvent    = "host-monitor-stalled"
)

// consoleLogs are the messages of the log events the console received.
func consoleLogs(t *testing.T, in *harness.Instance) (msgs []string) {
	t.Helper()
	for _, raw := range in.Console.EventsOfType("log") {
		var ev struct {
			Message string `json:"message"`
		}
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Errorf("undecodable log event %s: %v", raw, err)
			continue
		}
		msgs = append(msgs, ev.Message)
	}
	return msgs
}

func countLogs(msgs []string, prefix string) (n int) {
	for _, m := range msgs {
		if strings.HasPrefix(m, prefix) {
			n++
		}
	}
	return n
}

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
			}
			if tt.wantPaused {
				steps = append(steps, harness.AwaitLog(keyRefusedLog))
			}
			steps = append(steps,
				harness.AwaitConsoleRefusedAgain(),
				harness.AwaitConsoleRefusedAgain(),
				harness.AddFileToInput(harness.File{Path: "during.txt", Content: []byte("dropped while the console fails")}),
				harness.Await("during.txt", tt.during),
				tt.heal,
				harness.AwaitConsolePolled(),
				harness.UpdateConfig(nil, ""),
				harness.AddFileToInput(harness.File{Path: "after.txt", Content: []byte("dropped once the console serves again")}),
			)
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
			log := in.Stderr.String()
			wantRefused := 0
			if tt.wantPaused {
				wantRefused = 1
			}
			if n := strings.Count(log, keyRefusedLog); n != wantRefused {
				t.Errorf("%d log(s) %q for one failure, want %d", n, keyRefusedLog, wantRefused)
			}
			if got := in.LogHas(pausedLog); got != tt.wantPaused {
				t.Errorf("paused = %v, want %v", got, tt.wantPaused)
			}
		})
	}
}

// While the console refuses the key, a file dropped is not handed to the
// service and waits in INPUT; once the key is no longer refused it is analysed
// and delivered. The pause and the resume are logged once, the resume is told
// to a console that serves. A console that fails without refusing the key
// (5xx) ends the pause too: only a refusal pauses the analysis.
func TestE2E_revokedKeyPausesTheAnalysis(t *testing.T) {
	t.Parallel()
	accepted := harness.RevokeKey(false)
	tests := []struct {
		name  string
		files []harness.File
		// heal ends the refusal; serves tells whether the console then serves.
		heal   harness.Step
		serves bool
	}{
		{
			name:   "one file",
			files:  []harness.File{{Path: "while-revoked.txt", Content: []byte("dropped while the key is revoked")}},
			heal:   accepted,
			serves: true,
		},
		{
			name: "a clean file and a malware in a sub-folder",
			files: []harness.File{
				{Path: "while-revoked.txt", Content: []byte("clean, dropped while the key is revoked")},
				{Path: "sub/evil.bin", Content: []byte("malware, dropped while the key is revoked"), Verdict: harness.Malicious},
			},
			heal:   accepted,
			serves: true,
		},
		{
			name:  "one file, then the console fails with 500 instead of refusing",
			files: []harness.File{{Path: "while-revoked.txt", Content: []byte("dropped while the key is revoked, then the console fails")}},
			heal:  harness.ConsoleFailsWith(http.StatusInternalServerError),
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
				harness.AwaitLog(pausedLog),
				harness.AddFileToInput(tt.files...),
			}
			for _, p := range paths {
				steps = append(steps, harness.Await(p, waiting[p]))
			}
			steps = append(steps,
				harness.NotSubmitted(paths...),
				tt.heal,
			)
			if tt.serves {
				steps = append(steps, harness.AwaitConsolePolled())
			}
			steps = append(steps, harness.AwaitLog(resumedLog))
			in := harness.Run(t, harness.Scenario{
				Agent:           true,
				Wait:            harness.ConsolePollWait,
				Files:           []harness.File{{Path: "before.txt", Content: []byte("before the revocation")}},
				Steps:           steps,
				Want:            want,
				WantMitigations: mitigations,
			})
			// A failing console makes the SDK log every retry, which overflows
			// the capped log: its steps awaited the pause and the resume as they
			// happened.
			if !tt.serves {
				return
			}
			log := in.Stderr.String()
			for _, l := range []string{keyRefusedLog, pausedLog, resumedLog} {
				if n := strings.Count(log, l); n != 1 {
					t.Errorf("%d log(s) %q for one revocation, want 1", n, l)
				}
			}
			if msgs := consoleLogs(t, in); countLogs(msgs, resumedLog) != 1 {
				t.Errorf("%d console log(s) %q, want 1: %q", countLogs(msgs, resumedLog), resumedLog, msgs)
			}
		})
	}
}

// A table full of files waiting because the key is refused is a pause, not a
// stall: no stall alert after more than its window (1 min) and its check
// interval (1 min), and none once the files are handed to analysis again.
// harness.Start: a scenario cannot wait two minutes.
func TestE2E_noStallAlertWhileTheKeyIsRevoked(t *testing.T) {
	t.Parallel()
	const files = 3000
	quiet := 2*time.Minute + 15*time.Second
	gm := gmalware.New(t)
	in := harness.Start(t, gm, harness.Options{Agent: true, Config: map[string]any{
		"monitoring": map[string]any{"max_tracked_memory": "1MiB", "modification_delay": "1s"},
	}})
	in.WaitMonitoring(t)
	in.Console.Revoke(true)
	in.WaitFor(t, "the pause", func() bool { return in.LogHas(pausedLog) })
	dropLongNamed(t, in, files)
	in.WaitFor(t, "the table to be full", func() bool { return in.LogHas("monitoring table") })
	time.Sleep(quiet)
	if gm.Submitted.Load() != 0 {
		t.Errorf("%d submission(s) while the key is revoked, want 0", gm.Submitted.Load())
	}
	if in.LogHas(stallLog) {
		t.Errorf("stall alert while the key is revoked:\n%s", in.Stderr.String())
	}
	in.Console.Revoke(false)
	// After two minutes refused, the retry delay is at its cap: 60 s with a
	// jitter of 20 %, then 10 s of accepted polling.
	deadline := time.Now().Add(harness.ConsolePollWait)
	for !in.LogHas(resumedLog) {
		if time.Now().After(deadline) {
			t.Fatalf("no log %q within %s of the end of the revocation", resumedLog, harness.ConsolePollWait)
		}
		time.Sleep(200 * time.Millisecond)
	}
	in.WaitFor(t, "a submission after the resume", func() bool { return gm.Submitted.Load() > 0 })
	time.Sleep(5 * time.Second)
	for _, typ := range in.Console.ErrorTypes() {
		if typ == stallEvent {
			t.Errorf("the console received the stall alert %s", typ)
		}
	}
	if in.LogHas(stallLog) {
		t.Error("stall alert after the resume")
	}
}
