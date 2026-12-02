//go:build linux

package harness

import (
	"testing"
	"time"
)

// ConsolePollWait bounds the wait for the connector to poll the console again
// once it accepts the key: the backoff of the connector is capped at 60 s, with
// a jitter of 20 %, and the resume needs 10 s of accepted polling (82 s).
const ConsolePollWait = 120 * time.Second

// RevokeKey makes the console refuse the API key of the connector (401, revoked
// key) on every route while revoked is true; false accepts it again.
func RevokeKey(revoked bool) Step {
	return Step{do: func(t *testing.T, r *run) {
		t.Helper()
		r.in.needConsole(t)
		r.in.Console.Revoke(revoked)
	}}
}

// ConsoleFailsWith makes the console answer status on every route; 0 serves
// again.
func ConsoleFailsWith(status int) Step {
	return Step{do: func(t *testing.T, r *run) {
		t.Helper()
		r.in.needConsole(t)
		r.in.Console.FailWith(status)
	}}
}

// AwaitLog waits for the log of the connector to hold text.
func AwaitLog(text string) Step {
	return Step{do: func(t *testing.T, r *run) {
		t.Helper()
		r.in.WaitFor(t, "the log "+text, func() bool { return r.in.LogHas(text) })
	}}
}

// AwaitConsolePolled waits, for at most ConsolePollWait, for the console to
// answer a request for tasks made after this step began.
func AwaitConsolePolled() Step {
	return awaitConsoleCount("the connector to poll the console again", func(r *run) int64 { return r.in.Console.TasksServed() })
}

// AwaitConsoleRefusedAgain waits, for at most ConsolePollWait, for the console
// to refuse a request made after this step began: the connector keeps trying.
func AwaitConsoleRefusedAgain() Step {
	return awaitConsoleCount("the connector to call the refusing console again", func(r *run) int64 { return r.in.Console.Refused() })
}

func awaitConsoleCount(what string, count func(*run) int64) Step {
	return Step{do: func(t *testing.T, r *run) {
		t.Helper()
		r.in.needConsole(t)
		before := count(r)
		if err := r.in.poll(ConsolePollWait, r.in.exited, func() bool { return count(r) > before }); err != nil {
			t.Fatalf("%v while waiting for %s", err, what)
		}
	}}
}

// NotSubmitted checks that the service never received the files.
func NotSubmitted(paths ...string) Step {
	return Step{do: func(t *testing.T, r *run) {
		t.Helper()
		for _, p := range paths {
			f, ok := r.files[p]
			if !ok {
				t.Fatalf("not submitted %s, which the scenario has not added yet", p)
			}
			if names := r.gm.SubmittedNames(f.Content); len(names) != 0 {
				t.Errorf("%s was submitted as %q", p, r.shortNames(names))
			}
		}
	}}
}
