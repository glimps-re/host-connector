//go:build linux && (e2e || e2e_core)

package core

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

const (
	moveRenameLog    = "move.mode is rename: files are moved"
	extractAsFileLog = "unanalyzable_policy.extract_error is as_file: "
	watcherErrorLog  = "watcher error"
)

func consoleLogHas(in *harness.Instance, level, text string) bool {
	for _, raw := range in.Console.EventsOfType("log") {
		var ev struct {
			Level   string `json:"level"`
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &ev) == nil && strings.EqualFold(ev.Level, level) && strings.HasPrefix(ev.Message, text) {
			return true
		}
	}
	return false
}

func dumpConsoleLogs(t *testing.T, in *harness.Instance) {
	t.Helper()
	for _, raw := range in.Console.EventsOfType("log") {
		t.Logf("console log: %s", raw)
	}
}

// The monitored folder removed while running: the watcher sees it (process
// log) and the console must get the ERROR "watcher error".
func TestE2E_T111_removedWatchedFolderReachesTheConsole(t *testing.T) {
	t.Parallel()
	in := harness.Start(t, gmalware.New(t), harness.Options{Agent: true})
	in.WaitMonitoring(t)
	if err := os.RemoveAll(in.Input); err != nil {
		t.Fatal(err)
	}
	in.WaitFor(t, "the watcher to see the removal", func() bool { return in.LogHas("watched folder removed: ") })
	in.WaitFor(t, `the console log "watcher error"`, func() bool { return consoleLogHas(in, "ERROR", watcherErrorLog) })
}

// The monitored folder removed then recreated: it is watched again, the
// console says so, and a file dropped in it is processed (decision D-163).
func TestE2E_T111_recreatedWatchedFolderIsWatchedAgain(t *testing.T) {
	t.Parallel()
	in := harness.Start(t, gmalware.New(t), harness.Options{Agent: true})
	in.WaitMonitoring(t)
	info, err := os.Stat(in.Input)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(in.Input); err != nil {
		t.Fatal(err)
	}
	in.WaitFor(t, `the console log "watcher error"`, func() bool { return consoleLogHas(in, "ERROR", watcherErrorLog) })
	if err := os.Mkdir(in.Input, info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	in.WaitFor(t, `the console log "watched folder is back"`, func() bool { return consoleLogHas(in, "WARN", "watched folder is back") })
	in.Drop(t, "back.txt", []byte("probe after the folder came back"))
	in.WaitFor(t, "the delivery of the probe", func() bool { return in.InOutput("back.txt") })
}

// A first start with move.mode rename and extract_error as_file: both
// warnings must reach the console log and raise their error events.
func TestE2E_T111_configurationWarningsAtTheFirstStart(t *testing.T) {
	t.Parallel()
	in := harness.Start(t, gmalware.New(t), harness.Options{Agent: true, Config: map[string]any{
		"move":                map[string]any{"mode": "rename"},
		"unanalyzable_policy": map[string]any{"extract_error": "as_file"},
	}})
	in.WaitMonitoring(t)
	in.Drop(t, "probe.txt", []byte("probe after the start"))
	in.WaitFor(t, "the delivery of the probe", func() bool { return in.InOutput("probe.txt") })
	for _, w := range []string{moveRenameLog, extractAsFileLog} {
		if !consoleLogHas(in, "WARN", w) {
			t.Errorf("no WARN %q in the console log", w)
		}
		if !in.LogHas(w) {
			t.Errorf("no %q in the process log", w)
		}
	}
	for _, typ := range []string{"host-move-rename", "extract-error-as-file"} {
		if !slices.Contains(in.Console.ErrorTypes(), typ) {
			t.Errorf("no error event %q, got %v", typ, in.Console.ErrorTypes())
		}
	}
	if t.Failed() {
		dumpConsoleLogs(t, in)
	}
}

// Control: the same options applied by a Configure (update-config) do reach the console.
func TestE2E_T111_configurationWarningsAtAConfigure(t *testing.T) {
	in := harness.Run(t, harness.Scenario{
		Agent: true,
		Steps: []harness.Step{
			harness.UpdateConfig(map[string]any{
				"move":                map[string]any{"mode": "rename"},
				"unanalyzable_policy": map[string]any{"extract_error": "as_file"},
			}, ""),
		},
		WantConsoleErrors: []string{"host-move-rename", "extract-error-as-file"},
	})
	for _, w := range []string{moveRenameLog, extractAsFileLog} {
		if !consoleLogHas(in, "WARN", w) {
			t.Errorf("no WARN %q in the console log", w)
		}
	}
	if t.Failed() {
		dumpConsoleLogs(t, in)
	}
}
