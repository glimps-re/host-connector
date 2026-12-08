//go:build linux && (e2e || e2e_plugins)

package plugins

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

// The folders a delivered file leaves empty in INPUT are removed once the
// session report is written.
func TestE2E_emptyFoldersRemoved(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		scenario harness.Scenario
	}{
		{
			name: "two folders left empty",
			scenario: harness.Scenario{
				Plugins: map[string]map[string]any{"session": {"remove_empty_dirs": true}},
				Files:   []harness.File{{Path: "deep/er/a.txt", Content: []byte("in a subfolder")}},
				Want: map[string]harness.Outcome{
					"deep/er/a.txt": {In: harness.Output},
				},
				WantGone: []string{"deep"},
				// The cleanup keeps an empty folder until it is minEmptyDirAge (1 min) old.
				Wait: 2 * time.Minute,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			harness.Run(t, tt.scenario)
		})
	}
}

// A session that is closed gets its report, and the files that come later
// open a new session with its own report.
func TestE2E_sessionsCloseAndReopen(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		first, second []byte
	}{
		{name: "a file after the first session closed", first: []byte("content of the first session"), second: []byte("content of the second session")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := harness.Run(t, harness.Scenario{
				Plugins: map[string]map[string]any{"session": {"delay": "2s"}},
				Files:   []harness.File{{Path: "one.txt", Content: tt.first}},
				Steps: []harness.Step{
					harness.Await("one.txt", harness.Outcome{In: harness.Output}),
					harness.AddFileToInput(harness.File{Path: "two.txt", Content: tt.second}),
				},
				Want: map[string]harness.Outcome{
					"one.txt": {In: harness.Output},
					"two.txt": {In: harness.Output},
				},
				WantSessionReports: 2,
			})
			for name, content := range map[string][]byte{"one.txt": tt.first, "two.txt": tt.second} {
				if got := in.ReportsOf(t, content); len(got) != 1 {
					t.Errorf("entries for %s = %d, want 1", name, len(got))
				}
			}
		})
	}
}

// A stop writes the report of the open session: a session open for 1 h that
// holds one delivered file, plain or an archive extracted over several levels,
// gets exactly one session report across the folders of all the owners.
func TestE2E_aStopWritesOneSessionReport(t *testing.T) {
	t.Parallel()
	deep := []byte(strings.Repeat("a member three archives deep ", 40))
	tests := []struct {
		name     string
		scenario harness.Scenario
	}{
		{
			name: "a zip in a zip in a zip",
			scenario: harness.Scenario{
				Plugins: map[string]map[string]any{"extract": nil, "session": {"delay": "1h"}},
				Files:   []harness.File{archive(t, "outer.zip", zipOf, archive(t, "l1.zip", zipOf, archive(t, "l2.zip", zipOf, harness.File{Path: "deep.txt", Content: deep})))},
				Steps:   []harness.Step{harness.AwaitDelivered("outer.zip"), harness.Stop()},
				Want: map[string]harness.Outcome{
					"outer.zip":                        {In: harness.Output},
					"outer.zip/l1.zip/l2.zip/deep.txt": {SubmittedAs: []string{"outer.zip/l1.zip/l2.zip/deep.txt"}},
				},
			},
		},
		// A SIGTERM with a session that holds a processed file: its report is
		// written by the same path as the order of the console.
		{
			name: "a plain file in a session open for 1 h",
			scenario: harness.Scenario{
				Plugins: map[string]map[string]any{"session": {"delay": "1h"}},
				Files:   []harness.File{{Path: "a.txt", Content: []byte("some content to analyze")}},
				Steps:   []harness.Step{harness.AwaitDelivered("a.txt"), harness.Stop()},
				Want: map[string]harness.Outcome{
					"a.txt": {In: harness.Output},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := harness.Run(t, tt.scenario)
			if n := in.ReportCount(); n != 1 {
				t.Errorf("%d session reports, want exactly one", n)
			}
		})
	}
}

// spoolFiles lists the spool files of the open sessions.
func spoolFiles(t *testing.T, in *harness.Instance) []string {
	t.Helper()
	return harness.GlobOne(t, filepath.Join(in.Work, ".gmhost-sessions", "gmhost-*", "*"+datamodel.SessionSpoolExt))
}

// The reports of an open session wait on disk, in a private file; a
// session that has been open for max_duration is closed at once whatever its
// activity, with its report, and the next deposit opens a new session.
func TestE2E_aSessionIsClosedAtMaxDuration(t *testing.T) {
	tests := []struct {
		name          string
		maxDuration   string
		first, second []byte
	}{
		{name: "a 5 s max_duration", maxDuration: "5s", first: []byte("deposited in the first session"), second: []byte("deposited in the second session")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gm := gmalware.New(t)
			in := harness.Start(t, gm, harness.Options{Plugins: map[string]map[string]any{"session": {"delay": "1h", "max_duration": tt.maxDuration}}})
			in.Drop(t, "one.txt", tt.first)
			var spool string
			in.WaitFor(t, "the spool of the open session", func() bool {
				files := spoolFiles(t, in)
				if len(files) != 1 {
					return false
				}
				spool = files[0]
				return true
			})
			info, err := os.Stat(spool)
			if err != nil {
				t.Fatal(err)
			}
			if mode := info.Mode().Perm(); mode != 0o600 {
				t.Errorf("the spool has the mode %o, want 600", mode)
			}
			if in.ReportCount() != 0 {
				t.Error("a session report was written before the session closed")
			}
			in.WaitFor(t, "the first session to be closed by max_duration", func() bool { return in.ReportCount() == 1 })
			if left := spoolFiles(t, in); len(left) != 0 {
				t.Errorf("spools left after the report: %v", left)
			}
			in.Drop(t, "two.txt", tt.second)
			in.WaitFor(t, "the second session report", func() bool { return in.ReportCount() == 2 })
			if got := in.ReportsOf(t, tt.first); len(got) != 1 {
				t.Errorf("entries for the first file = %d, want 1", len(got))
			}
			if got := in.ReportsOf(t, tt.second); len(got) != 1 {
				t.Errorf("entries for the second file = %d, want 1", len(got))
			}
		})
	}
}

// Activity keeps a session open past inflight_timeout, counted from its last
// activity, but not past max_duration, counted from its opening: a regular
// depositor gets one report at max_duration with every file once.
func TestE2E_activityHoldsASessionPastTheInflightTimeoutButNotPastMaxDuration(t *testing.T) {
	tests := []struct {
		name        string
		inflight    string
		maxDuration string
		every       time.Duration
		notBefore   time.Duration
	}{
		{name: "a deposit every 2 s, 6 s inflight timeout, 30 s max_duration", inflight: "6s", maxDuration: "30s", every: 2 * time.Second, notBefore: 15 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gm := gmalware.New(t)
			in := harness.Start(t, gm, harness.Options{Plugins: map[string]map[string]any{"session": {"delay": "1h", "inflight_timeout": tt.inflight, "max_duration": tt.maxDuration}}})
			var dropped []string
			start := time.Now()
			for len(reportFiles(t, in, "tom")) == 0 {
				if time.Since(start) > time.Minute {
					t.Fatal("no session report after a minute of deposits")
				}
				name := fmt.Sprintf("%d.txt", len(dropped))
				in.Drop(t, name, []byte("deposit "+name))
				dropped = append(dropped, name)
				time.Sleep(tt.every)
			}
			if elapsed := time.Since(start); elapsed < tt.notBefore {
				t.Errorf("the session was closed after %s while files kept arriving, want at least %s", elapsed, tt.notBefore)
			}

			in.WaitFor(t, "every deposited file to be in a report", func() bool { return len(entriesOf(t, in, "tom")) >= len(dropped) })
			if first := sessionReports(t, in, "tom")[0]; len(first) < 2 {
				t.Errorf("the first session report lists %v, want the files of several deposits", namesIn(first))
			}
			seen := map[string]int{}
			for _, e := range entriesOf(t, in, "tom") {
				seen[filepath.Base(e.Filename)]++
			}
			for _, name := range dropped {
				if seen[name] != 1 {
					t.Errorf("%s appears %d times in the reports of Tom, want once", name, seen[name])
				}
			}
		})
	}
}

// A session whose reports reach max_spool_size (at least 1 MiB) is closed
// at once (that is the minimum the key accepts) and the next deposits open another: many reports in one run make
// several session reports, and not one report is lost.
func TestE2E_aSessionIsClosedAtMaxSpoolSize(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		files int
	}{
		{name: "3000 files with long names for a 1 MiB spool", files: 3000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			long := strings.Repeat("n", 180)
			files := make([]harness.File, 0, tt.files)
			paths := make([]string, 0, tt.files)
			want := map[string]harness.Outcome{}
			for i := range tt.files {
				f := harness.File{Path: fmt.Sprintf("d%d/%s%05d.txt", i%20, long, i), Content: []byte(fmt.Sprintf("file number %d", i))}
				files = append(files, f)
				paths = append(paths, f.Path)
				want[f.Path] = harness.Outcome{In: harness.Output}
			}
			in := harness.Run(t, harness.Scenario{
				Config:  map[string]any{"workers": 8},
				Plugins: map[string]map[string]any{"session": {"delay": "1h", "max_spool_size": "1MiB"}},
				Steps: []harness.Step{
					harness.AddFileToInput(files...),
					harness.AwaitDelivered(paths...),
					harness.Stop(),
				},
				Want: want,
			})
			if n := in.ReportCount(); n < 2 {
				t.Errorf("%d session report(s), want at least 2", n)
			}
			seen := map[string]int{}
			for _, e := range entriesOf(t, in, "tom") {
				seen[e.Filename]++
			}
			for name, n := range seen {
				if n != 1 {
					t.Errorf("%s appears %d times in the reports, want once", name, n)
				}
			}
		})
	}
}

// sessionReports returns the entries of each JSON session report of user,
// oldest session first: by the start time the name of the report gives after
// the user.
func sessionReports(t *testing.T, in *harness.Instance, user string) [][]datamodel.Report {
	t.Helper()
	files := harness.GlobOne(t, filepath.Join(in.Export, user, datamodel.SessionReportPrefix+"*.json"))
	startOf := regexp.MustCompile(regexp.QuoteMeta(user) + `-(\d+)`)
	started := map[string]int{}
	for _, f := range files {
		m := startOf.FindStringSubmatch(filepath.Base(f))
		if m == nil {
			t.Fatalf("%s: no start time in the name", f)
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatal(err)
		}
		started[f] = n
	}
	slices.SortStableFunc(files, func(a, b string) int { return cmp.Compare(started[a], started[b]) })
	reports := make([][]datamodel.Report, 0, len(files))
	for _, f := range files {
		content, err := os.ReadFile(filepath.Clean(f))
		if err != nil {
			t.Fatal(err)
		}
		var entries []datamodel.Report
		if err := json.Unmarshal(content, &entries); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		reports = append(reports, entries)
	}
	return reports
}

// namesIn returns the sorted base names of the files a session report lists.
func namesIn(entries []datamodel.Report) []string {
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, filepath.Base(e.Filename))
	}
	slices.Sort(names)
	return names
}

// A session closed at once (max_duration, a spool it cannot write) writes its
// report with what it holds. The files still in flight or waiting for a worker
// at that moment are not in it: each appears once, in a later report.
func TestE2E_aForcedCloseWritesItsReportAndLosesNoFile(t *testing.T) {
	tests := []struct {
		name    string
		workers int
		session map[string]any
		// breakSpool makes the spool folder read-only once the first session is
		// reported, so that the next session cannot write its spool.
		breakSpool bool
		// forcedReport is the index of the report of the forced close, forced the
		// files it lists and later the files that must come in a report after it.
		forcedReport int
		forced       []string
		later        []string
		// consoleError is the error the console is told of, in agent mode.
		consoleError string
	}{
		{
			name:         "max_duration with a file in flight and one waiting for the worker",
			workers:      1,
			session:      map[string]any{"delay": "1h", "max_duration": "5s"},
			forcedReport: 0,
			forced:       []string{"first.txt"},
			later:        []string{"last.txt", "slow.txt"},
		},
		{
			name:         "a spool that cannot be written with a file in flight",
			workers:      2,
			session:      map[string]any{"delay": "1s"},
			breakSpool:   true,
			forcedReport: 1,
			forced:       []string{"last.txt"},
			later:        []string{"slow.txt"},
			consoleError: "session-spool-error",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.breakSpool && os.Geteuid() == 0 {
				t.Skip("a read-only folder does not stop root")
			}
			gm := gmalware.New(t)
			slow := []byte("tom slow")
			gm.DelayResultOf(slow, 20*time.Second)
			in := harness.Start(t, gm, harness.Options{
				Agent:   tt.consoleError != "",
				Config:  map[string]any{"workers": tt.workers},
				Plugins: map[string]map[string]any{"session": tt.session},
			})
			in.Drop(t, "first.txt", []byte("tom first"))
			in.WaitFor(t, "the first file to be delivered", func() bool { return in.InOutput("first.txt") })
			if tt.breakSpool {
				in.WaitFor(t, "the report of the first session", func() bool { return in.ReportCount() == 1 })
				dirs := harness.GlobOne(t, filepath.Join(in.Work, ".gmhost-sessions", "gmhost-*"))
				if len(dirs) != 1 {
					t.Fatalf("spool folders = %v, want one", dirs)
				}
				if err := os.Chmod(dirs[0], 0o500); err != nil { //nolint:gosec // G302: the scenario needs a read-only spool folder
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.Chmod(dirs[0], 0o700); err != nil { //nolint:gosec // G302: restores owner access so t.TempDir can clean it
						t.Errorf("could not restore %s: %v", dirs[0], err)
					}
				})
			}
			in.Drop(t, "slow.txt", slow)
			in.WaitFor(t, "the slow analysis to start", func() bool { return len(gm.SubmittedNames(slow)) > 0 })
			in.Drop(t, "last.txt", []byte("tom last"))

			in.WaitFor(t, "the report of the forced close", func() bool { return in.ReportCount() > tt.forcedReport })
			if _, done := gm.Given(gmalware.SHA256Hex(slow)); done {
				t.Fatal("the slow analysis ended before the forced close: the file was not in flight")
			}
			if tt.consoleError != "" {
				in.WaitFor(t, "the console error "+tt.consoleError, func() bool { return slices.Contains(in.Console.ErrorTypes(), tt.consoleError) })
			}
			if got := namesIn(sessionReports(t, in, "tom")[tt.forcedReport]); !slices.Equal(got, tt.forced) {
				t.Errorf("the report of the forced close lists %v, want %v", got, tt.forced)
			}

			in.WaitFor(t, "every file in a report", func() bool { return len(entriesOf(t, in, "tom")) >= 3 })
			seen := map[string]int{}
			for i, entries := range sessionReports(t, in, "tom") {
				for _, e := range entries {
					name := filepath.Base(e.Filename)
					seen[name]++
					if e.Error != "" {
						t.Errorf("%s is in error in report %d: %s", name, i, e.Error)
					}
					if slices.Contains(tt.later, name) && i <= tt.forcedReport {
						t.Errorf("%s is in report %d, want it in a report after the forced close (report %d)", name, i, tt.forcedReport)
					}
				}
			}
			for _, name := range []string{"first.txt", "slow.txt", "last.txt"} {
				if seen[name] != 1 {
					t.Errorf("%s appears %d times in the reports %v, want once", name, seen[name], seen)
				}
			}
		})
	}
}

// A file whose analysis failed and that waits for its retry does not hold its
// session: the report lists the file in error while the service has seen one
// attempt only. The retry that fails again opens no session, and the retry that
// succeeds writes the second report, with the file clean.
func TestE2E_aFileWaitingForARetryDoesNotHoldItsSession(t *testing.T) {
	tests := []struct {
		name   string
		period string
		status int
	}{
		// A retry waits for a rescan. The first comes at least 12.8 s after the
		// failure (2 periods less a 20 % jitter), twice the 6 s the session takes
		// to close at most (delay 1 s plus a 5 s tick). The second comes at least
		// 25.6 s after the first: a session the first opened would be reported
		// before it.
		{name: "gmalware down for the first attempt and the first retry", period: "8s", status: 503},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gm := gmalware.New(t)
			gm.FailWith(tt.status)
			in := harness.Start(t, gm, harness.Options{
				Config:  map[string]any{"monitoring": map[string]any{"period": tt.period}},
				Plugins: map[string]map[string]any{"session": {"delay": "1s"}},
			})
			in.Drop(t, "flaky.bin", []byte("analyzed once the service is back"))

			in.WaitFor(t, "the report of the session", func() bool { return in.ReportCount() == 1 })
			if n := len(gm.Searches()); n != 1 {
				t.Fatalf("%d attempts before the report, want 1: the session waited for the retry", n)
			}
			first := sessionReports(t, in, "tom")[0]
			if len(first) != 1 || !strings.Contains(first[0].Error, "injected failure") {
				t.Fatalf("the first report = %+v, want flaky.bin in error", first)
			}

			in.WaitFor(t, "the first retry to fail", func() bool { return gm.Failed.Load() >= 2 })
			gm.FailWith(0)
			in.WaitFor(t, "the report of the retry that succeeds", func() bool { return in.ReportCount() == 2 })
			in.WaitFor(t, "the file to be delivered", func() bool { return in.InOutput("flaky.bin") })
			second := sessionReports(t, in, "tom")[1]
			if len(second) != 1 || second[0].Error != "" || filepath.Base(second[0].Filename) != "flaky.bin" {
				t.Errorf("the second report = %+v, want flaky.bin without error: the retry that failed opened a session", second)
			}
		})
	}
}

// The spool of a session open when the connector crashed is recovered: the
// next start writes its report and removes it, and the work directory of the
// dead run is removed.
func TestE2E_theSpoolOfACrashedRunIsRecovered(t *testing.T) {
	tests := []struct {
		name    string
		content []byte
	}{
		{name: "one file in the open session", content: []byte("deposited before the crash")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gm := gmalware.New(t)
			in := harness.Start(t, gm, harness.Options{Plugins: map[string]map[string]any{"session": {"delay": "1h"}}})
			in.Drop(t, "a.txt", tt.content)
			in.WaitFor(t, "the delivery", func() bool { return in.InOutput("a.txt") })
			in.WaitFor(t, "the spool of the open session", func() bool { return len(spoolFiles(t, in)) == 1 })
			oldDirs := harness.GlobOne(t, filepath.Join(in.Work, "gmhost-*"))
			in.CrashAndRestart(t)
			for _, dir := range oldDirs {
				if !in.Gone(dir) {
					t.Errorf("the work directory of the crashed run is still there: %s", dir)
				}
			}
			in.WaitFor(t, "the report of the crashed session", func() bool { return in.ReportCount() == 1 })
			in.WaitFor(t, "the spool of the crashed session to be removed", func() bool { return len(spoolFiles(t, in)) == 0 })
		})
	}
}

// A session whose report cannot be written (the exports read-only) is kept on
// disk, and its report is written after a restart once the exports are
// writable again, whether it closed while the connector ran or the stop
// closed it.
func TestE2E_aSessionWhoseReportCannotBeWrittenIsWrittenAfterARestart(t *testing.T) {
	tests := []struct {
		name    string
		session map[string]any
		// parked: the session closes while the connector runs, so its report
		// fails before the stop; the console gets session-report-pending, then
		// its resolution once the report is written.
		parked bool
	}{
		{name: "closed while running", session: map[string]any{"delay": "2s"}, parked: true},
		{name: "closed by the stop", session: map[string]any{"delay": "1h"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if os.Geteuid() == 0 {
				t.Skip("a read-only folder does not stop root")
			}
			gm := gmalware.New(t)
			in := harness.Start(t, gm, harness.Options{
				Agent:   true,
				Plugins: map[string]map[string]any{"session": tt.session},
			})
			if err := os.Chmod(in.Export, 0o500); err != nil { //nolint:gosec // G302: the scenario needs read-only exports
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.Chmod(in.Export, 0o700); err != nil { //nolint:gosec // G302: restores owner access so t.TempDir can clean it
					t.Errorf("could not restore %s: %v", in.Export, err)
				}
			})
			content := []byte("tom file of a session whose report cannot be written")
			in.Drop(t, "a.txt", content)
			in.WaitFor(t, "the delivery", func() bool { return in.InOutput("a.txt") })
			if tt.parked {
				in.WaitFor(t, "the console error session-report-pending", func() bool {
					return slices.Contains(in.Console.ErrorTypes(), "session-report-pending")
				})
				// The console hands the error it holds to the next run, which can
				// then resolve it (the fake only hands what is seeded).
				in.Console.SeedUnresolved(map[string]string{"session-report-pending": "raised before the restart"})
			}
			if n := in.ReportCount(); n != 0 {
				t.Fatalf("%d session reports with read-only exports, want none", n)
			}

			in.Stop(t)
			if err := os.Chmod(in.Export, 0o700); err != nil { //nolint:gosec // G302: the exports are writable again
				t.Fatal(err)
			}
			// The connector is stopped: this only starts it again.
			in.CrashAndRestart(t)

			in.WaitFor(t, "the report of the session", func() bool { return len(in.ReportsOf(t, content)) > 0 })
			if entries := in.ReportsOf(t, content); len(entries) != 1 {
				t.Errorf("%d report entries name the file, want exactly one", len(entries))
			}
			if tt.parked {
				in.WaitFor(t, "the resolution of session-report-pending", func() bool {
					return slices.Contains(in.Console.ResolvedTypes(), "session-report-pending")
				})
			}
			if slices.Contains(in.Console.ErrorTypes(), "session-report-lost") {
				t.Error("the console got session-report-lost: the session was kept, not lost")
			}
		})
	}
}

// dropAs writes a file in INPUT below the owner folder of user.
func dropAs(t *testing.T, in *harness.Instance, user, rel string, content []byte) string {
	t.Helper()
	path := filepath.Join(in.Input, user, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	harness.Write(t, path, content)
	return path
}

// reportFiles lists the session reports of user.
func reportFiles(t *testing.T, in *harness.Instance, user string) []string {
	t.Helper()
	return harness.GlobOne(t, filepath.Join(in.Export, user, datamodel.SessionReportPrefix+"*"))
}

// entriesOf returns the entries of the session reports of user.
func entriesOf(t *testing.T, in *harness.Instance, user string) []datamodel.Report {
	t.Helper()
	reports, problems := harness.ReadSessionReports(filepath.Join(in.Export, user))
	if len(problems) != 0 {
		t.Fatalf("the session reports of %s are unreadable: %v", user, problems)
	}
	var all []datamodel.Report
	for _, entries := range reports {
		all = append(all, entries...)
	}
	return all
}

// A deposit of several hundred small files (a .git folder) split by a slow
// analysis of someone else's file, with the only worker saturated, is one
// session and one report: not one per burst, not one per file.
func TestE2E_aDepositOfSeveralHundredFilesBehindASaturatedWorkerIsOneSessionAndOneReport(t *testing.T) {
	tests := []struct {
		name string
		half int
		slow time.Duration
	}{
		{name: "150 files before the slow analysis and 150 during it", half: 150, slow: 8 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gm := gmalware.New(t)
			slow := []byte("jerry slow")
			gm.DelayResultOf(slow, tt.slow)
			in := harness.Start(t, gm, harness.Options{Config: map[string]any{"workers": 1}})
			for i := range tt.half {
				in.Drop(t, fmt.Sprintf(".git/objects/%02x/a%03d", i%256, i), []byte(fmt.Sprintf("tom blob %d", i)))
			}
			time.Sleep(300 * time.Millisecond)
			dropAs(t, in, "jerry", "slow.txt", slow)
			in.WaitFor(t, "the slow analysis of Jerry to hold the worker", func() bool { return len(gm.SubmittedNames(slow)) > 0 })
			for i := tt.half; i < 2*tt.half; i++ {
				in.Drop(t, fmt.Sprintf(".git/objects/%02x/b%03d", i%256, i), []byte(fmt.Sprintf("tom blob %d", i)))
			}

			in.WaitFor(t, "the report of Tom", func() bool { return len(reportFiles(t, in, "tom")) >= 1 })
			in.WaitFor(t, "every file of Tom in a report", func() bool { return len(entriesOf(t, in, "tom")) >= 2*tt.half })
			if files := reportFiles(t, in, "tom"); len(files) != 1 {
				t.Fatalf("Tom has %d reports %v, want one session and one report", len(files), files)
			}
			if got := len(entriesOf(t, in, "tom")); got != 2*tt.half {
				t.Errorf("the reports have %d files, want %d", got, 2*tt.half)
			}
		})
	}
}

// A file that is deleted, rewritten, or replaced by a refused one (a link, an
// empty file) while it is analyzed must not hold the session of its owner: the
// session closes after the delay and a report is written. What 2.txt became is
// then delivered, as any new file; gone or a link, it is reported once, with
// its original content and the error changedDuringAnalysis, and nothing is
// done to it.
func TestE2E_aFileThatChangesDuringItsAnalysisNeverBlocksTheSession(t *testing.T) {
	const changedDuringAnalysis = "file changed during analysis"
	second := []byte("tom second")
	tests := []struct {
		name   string
		change func(t *testing.T, in *harness.Instance, p string)
		// delivered tells whether 2.txt ends in OUTPUT, holding want, with the
		// not-analyzed reason; otherwise it is reported in error, and is left in
		// INPUT as a link when link is set.
		delivered bool
		want      []byte
		reason    datamodel.NotAnalyzedReason
		link      bool
	}{
		{name: "deleted", change: func(t *testing.T, _ *harness.Instance, p string) {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "rewritten", change: func(t *testing.T, _ *harness.Instance, p string) {
			harness.Write(t, p, []byte("tom rewritten content"))
		}, delivered: true, want: []byte("tom rewritten content")},
		{name: "replaced by a link", change: func(t *testing.T, in *harness.Instance, p string) {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(in.Input, "tom", "1.txt"), p); err != nil {
				t.Fatal(err)
			}
		}, link: true},
		{name: "emptied", change: func(t *testing.T, _ *harness.Instance, p string) {
			if err := os.Truncate(p, 0); err != nil {
				t.Fatal(err)
			}
		}, delivered: true, want: []byte{}, reason: datamodel.NotAnalyzedEmpty},
		{name: "deleted then recreated", change: func(t *testing.T, _ *harness.Instance, p string) {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			time.Sleep(30 * time.Millisecond)
			harness.Write(t, p, []byte("tom recreated"))
		}, delivered: true, want: []byte("tom recreated")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gm := gmalware.New(t)
			slow := []byte("jerry slow")
			gm.DelayResultOf(slow, 10*time.Second)
			in := harness.Start(t, gm, harness.Options{Config: map[string]any{
				"workers":    1,
				"monitoring": map[string]any{"modification_delay": "50ms"},
			}})
			in.Drop(t, "1.txt", []byte("tom first"))
			in.WaitFor(t, "the session of Tom", func() bool { return len(spoolFiles(t, in)) == 1 })
			dropAs(t, in, "jerry", "slow.txt", slow)
			in.WaitFor(t, "the worker to be held", func() bool { return len(gm.SubmittedNames(slow)) > 0 })
			p := in.Drop(t, "2.txt", second)
			time.Sleep(150 * time.Millisecond)
			tt.change(t, in, p)

			in.WaitFor(t, "the session of Tom to be closed", func() bool {
				return len(reportFiles(t, in, "tom")) >= 1
			})
			if len(entriesOf(t, in, "tom")) == 0 {
				t.Error("the reports of Tom are empty")
			}
			if !in.InOutput("1.txt") {
				t.Error("1.txt is not in OUTPUT")
			}
			if tt.delivered {
				in.WaitFor(t, "the report entry of what 2.txt became", func() bool { return in.EntriesAt(p, tt.want) > 0 })
				if got, err := os.ReadFile(filepath.Clean(filepath.Join(in.Output, "tom", "2.txt"))); err != nil || !bytes.Equal(got, tt.want) {
					t.Errorf("OUTPUT holds %q (%v) for 2.txt, want %q", got, err, tt.want)
				}
				for _, e := range entriesOf(t, in, "tom") {
					if e.Filename == p && e.NotAnalyzedReason != tt.reason {
						t.Errorf("2.txt is reported with the reason %q, want %q", e.NotAnalyzedReason, tt.reason)
					}
				}
				return
			}
			entries := func() []datamodel.Report {
				return slices.DeleteFunc(entriesOf(t, in, "tom"), func(e datamodel.Report) bool { return e.Filename != p })
			}
			in.WaitFor(t, "the report entry of 2.txt", func() bool { return len(entries()) > 0 })
			if got := entries(); len(got) != 1 || got[0].SHA256 != gmalware.SHA256Hex(second) || got[0].Error != changedDuringAnalysis {
				t.Errorf("2.txt is reported %+v, want once, with its original SHA256 and the error %q", got, changedDuringAnalysis)
			}
			if in.InOutput("2.txt") {
				t.Error("2.txt was delivered")
			}
			if info, err := os.Lstat(p); tt.link && (err != nil || info.Mode()&os.ModeSymlink == 0) {
				t.Errorf("the link 2.txt left INPUT (%v)", err)
			}
		})
	}
}

// The queue is saturated for longer than inflight_timeout: the session of
// Tom is closed while files of its folder still wait, and the files that waited
// open a new session with their own report: none is lost.
func TestE2E_aQueueSaturatedBeyondTheInflightTimeoutClosesTheSession(t *testing.T) {
	tests := []struct {
		name     string
		inflight string
		slow     time.Duration
	}{
		{name: "a 3 s inflight timeout behind a 20 s analysis", inflight: "3s", slow: 20 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gm := gmalware.New(t)
			slow := []byte("jerry slow")
			gm.DelayResultOf(slow, tt.slow)
			in := harness.Start(t, gm, harness.Options{
				Config:  map[string]any{"workers": 1},
				Plugins: map[string]map[string]any{"session": {"delay": "1s", "inflight_timeout": tt.inflight}},
			})
			in.Drop(t, "1.txt", []byte("tom first"))
			in.WaitFor(t, "the session of Tom", func() bool { return len(spoolFiles(t, in)) == 1 })
			dropAs(t, in, "jerry", "slow.txt", slow)
			in.WaitFor(t, "the worker to be held", func() bool { return len(gm.SubmittedNames(slow)) > 0 })
			in.Drop(t, "2.txt", []byte("tom second"))
			in.Drop(t, "3.txt", []byte("tom third"))

			in.WaitFor(t, "the first report of Tom", func() bool { return len(reportFiles(t, in, "tom")) >= 1 })
			if _, done := gm.Given(gmalware.SHA256Hex(slow)); done {
				t.Fatal("the slow analysis ended before the session was closed: the saturation was not held long enough")
			}
			in.WaitFor(t, "the three files of Tom to be in a report", func() bool { return len(entriesOf(t, in, "tom")) >= 3 })
			seen := map[string]int{}
			for _, e := range entriesOf(t, in, "tom") {
				seen[filepath.Base(e.Filename)]++
			}
			for _, name := range []string{"1.txt", "2.txt", "3.txt"} {
				if seen[name] != 1 {
					t.Errorf("%s appears %d times in the reports of Tom %v, want once", name, seen[name], seen)
				}
			}
		})
	}
}
