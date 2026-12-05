//go:build linux && (e2e || e2e_core)

package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

// quietRescans is how long the connector is watched after a restart: several
// rescans of one second and the modification delay.
const quietRescans = 6 * time.Second

// stateDB is the path of a database in a folder private to the user: the
// store refuses the group and others rights a umask of 002 leaves.
func stateDB(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: t.TempDir creates the folder 0777 minus umask, the store needs it private
		t.Fatal(err)
	}
	return filepath.Join(dir, "monitor.db")
}

func stateConfig(db string, extra map[string]any) map[string]any {
	monitoring := map[string]any{"period": "1s", "modification_delay": "1s"}
	if db != "" {
		monitoring["state_db"] = db
	}
	return harness.MergeMaps(map[string]any{
		"actions":    map[string]any{"move": false},
		"monitoring": monitoring,
	}, extra)
}

func awaitReport(t *testing.T, in *harness.Instance, content []byte) {
	t.Helper()
	sha := gmalware.SHA256Hex(content)
	in.WaitFor(t, "the report of "+sha[:8], func() bool { return len(harness.ReadReports(in)[sha]) > 0 })
}

// probe drops a new file and waits for it to be submitted: the monitor has
// then looked at the folder after the restart.
func probe(t *testing.T, in *harness.Instance, name string) {
	t.Helper()
	content := []byte("probe " + name)
	in.Drop(t, name, content)
	in.NamesOf(t, content)
}

// A file left in INPUT is not analyzed again by a restart when the base
// remembers it. Another setting of the configuration clears the base; a
// secret alone does not.
func TestE2E_aRestartDoesNotAnalyzeAgainWhatTheBaseRemembers(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		state  bool
		change map[string]any
		want   int
	}{
		{name: "same configuration", state: true, want: 1},
		{name: "another API key alone", state: true, change: map[string]any{"gmalware_api_token": "11111111-11111111-11111111-11111111-11111111"}, want: 1},
		{name: "another setting", state: true, change: map[string]any{"workers": 3}, want: 2},
		{name: "without a base", state: false, want: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			content := []byte("a file left in INPUT across a restart: " + tt.name)
			db := ""
			if tt.state {
				db = stateDB(t)
			}
			gm := gmalware.New(t)
			in := harness.Start(t, gm, harness.Options{Agent: true, Config: stateConfig(db, nil)})
			in.WaitMonitoring(t)
			in.Drop(t, "kept.txt", content)
			in.NamesOf(t, content)
			awaitReport(t, in, content)

			in.Restart(t, tt.change)
			probe(t, in, "after-the-restart.txt")
			if tt.want > 1 {
				in.WaitFor(t, "the file to be analyzed again", func() bool { return in.Submissions(content) >= tt.want })
			}
			time.Sleep(quietRescans)
			if got := in.Submissions(content); got != tt.want {
				t.Errorf("the file was submitted %d times, want %d", got, tt.want)
			}
		})
	}
}

// From TestFileTable_shareLargerThanTheTableIsAnalysedOnce: with the base, a
// share larger than the table is analyzed once, then left alone.
func TestE2E_aShareLargerThanTheTableIsAnalyzedOnceWithTheBase(t *testing.T) {
	const files = 3000
	long := strings.Repeat("n", 180)
	content := func(i int) []byte { return []byte(fmt.Sprintf("file number %d of a share larger than the table", i)) }
	gm := gmalware.New(t)
	in := harness.Start(t, gm, harness.Options{Agent: true, Config: harness.MergeMaps(stateConfig(stateDB(t), nil), map[string]any{
		"monitoring": map[string]any{"max_tracked_memory": "1MiB", "period": "2s"},
	})})
	in.WaitMonitoring(t)
	for i := range files {
		in.Drop(t, fmt.Sprintf("%s%05d.txt", long, i), content(i))
	}
	analyzed := func() (n int) {
		for i := range files {
			if in.Submissions(content(i)) > 0 {
				n++
			}
		}
		return n
	}
	in.WaitFor(t, "every file to be analyzed", func() bool { return analyzed() == files })
	time.Sleep(5 * 2 * time.Second)
	again := 0
	for i := range files {
		if in.Submissions(content(i)) != 1 {
			again++
		}
	}
	if again > 0 {
		t.Errorf("%d files out of %d were submitted more than once", again, files)
	}
}
