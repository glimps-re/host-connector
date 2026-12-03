//go:build linux && (e2e || e2e_core)

package core

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

// A restore never replaces a file. With another file at the place the
// quarantined one came from, the restore is refused, the other file is
// untouched, the container is kept and the malware is not restored; once the
// place is free the same restore works.
func TestE2E_restoreNeverReplacesAFile(t *testing.T) {
	tests := []struct {
		name string
		bad  []byte
	}{
		{name: "an empty file the connector leaves where the malware was", bad: []byte("a malware that is restored onto an occupied place")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gm := gmalware.New(t)
			in := harness.Start(t, gm, harness.Options{Agent: true, Config: map[string]any{"unanalyzable_policy": map[string]any{"empty": "skip"}}})
			gm.MarkMalicious(tt.bad)
			path := in.Drop(t, "bad.txt", tt.bad)
			in.AwaitQuarantine(t, path, tt.bad)

			// An empty file now sits where the malware was: with empty skip the
			// connector leaves it there while the restore is tried.
			harness.Write(t, path, nil)

			in.RestoreFile(t, path, tt.bad, "destination already exists")
			if in.Gone(in.LockOf(path, tt.bad)) {
				t.Error("the container is gone although nothing was restored")
			}
			if got, err := os.ReadFile(filepath.Clean(path)); err != nil || bytes.Contains(got, tt.bad) {
				t.Errorf("the file in the way was changed: %d bytes, %v", len(got), err)
			}
			if in.OutputHas(t, tt.bad) {
				t.Error("the malware reached OUTPUT although its restore was refused")
			}

			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			in.RestoreFile(t, path, tt.bad, "")
			in.WaitFor(t, "the restored file to be delivered", func() bool { return in.OutputHas(t, tt.bad) })
		})
	}
}

// A container whose registry entry is lost (the registry is in
// memory and the connector restarted) is restored only under a watched folder.
func TestE2E_restoreWithoutRegistryEntry(t *testing.T) {
	t.Parallel()
	elsewhere := t.TempDir()
	tests := []struct {
		name     string
		scenario harness.Scenario
	}{
		// Outside the watched folders the restore is refused and nothing is written.
		{
			name: "a restart that watches another folder",
			scenario: harness.Scenario{
				Agent: true,
				Files: []harness.File{{Path: "bad.txt", Content: []byte("a malware whose registry entry is lost by a restart"), Verdict: harness.Malicious}},
				Steps: []harness.Step{
					harness.Await("bad.txt", harness.Outcome{In: harness.Quarantine, Malware: datamodel.MalwareDetected}),
					harness.Restart(map[string]any{"paths": []string{elsewhere}}),
					harness.Restore("bad.txt", "below a watched path"),
				},
				Want: map[string]harness.Outcome{
					"bad.txt": {In: harness.Quarantine, Malware: datamodel.MalwareDetected},
				},
				WantMitigations: []string{"malware"},
			},
		},
		// Under a watched folder the same restore is served, the console is
		// told that the registry did not know the file, and the restored file is
		// delivered once.
		{
			name: "a restart on the same folders",
			scenario: harness.Scenario{
				Agent: true,
				Files: []harness.File{{Path: "bad.txt", Content: []byte("a malware whose registry entry is lost by a restart"), Verdict: harness.Malicious}},
				Steps: []harness.Step{
					harness.Await("bad.txt", harness.Outcome{In: harness.Quarantine, Malware: datamodel.MalwareDetected}),
					harness.Restart(nil),
					harness.Restore("bad.txt", ""),
				},
				Want: map[string]harness.Outcome{
					"bad.txt": {In: harness.Output, Restored: true},
				},
				WantMitigations:   []string{"malware"},
				WantConsoleErrors: []string{"quarantine-restore-unregistered"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			harness.Run(t, tt.scenario)
		})
	}
}

// A restored file that is delivered is listed as not analyzed with the
// reason "restored": it was not analyzed, so it must not pass for analyzed.
// The detection that quarantined it earlier stays in the reports, and an
// ordinary file of the same run carries no reason.
func TestE2E_aRestoredFileIsListedAsNotAnalyzed(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		bad  []byte
	}{
		{name: "a restored malware beside an ordinary file", bad: []byte("this content is a malware, restored then reported as not analyzed")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := harness.Run(t, harness.Scenario{
				Agent: true,
				Files: []harness.File{{Path: "bad.txt", Content: tt.bad, Verdict: harness.Malicious}},
				Steps: []harness.Step{
					harness.Await("bad.txt", harness.Outcome{In: harness.Quarantine, Malware: datamodel.MalwareDetected}),
					harness.Restore("bad.txt", ""),
					harness.AddFileToInput(harness.File{Path: "clean.txt", Content: []byte("an ordinary file that is analyzed")}),
				},
				Want: map[string]harness.Outcome{
					"bad.txt":   {In: harness.Output, Restored: true},
					"clean.txt": {In: harness.Output},
				},
				WantMitigations: []string{"malware"},
			})
			if !slices.ContainsFunc(harness.ReadReports(in)[gmalware.SHA256Hex(tt.bad)], func(e datamodel.Report) bool { return e.Malicious }) {
				t.Error("the detection that quarantined the file is gone from the reports")
			}
		})
	}
}

// A release is per file. A content that an operator restored, deposited
// again at other paths, is a new file there: refused under a forbidden path,
// with the reason of the path rule, and analyzed and quarantined elsewhere.
func TestE2E_aRestoredContentAtOtherPathsIsANewFile(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		bad  []byte
	}{
		{name: "deposited under a forbidden path and elsewhere", bad: []byte("a malware that an operator restores")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			harness.Run(t, harness.Scenario{
				Agent:  true,
				Config: harness.PathFilter([]string{`/forbidden/`}, nil),
				Files:  []harness.File{{Path: "bad.txt", Content: tt.bad, Verdict: harness.Malicious}},
				Steps: []harness.Step{
					harness.Await("bad.txt", harness.Outcome{In: harness.Quarantine, Malware: datamodel.MalwareDetected}),
					harness.Restore("bad.txt", ""),
					harness.AddFileToInput(
						harness.File{Path: "forbidden/y.txt", Content: tt.bad, Verdict: harness.Malicious},
						harness.File{Path: "elsewhere/z.txt", Content: tt.bad, Verdict: harness.Malicious},
					),
				},
				Want: map[string]harness.Outcome{
					"bad.txt":         {In: harness.Output, Restored: true},
					"forbidden/y.txt": {In: harness.Quarantine, Malware: datamodel.FilteredFilePath},
					"elsewhere/z.txt": {In: harness.Quarantine, Malware: datamodel.MalwareDetected},
				},
				WantMitigations: []string{"malware", "filepath", "malware"},
			})
		})
	}
}

// With the quarantine and the deletion off, a refused restored file stays
// in INPUT, reported once and not retried at each pass. The restored mark is
// set while the quarantine is on, then the actions are turned off by the console
// and the content is deposited under a forbidden path.
func TestE2E_aRefusedRestoredFileStaysInInputWithoutRetry(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		bad  []byte
	}{
		{name: "quarantine and deletion off", bad: []byte("a malware that an operator restores, then is refused for its path")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := harness.Run(t, harness.Scenario{
				Agent: true,
				Config: harness.MergeMaps(harness.PathFilter([]string{`/forbidden/`}, nil), map[string]any{
					"monitoring": map[string]any{"period": "2s"},
				}),
				Files: []harness.File{{Path: "bad.txt", Content: tt.bad, Verdict: harness.Malicious}},
				Steps: []harness.Step{
					harness.Await("bad.txt", harness.Outcome{In: harness.Quarantine, Malware: datamodel.MalwareDetected}),
					harness.Restore("bad.txt", ""),
					harness.Await("bad.txt", harness.Outcome{In: harness.Output, Restored: true}),
					harness.UpdateConfig(map[string]any{"actions": map[string]any{"quarantine": false, "delete": false}}, ""),
					harness.AddFileToInput(harness.File{Path: "forbidden/y.txt", Content: tt.bad, Verdict: harness.Malicious}),
				},
				Want: map[string]harness.Outcome{
					"bad.txt":         {In: harness.Output, Restored: true},
					"forbidden/y.txt": {In: harness.Input, Malware: datamodel.FilteredFilePath},
				},
				WantMitigations: []string{"malware", "filepath"},
			})
			if count := in.EntriesAt(filepath.Join(in.Input, "tom", "forbidden/y.txt"), tt.bad); count != 1 {
				t.Errorf("the refused file is reported %d times, want once", count)
			}
		})
	}
}
