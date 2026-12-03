//go:build linux

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/quarantine"
)

// The folder of a session is named by depositors, who can also replace it in
// the export with a link: the report is then refused, and nothing is written
// where the link points.
func TestSessionPlugin_aSessionFolderThatIsALinkGetsNoReport(t *testing.T) {
	export, outside := t.TempDir(), t.TempDir()
	hcc := newMockHCC(t)
	plugin := &SessionPlugin{}
	if err := plugin.Init(&Config{ReportTimeout: time.Minute, MaxDuration: 24 * time.Hour, MaxSpoolSize: "1GiB", InflightTimeout: 24 * time.Hour, RootFolder: t.TempDir(), Depth: 1, Delay: time.Hour, Exports: []string{export}}, hcc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := plugin.Close(t.Context()); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	if err := os.Symlink(outside, filepath.Join(export, "team")); err != nil {
		t.Fatal(err)
	}
	session := testSession(t, "team", time.Unix(1_700_000_000, 0), []string{filepath.Join(export, "team")}, datamodel.Report{Filename: "a"})
	if err := plugin.writeSessionReport(t.Context(), newClosing(session), viaJSON); err == nil {
		t.Error("writeSessionReport() succeeded through a link")
	}
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("the plugin wrote through the link: %v", entries)
	}
}

// A writer of the session folder swaps the temporary report for its own file
// while the report is written: its file is never published as the report.
func TestSaveReport_aTemporaryReportSwappedIsNeverPublished(t *testing.T) {
	f := newRetention(t, Config{})
	dir := filepath.Join(f.export, "team")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	produce := func(w io.Writer) error {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 {
			t.Fatalf("temporary report: %v, %v", entries, err)
		}
		tmp := filepath.Join(dir, entries[0].Name())
		if err := os.Rename(tmp, tmp+".aside"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tmp, []byte("forged report"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = io.WriteString(w, "the real report")
		return err
	}
	final := filepath.Join(dir, "report-session-team-1.json")
	if res := f.p.saveReport(produce, targetAt(final)); len(res) != 1 || !errors.Is(res[0].err, quarantine.ErrSourceChanged) {
		t.Fatalf("results = %+v, want ErrSourceChanged", res)
	}
	if _, err := os.Lstat(final); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a report was published: %v", err)
	}
}
