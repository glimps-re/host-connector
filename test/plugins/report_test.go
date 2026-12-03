//go:build linux && (e2e || e2e_plugins)

package plugins

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

// With the report plugin, the session report is a PDF that bears the
// reserved name in the exports, not a JSON file.
func TestE2E_sessionReportIsAPDF(t *testing.T) {
	gm := gmalware.New(t)
	bad := []byte("a malware that makes a report")
	gm.MarkMalicious(bad)
	in := harness.Start(t, gm, harness.Options{Agent: true, Plugins: map[string]map[string]any{"report": {}}})
	in.Drop(t, "bad.txt", bad)
	pattern := filepath.Join(in.Export, "tom", datamodel.SessionReportPrefix+"tom-*.pdf")
	in.WaitFor(t, "the PDF report in the exports", func() bool { return len(harness.GlobOne(t, pattern)) > 0 })
	reports := harness.GlobOne(t, filepath.Join(in.Export, "tom", "*"))
	if len(reports) != 1 {
		t.Fatalf("exports = %v, want the PDF report only", reports)
	}
	name := filepath.Base(reports[0])
	if !strings.HasPrefix(name, datamodel.SessionReportPrefix+"tom-") || filepath.Ext(name) != ".pdf" {
		t.Errorf("report name = %q, want %stom-<time>.pdf", name, datamodel.SessionReportPrefix)
	}
	raw, err := os.ReadFile(filepath.Clean(reports[0]))
	if err != nil || !bytes.HasPrefix(raw, []byte("%PDF")) {
		t.Errorf("the report is not a PDF: %v", err)
	}
	if fallbackEvents(in) > 0 {
		t.Error("the connector fell back to JSON although the renderer works")
	}
}

// fallbackEvents counts the session-report-fallback errors the console was
// sent.
func fallbackEvents(in *harness.Instance) (n int) {
	for _, typ := range in.Console.ErrorTypes() {
		if typ == "session-report-fallback" {
			n++
		}
	}
	return n
}

// failingTemplate writes a report template that parses at start and fails at
// every execution, and returns its path.
func failingTemplate(t *testing.T) string {
	t.Helper()
	templ := filepath.Join(t.TempDir(), "report.html.tmpl")
	harness.Write(t, templ, []byte("<html>{{ .NoSuchField }}</html>"))
	return templ
}

// Mirrors
// TestReportGeneration_aGeneratorThatFailsNTimesGivesTheReportOrTheJSONFallback:
// a generator that fails is tried again report_retries times, once per tick of
// the session monitor (counted by
// TestSession_aFailingGeneratorIsRetriedThenTheJSONFallbackIsWritten); when it
// fails once more the report is not lost: the
// session writes the JSON fallback under the reserved name, the console is
// told, and the delivered files are in that report. The template parses at
// start and fails at every execution; the cases where a later attempt succeeds
// are covered by the session plugin test above.
func TestE2E_failingReportGeneratorFallsBackToJSON(t *testing.T) {
	tests := []struct {
		name    string
		users   []string
		session map[string]any
	}{
		{name: "one retry", users: []string{"tom"}, session: map[string]any{"report_retries": 1, "report_timeout": "30s"}},
		{name: "3 retries", users: []string{"tom"}, session: map[string]any{"report_retries": 3, "report_timeout": "30s"}},
		// From TestReportGeneration_theFallbackEventIsRaisedOnceForSeveralSessions: the
		// sessions of several owners whose report cannot be generated each get their
		// JSON report, and the console is told once. The default report_timeout.
		{name: "three owners", users: []string{"tom", "jerry", "spike"}, session: map[string]any{"report_retries": 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gm := gmalware.New(t)
			in := harness.Start(t, gm, harness.Options{
				Agent: true,
				Plugins: map[string]map[string]any{
					"report":  {"template_path": failingTemplate(t)},
					"session": tt.session,
				},
			})
			for _, user := range tt.users {
				dropAs(t, in, user, "a.txt", []byte("a file of "+user))
			}
			for _, user := range tt.users {
				in.WaitFor(t, "the JSON fallback of "+user, func() bool {
					return len(harness.GlobOne(t, filepath.Join(in.Export, user, datamodel.SessionReportPrefix+"*.json"))) == 1
				})
			}
			in.WaitFor(t, "the console to be told", func() bool { return fallbackEvents(in) > 0 })
			in.WaitFor(t, "the delivery", func() bool { return in.InOutput("a.txt") })
			for _, user := range tt.users {
				if reports := harness.GlobOne(t, filepath.Join(in.Export, user, "*")); len(reports) != 1 {
					t.Errorf("exports of %s = %v, want the JSON report only", user, reports)
				}
				if got := in.ReportsOf(t, []byte("a file of "+user)); len(got) != 1 {
					t.Errorf("entries for the file of %s in the fallback = %d, want 1", user, len(got))
				}
			}
			if got := fallbackEvents(in); got != 1 {
				t.Errorf("%d session-report-fallback events, want 1", got)
			}
		})
	}
}
