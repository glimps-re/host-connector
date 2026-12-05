//go:build linux && (e2e || e2e_core)

package core

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

// wedgedSessions is how many sessions the Stop/Start test holds open: enough
// for a PDF render per session, few enough to keep the wedged renders cheap.
const wedgedSessions = 3

// wedgedTemplate writes a page, then makes about 2^41 recursive calls without
// ever checking its context: a report generator that never returns. It burns
// up to two cores, so the tests that use it must not call t.Parallel.
func wedgedTemplate(t *testing.T) string {
	t.Helper()
	templ := filepath.Join(t.TempDir(), "report.html.tmpl")
	const body = `{{define "r"}}{{if .}}{{template "r" (slice . 1)}}{{template "r" (slice . 1)}}{{end}}{{end}}` +
		`<html>{{template "r" "0123456789012345678901234567890123456789"}}</html>`
	harness.Write(t, templ, []byte(body))
	return templ
}

// requireWedgeAbandoned fails unless the renderer gave up on the template:
// without it a run that never rendered a PDF would pass for nothing. The Error
// is logged 2 s after the abandon.
func requireWedgeAbandoned(t *testing.T, in *harness.Instance) {
	t.Helper()
	in.WaitFor(t, "the wedged template abandoned", func() bool { return in.LogHas("report template did not stop") })
}

// A report template that never returns must not keep the session plugin from
// closing: a valid update-config is acknowledged in bound and applied.
func TestE2E_reconfigureWithAWedgedReportTemplateIsAcknowledgedInBound(t *testing.T) {
	gm := gmalware.New(t)
	in := startLoaded(t, gm, wedgedTemplate(t))
	reconfigureUnderLoad(t, gm, in)
	requireWedgeAbandoned(t, in)
}

// Same defect through the console Stop then Start: neither is refused and
// processing resumes.
func TestE2E_consoleStopThenStartWithAWedgedReportTemplateResumesProcessing(t *testing.T) {
	gm := gmalware.New(t)
	in := startLoaded(t, gm, wedgedTemplate(t))
	users := openSessions(t, in, wedgedSessions)

	pushAcked(t, in, "stop")
	pushAcked(t, in, "start")

	content := []byte("after the start")
	in.Expect.CrashLost(content)
	dropFor(t, in, users[0], "after.txt", content)
	in.WaitFor(t, "a file dropped after the start analyzed", func() bool { return deliveredFor(in, users[0], "after.txt") })
	requireWedgeAbandoned(t, in)
	if slices.Contains(in.Console.ErrorTypes(), "host-bad-config") {
		t.Error("host-bad-config raised by a valid stop and start")
	}
}
