//go:build linux

package main

import (
	"context"
	"errors"
	"iter"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

const (
	stopCutMessage    = "reported as JSON: the stop left no time to generate its report"
	stopCutLogMessage = "the stop left no time to generate the session report, a JSON fallback is written"
)

func blockingGenerator(ctx context.Context, _ datamodel.ScanContext, _ iter.Seq2[datamodel.Report, error]) (plugins.GeneratedReport, error) {
	<-ctx.Done()
	return plugins.GeneratedReport{}, ctx.Err()
}

func TestCloseAllSessions_aGeneratorCutByTheStopFallsBackWithoutAnEvent(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		users []string
	}{
		{name: "one session", users: []string{"tom"}},
		{name: "three sessions", users: []string{"tom", "jerry", "spike"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newReportFixture(t, Config{})
			console := &syncLogs{}
			f.p.consoleLogger = slog.New(slog.NewTextHandler(console, nil))
			f.hcc.GenerateReportFunc = blockingGenerator
			var raised atomic.Int32
			f.hcc.NotifyErrorFunc = func(_ context.Context, key string, _ error) {
				if key == fallbackEvent {
					raised.Add(1)
				}
			}
			for _, u := range tt.users {
				f.scanned(u, "a.txt")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			fbCtx, fbCancel := fallbackContext(ctx)
			defer fbCancel()
			f.p.closeAllSessions(ctx, fbCtx)

			for _, u := range tt.users {
				if got := len(f.exported(u)); got != 1 {
					t.Errorf("exported files of %s = %d, want 1", u, got)
				}
			}
			if got := raised.Load(); got != 0 {
				t.Errorf("%s raised %d times, want 0", fallbackEvent, got)
			}
			for _, u := range tt.users {
				want := `level=WARN msg="session \"` + u + `\" ` + stopCutMessage + `"`
				if got := strings.Count(console.String(), want); got != 1 {
					t.Errorf("console warnings for %s = %d, want 1\n%s", u, got, console.String())
				}
			}
			if got := strings.Count(f.logs.String(), `level=WARN msg="`+stopCutLogMessage+`"`); got != len(tt.users) {
				t.Errorf("log warnings = %d, want %d\n%s", got, len(tt.users), f.logs.String())
			}
			if strings.Contains(f.logs.String(), "level=ERROR") || strings.Contains(console.String(), "level=ERROR") {
				t.Errorf("a cut by the stop is not an error:\n%s\n%s", f.logs.String(), console.String())
			}
		})
	}
}

func TestCloseAllSessions_aGeneratorFailingBeforeTheDeadlineStillRaisesTheEvent(t *testing.T) {
	t.Parallel()
	f := newReportFixture(t, Config{})
	console := &syncLogs{}
	f.p.consoleLogger = slog.New(slog.NewTextHandler(console, nil))
	f.hcc.GenerateReportFunc = func(context.Context, datamodel.ScanContext, iter.Seq2[datamodel.Report, error]) (plugins.GeneratedReport, error) {
		return plugins.GeneratedReport{}, errors.New("no browser")
	}
	var raised atomic.Int32
	f.hcc.NotifyErrorFunc = func(_ context.Context, key string, _ error) {
		if key == fallbackEvent {
			raised.Add(1)
		}
	}
	f.scanned("tom", "a.txt")
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	fbCtx, fbCancel := fallbackContext(ctx)
	defer fbCancel()
	f.p.closeAllSessions(ctx, fbCtx)

	if got := raised.Load(); got != 1 {
		t.Errorf("%s raised %d times, want 1", fallbackEvent, got)
	}
	if strings.Contains(console.String(), stopCutMessage) {
		t.Errorf("a failure is not a cut:\n%s", console.String())
	}
}

func TestCloseAllSessions_aReportTimeoutShorterThanTheStopStillRaisesTheEvent(t *testing.T) {
	t.Parallel()
	f := newReportFixture(t, Config{ReportTimeout: 100 * time.Millisecond})
	console := &syncLogs{}
	f.p.consoleLogger = slog.New(slog.NewTextHandler(console, nil))
	f.hcc.GenerateReportFunc = blockingGenerator
	var raised atomic.Int32
	f.hcc.NotifyErrorFunc = func(_ context.Context, key string, _ error) {
		if key == fallbackEvent {
			raised.Add(1)
		}
	}
	f.scanned("tom", "a.txt")
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	fbCtx, fbCancel := fallbackContext(ctx)
	defer fbCancel()
	f.p.closeAllSessions(ctx, fbCtx)

	if got := raised.Load(); got != 1 {
		t.Errorf("%s raised %d times, want 1", fallbackEvent, got)
	}
	if strings.Contains(console.String(), stopCutMessage) {
		t.Errorf("a report_timeout is not a cut:\n%s", console.String())
	}
	if got := len(f.exported("tom")); got != 1 {
		t.Errorf("exported files = %d, want 1", got)
	}
}
