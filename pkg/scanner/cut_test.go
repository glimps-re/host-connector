package scanner

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk/events"
	"github.com/glimps-re/go-gdetect/pkg/gdetect"
	gdetectMock "github.com/glimps-re/go-gdetect/pkg/gdetect/mock"
)

type metricCounter struct {
	processed, errored atomic.Int32
}

func (m *metricCounter) AddItemProcessed(int64) { m.processed.Add(1) }
func (m *metricCounter) AddErrorItem()          { m.errored.Add(1) }

func countMetrics(t *testing.T) *metricCounter {
	t.Helper()
	m := &metricCounter{}
	prev := MetricCollecter
	MetricCollecter = m
	t.Cleanup(func() { MetricCollecter = prev })
	return m
}

type gmalwareErrors struct {
	events.NoopEventHandler
	mu     sync.Mutex
	errors []events.ErrorEventType
}

func (g *gmalwareErrors) NotifyError(_ context.Context, key events.ErrorEventType, _ error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.errors = append(g.errors, key)
	return nil
}

func (g *gmalwareErrors) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, k := range g.errors {
		if k == events.GMalwareError {
			n++
		}
	}
	return n
}

func recordGMalwareErrors(t *testing.T) *gmalwareErrors {
	t.Helper()
	g := &gmalwareErrors{}
	prev := EventHandler
	EventHandler = g
	t.Cleanup(func() { EventHandler = prev })
	return g
}

// lookupFails is an analysis service whose cache lookup answers answer(ctx),
// after it signalled started.
func lookupFails(answer func(ctx context.Context) error) func(started chan<- struct{}) *gdetectMock.MockGDetectSubmitter {
	return func(started chan<- struct{}) *gdetectMock.MockGDetectSubmitter {
		return readerTrio(&gdetectMock.MockGDetectSubmitter{
			ExtractExpertViewURLMock: func(*gdetect.Result) (string, error) { return "", nil },
			GetResultBySHA256Mock: func(ctx context.Context, _ string) (gdetect.Result, error) {
				started <- struct{}{}
				return gdetect.Result{}, answer(ctx)
			},
		})
	}
}

// pollsForever is an analysis service that accepts the content and never
// finishes its analysis: the connector waits between its polls.
func pollsForever(started chan<- struct{}) *gdetectMock.MockGDetectSubmitter {
	return &gdetectMock.MockGDetectSubmitter{
		ExtractExpertViewURLMock: func(*gdetect.Result) (string, error) { return "", nil },
		GetResultBySHA256Mock: func(context.Context, string) (gdetect.Result, error) {
			return gdetect.Result{}, gdetect.HTTPError{Code: http.StatusNotFound}
		},
		SubmitReaderMock: func(context.Context, io.Reader, gdetect.SubmitOptions) (string, error) { return "uuid-1", nil },
		GetResultByUUIDWithWaitMock: func(context.Context, string, int) (gdetect.Result, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			return gdetect.Result{}, nil
		},
	}
}

func analyzeErrorLines(t *testing.T, logs *syncBuffer) int {
	t.Helper()
	n := 0
	for _, l := range logs.lines(t) {
		if l["msg"] == "could not analyze file" && l["level"] == "ERROR" {
			n++
		}
	}
	return n
}

// A run cut by the stop is not a failure of the file: it is retried without
// counting against the cap, no gmalware event is raised (it could not reach the
// console with the cancelled context anyway), no file in error is counted and
// no analysis error is logged. The same failures with a live context are still
// reported.
func TestAnalyze_aRunCutByTheStopIsNotAFailureOfTheFile(t *testing.T) {
	tests := []struct {
		name       string
		submitter  func(started chan<- struct{}) *gdetectMock.MockGDetectSubmitter
		cut        bool
		want       OutcomeKind
		wantErrors int32
		wantEvents int
	}{
		{
			name:      "cut during the cache lookup",
			submitter: lookupFails(func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }),
			cut:       true,
			want:      OutcomeResource,
		},
		{
			name:      "cut while the client waits for the result",
			submitter: lookupFails(func(ctx context.Context) error { <-ctx.Done(); return gdetect.ErrTimeout }),
			cut:       true,
			want:      OutcomeResource,
		},
		{
			name:      "cut between two polls of the result",
			submitter: pollsForever,
			cut:       true,
			want:      OutcomeResource,
		},
		{
			name: "network error with a live context",
			submitter: lookupFails(func(context.Context) error {
				return &url.Error{Op: "Get", URL: "https://gmalware.example", Err: errors.New("connection refused")}
			}),
			want:       OutcomeRetry,
			wantErrors: 1,
			wantEvents: 1,
		},
		{
			name:       "a cancellation that is not ours",
			submitter:  lookupFails(func(context.Context) error { return context.Canceled }),
			want:       OutcomeRetry,
			wantErrors: 1,
			wantEvents: 1,
		},
		{
			name:       "a timeout that is not ours",
			submitter:  lookupFails(func(context.Context) error { return gdetect.ErrTimeout }),
			want:       OutcomeRetry,
			wantErrors: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			metrics := countMetrics(t)
			events := recordGMalwareErrors(t)
			logs := captureLogger(t)
			c, _, file, _ := newPathCheckFixture(t, false)
			got := &outcomes{}
			c.config.OnFileDone = got.add
			started := make(chan struct{}, 8)
			c.submitter = tt.submitter(started)
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			if err := c.ScanFile(t.Context(), file); err != nil {
				t.Fatal(err)
			}
			<-started
			drain := t.Context()
			if tt.cut {
				var cancel context.CancelFunc
				drain, cancel = context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()
			}
			c.Shutdown(drain, t.Context())

			list := got.get()
			if len(list) != 1 || list[0].Kind != tt.want {
				t.Fatalf("outcomes = %+v, want one of kind %d", list, tt.want)
			}
			if n := metrics.errored.Load(); n != tt.wantErrors {
				t.Errorf("AddErrorItem called %d times, want %d", n, tt.wantErrors)
			}
			if n := metrics.processed.Load(); n != 0 {
				t.Errorf("AddItemProcessed called %d times, want 0", n)
			}
			if n := events.count(); n != tt.wantEvents {
				t.Errorf("%d gmalware error events, want %d", n, tt.wantEvents)
			}
			if n := analyzeErrorLines(t, logs); n != int(tt.wantErrors) {
				t.Errorf("%d \"could not analyze file\" errors logged, want %d", n, tt.wantErrors)
			}
		})
	}
}

// A file left in a queue when the stop cuts the workers is not a failure of
// the file either.
func TestFinishRun_aQueuedFileCutByTheStopIsAResourceFailure(t *testing.T) {
	c, _, file, _ := newPathCheckFixture(t, false)
	got := &outcomes{}
	c.config.OnFileDone = got.add
	c.ongoingAnalysis.Store(file, &ongoing{})
	c.scansWg.Add(1)
	c.cancelWorkContext()
	c.finishRun(file, nil)
	if list := got.get(); len(list) != 1 || list[0].Kind != OutcomeResource {
		t.Fatalf("outcomes = %+v, want one OutcomeResource", list)
	}

	c, _, file, _ = newPathCheckFixture(t, false)
	got = &outcomes{}
	c.config.OnFileDone = got.add
	c.ongoingAnalysis.Store(file, &ongoing{kind: OutcomeFinal})
	c.scansWg.Add(1)
	c.cancelWorkContext()
	c.finishRun(file, nil)
	if list := got.get(); len(list) != 1 || list[0].Kind != OutcomeFinal {
		t.Fatalf("outcomes = %+v, want the final outcome kept", list)
	}
}
