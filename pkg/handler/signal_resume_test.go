package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/glimps-re/go-gdetect/pkg/gdetect"
	gdetectMock "github.com/glimps-re/go-gdetect/pkg/gdetect/mock"
	"github.com/glimps-re/host-connector/pkg/config"
)

// resumeMode builds the configuration of each process of a test; processes of
// one test share what outlives a process (the state database).
type resumeMode struct {
	conf func(t *testing.T, watched string) func(prescan bool) *config.Config
	// rescansAnalyzed is whether prescan analyzes a file already analyzed and
	// unchanged: memory mode remembers nothing.
	rescansAnalyzed bool
}

// resumeModes are the monitor state modes of the platform.
func resumeModes() map[string]resumeMode {
	modes := map[string]resumeMode{
		"memory": {
			conf: func(t *testing.T, watched string) func(prescan bool) *config.Config {
				return func(prescan bool) *config.Config {
					conf := boundedConf(t, watched)
					conf.Monitoring.PreScan = prescan
					return conf
				}
			},
			rescansAnalyzed: true,
		},
	}
	maps.Copy(modes, extraResumeModes())
	return modes
}

// resumeAnalyses counts the submissions of one process. Analyses of the files
// held by blocked wait until the stop cuts them; the others are clean at once.
type resumeAnalyses struct {
	mu      sync.Mutex
	blocked map[string]bool
	count   map[string]int
}

// installResumeAnalyses is a Handler option: it must run before setup so that
// a prescan at Start already meets the fake service.
func installResumeAnalyses(t *testing.T, out **resumeAnalyses, blocked map[string]bool) func(*Handler) {
	return func(h *Handler) {
		mock, ok := h.submitter.(*gdetectMock.MockGDetectSubmitter)
		if !ok {
			t.Fatalf("submitter is %T", h.submitter)
		}
		a := &resumeAnalyses{blocked: blocked, count: map[string]int{}}
		*out = a
		mock.ExtractExpertViewURLMock = func(*gdetect.Result) (string, error) { return "", nil }
		answer := func(ctx context.Context, sha string) (gdetect.Result, error) {
			a.mu.Lock()
			a.count[sha]++
			hold := a.blocked[sha]
			a.mu.Unlock()
			if hold {
				<-ctx.Done()
				return gdetect.Result{}, ctx.Err()
			}
			return gdetect.Result{Done: true, SHA256: sha}, nil
		}
		mock.WaitForFileMock = func(ctx context.Context, path string, _ gdetect.WaitForOptions) (gdetect.Result, error) {
			data, err := os.ReadFile(filepath.Clean(path))
			if err != nil {
				return gdetect.Result{}, err
			}
			sum := sha256.Sum256(data)
			return answer(ctx, hex.EncodeToString(sum[:]))
		}
		mock.GetResultBySHA256Mock = answer
	}
}

func (a *resumeAnalyses) submissions(sha string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.count[sha]
}

func (a *resumeAnalyses) waitSubmitted(t *testing.T, sha string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for a.submissions(sha) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("file %s never submitted", sha)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func writeContent(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func tableEntry(t *testing.T, h *Handler, path string) (f trackedFile, ok bool) {
	t.Helper()
	h.mu.RLock()
	mon, _ := h.monitor.(*Monitor)
	h.mu.RUnlock()
	if mon == nil {
		t.Fatal("no running monitor")
	}
	return mon.table.Get(path)
}

func attemptsOf(t *testing.T, h *Handler, path string) (attempts, resource uint8) {
	t.Helper()
	f, ok := tableEntry(t, h, path)
	if !ok {
		t.Fatalf("%s unknown to the monitor", path)
	}
	return f.attempts, f.resource
}

const (
	cutContent      = "content cut by the stop"
	doneContent     = "content analyzed before the stop"
	sentinelContent = "content written after the start"
)

// resumeRun is the second process of a scenario and what the first one left.
type resumeRun struct {
	second                *Handler
	after                 *resumeAnalyses
	cutPath, donePath     string
	cutSHA, doneSHA       string
	analyzed, rescansDone bool
}

// assertNotResumed checks that, without prescan or period, the next process
// does not even know the files of the first one.
func assertNotResumed(t *testing.T, r resumeRun, watched string) {
	t.Helper()
	sentinel := filepath.Join(watched, "sentinel.bin")
	writeContent(t, sentinel, sentinelContent)
	r.after.waitSubmitted(t, shaOfContent(sentinelContent))
	waitFinal(t, r.second, sentinel)
	for _, path := range []string{r.cutPath, r.donePath} {
		if _, ok := tableEntry(t, r.second, path); ok {
			t.Errorf("%s found by the next process without prescan or period", filepath.Base(path))
		}
	}
	for _, sha := range []string{r.cutSHA, r.doneSHA} {
		if got := r.after.submissions(sha); got != 0 {
			t.Errorf("file %s submitted %d times without prescan or period, want 0", sha, got)
		}
	}
}

// assertResumed checks that prescan submits the cut file once without counting
// the cut as an attempt, and the analyzed file again only when the mode
// remembers nothing.
func assertResumed(t *testing.T, r resumeRun) {
	t.Helper()
	r.after.waitSubmitted(t, r.cutSHA)
	waitFinal(t, r.second, r.cutPath)
	if r.analyzed {
		waitFinal(t, r.second, r.donePath)
	}
	if got := r.after.submissions(r.cutSHA); got != 1 {
		t.Errorf("cut file submitted %d times by the next process, want 1", got)
	}
	if attempts, resource := attemptsOf(t, r.second, r.cutPath); attempts != 0 || resource != 0 {
		t.Errorf("attempts = %d, resource = %d after a cut, want 0 and 0", attempts, resource)
	}
	if r.analyzed {
		want := 0
		if r.rescansDone {
			want = 1
		}
		if got := r.after.submissions(r.doneSHA); got != want {
			t.Errorf("analyzed and unchanged file submitted %d times by prescan, want %d", got, want)
		}
	}
}

// A signal stop in the middle of an analysis, then a new Handler (a new
// process) on the same paths: README entry shutdown_timeout. Both processes
// share prescan: it is part of the state fingerprint, and changing it would
// give the second one an empty base.
func TestSignalResume_nextStart(t *testing.T) {
	tests := []struct {
		name     string
		prescan  bool
		analyzed bool // a second file was analyzed, unchanged, before the stop
	}{
		{name: "no prescan, no period"},
		{name: "no prescan, no period, other file analyzed", analyzed: true},
		{name: "prescan", prescan: true},
		{name: "prescan, other file analyzed", prescan: true, analyzed: true},
	}
	modes := resumeModes()
	for _, mode := range slices.Sorted(maps.Keys(modes)) {
		m := modes[mode]
		t.Run(mode, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					watched := t.TempDir()
					confOf := m.conf(t, watched)
					r := resumeRun{
						cutPath:     filepath.Join(watched, "cut.bin"),
						donePath:    filepath.Join(watched, "done.bin"),
						cutSHA:      shaOfContent(cutContent),
						doneSHA:     shaOfContent(doneContent),
						analyzed:    tt.analyzed,
						rescansDone: m.rescansAnalyzed,
					}

					var before *resumeAnalyses
					first := newRunningHandler(t, confOf(tt.prescan), installResumeAnalyses(t, &before, map[string]bool{r.cutSHA: true}))
					if tt.analyzed {
						writeContent(t, r.donePath, doneContent)
						before.waitSubmitted(t, r.doneSHA)
						waitFinal(t, first, r.donePath)
					}
					writeContent(t, r.cutPath, cutContent)
					before.waitSubmitted(t, r.cutSHA)
					signalStop(t, first)
					if got := before.submissions(r.cutSHA); got != 1 {
						t.Fatalf("first process: %d submissions of the cut file, want 1", got)
					}

					r.second = newRunningHandler(t, confOf(tt.prescan), installResumeAnalyses(t, &r.after, nil))
					if tt.prescan {
						assertResumed(t, r)
					} else {
						assertNotResumed(t, r, watched)
					}
				})
			}
		})
	}
}

func shaOfContent(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}
