package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/glimps-re/go-gdetect/pkg/gdetect"
	gdetectMock "github.com/glimps-re/go-gdetect/pkg/gdetect/mock"
	"github.com/glimps-re/host-connector/pkg/config"
)

// privateDir is t.TempDir() without the group and others rights a umask of
// 002 leaves, which the store refuses.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	private := os.FileMode(0o700)
	if err := os.Chmod(dir, private); err != nil {
		t.Fatal(err)
	}
	return dir
}

// carryModes are the configurations a carry must work with, neither of which
// finds a file again by itself: no pre_scan, no period.
func carryModes() map[string]func(t *testing.T, watched string) *config.Config {
	return map[string]func(t *testing.T, watched string) *config.Config{
		"memory": boundedConf,
		"state_db": func(t *testing.T, watched string) *config.Config {
			conf := boundedConf(t, watched)
			conf.WorkDir = t.TempDir()
			conf.Monitoring.StateDB = filepath.Join(privateDir(t), "monitor.db")
			return conf
		},
	}
}

// cutAnalyses is an analysis service whose analyses wait, while cutting, until
// their context ends (a stop cuts them) and are clean once released.
type cutAnalyses struct {
	started chan string // sha256 of each analysis that began
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	clean   map[string]int // clean results given, by sha256
}

func cutAllAnalyses(t *testing.T, h *Handler) *cutAnalyses {
	t.Helper()
	mock, ok := h.submitter.(*gdetectMock.MockGDetectSubmitter)
	if !ok {
		t.Fatalf("submitter is %T", h.submitter)
	}
	a := &cutAnalyses{started: make(chan string, 256), release: make(chan struct{}), clean: map[string]int{}}
	t.Cleanup(a.releaseAll)
	answer := func(ctx context.Context, sha string) (gdetect.Result, error) {
		select {
		case a.started <- sha:
		default:
		}
		select {
		case <-ctx.Done():
			return gdetect.Result{}, ctx.Err()
		case <-a.release:
		}
		a.mu.Lock()
		a.clean[sha]++
		a.mu.Unlock()
		return gdetect.Result{Done: true, SHA256: sha}, nil
	}
	mock.ExtractExpertViewURLMock = func(*gdetect.Result) (string, error) { return "", nil }
	mock.GetResultBySHA256Mock = answer
	mock.WaitForFileMock = func(ctx context.Context, path string, _ gdetect.WaitForOptions) (gdetect.Result, error) {
		return answer(ctx, shaOfFile(t, path))
	}
	return a
}

func (a *cutAnalyses) releaseAll() { a.once.Do(func() { close(a.release) }) }

func (a *cutAnalyses) waitStart(t *testing.T) string {
	t.Helper()
	select {
	case sha := <-a.started:
		return sha
	case <-time.After(10 * time.Second):
		t.Fatal("no analysis started: the file cut by the stop was not submitted again")
		return ""
	}
}

// waitClean waits until every file of shas got a clean result.
func (a *cutAnalyses) waitClean(t *testing.T, shas ...string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		a.mu.Lock()
		missing := 0
		for _, sha := range shas {
			if a.clean[sha] == 0 {
				missing++
			}
		}
		a.mu.Unlock()
		if missing == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d files never analyzed after the stop", missing, len(shas))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func shaOfFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Error(err)
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func depositedSHAs(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	shas := make([]string, 0, len(entries))
	for _, e := range entries {
		shas = append(shas, shaOfFile(t, filepath.Join(dir, e.Name())))
	}
	return shas
}

// waitFinal waits until the running monitor of h holds path as processed for
// good.
func waitFinal(t *testing.T, h *Handler, path string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		h.mu.RLock()
		mon, _ := h.monitor.(*Monitor)
		h.mu.RUnlock()
		if mon != nil {
			if f, ok := mon.table.Get(path); ok && f.phase == phaseDone && f.retryAt.IsZero() {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s is not processed by the new monitor", path)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func reconfigure(t *testing.T, h *Handler, conf *config.Config) {
	t.Helper()
	within(t, consoleStopBound, func() error { return h.Configure(t.Context(), rawConf(t, conf)) })
}

func TestCarry_aFileCutByAReconfigurationIsAnalyzedByTheNextMonitor(t *testing.T) {
	for mode, confOf := range carryModes() {
		t.Run(mode, func(t *testing.T) {
			watched := t.TempDir()
			h := newRunningHandler(t, confOf(t, watched))
			analyses := cutAllAnalyses(t, h)
			deposit(t, watched, 1)
			sha := analyses.waitStart(t)

			reconfigure(t, h, confOf(t, watched))
			if again := analyses.waitStart(t); again != sha {
				t.Fatalf("analysis of %s started, want the cut file %s", again, sha)
			}
			analyses.releaseAll()
			analyses.waitClean(t, sha)
			waitFinal(t, h, filepath.Join(watched, "f00.bin"))
		})
	}
}

// The files the monitor could not hand over (blocked in SubmitFile on a full
// queue) or that waited in the queues are carried too.
func TestCarry_filesBlockedInSubmitAreAnalyzedByTheNextMonitor(t *testing.T) {
	for mode, confOf := range carryModes() {
		t.Run(mode, func(t *testing.T) {
			watched := t.TempDir()
			conf := confOf(t, watched)
			h := newRunningHandler(t, conf)
			analyses := cutAllAnalyses(t, h)
			deposit(t, watched, conf.Workers+5)
			analyses.waitStart(t)
			deadline := time.Now().Add(15 * time.Second)
			for !blockedInSubmit() && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			if !blockedInSubmit() {
				t.Fatal("the monitor never blocked in SubmitFile")
			}

			reconfigure(t, h, confOf(t, watched))
			analyses.releaseAll()
			analyses.waitClean(t, depositedSHAs(t, watched)...)
		})
	}
}

func TestCarry_aFileCutByAConsoleStopIsAnalyzedAfterTheNextStart(t *testing.T) {
	for mode, confOf := range carryModes() {
		t.Run(mode, func(t *testing.T) {
			watched := t.TempDir()
			h := newRunningHandler(t, confOf(t, watched))
			analyses := cutAllAnalyses(t, h)
			deposit(t, watched, 1)
			sha := analyses.waitStart(t)

			within(t, consoleStopBound, func() error { return h.Stop(t.Context()) })
			if err := h.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			analyses.waitStart(t)
			analyses.releaseAll()
			analyses.waitClean(t, sha)
			waitFinal(t, h, filepath.Join(watched, "f00.bin"))
		})
	}
}

// A cut is not a failure of the file: ten reconfigurations in a row that cut
// it never make the monitor give it up.
func TestCarry_aFileCutTenTimesIsNeverGivenUp(t *testing.T) {
	for mode, confOf := range carryModes() {
		t.Run(mode, func(t *testing.T) {
			watched := t.TempDir()
			h := newRunningHandler(t, confOf(t, watched))
			analyses := cutAllAnalyses(t, h)
			deposit(t, watched, 1)
			sha := analyses.waitStart(t)
			for range 10 {
				reconfigure(t, h, confOf(t, watched))
				if again := analyses.waitStart(t); again != sha {
					t.Fatalf("analysis of %s started, want the cut file %s", again, sha)
				}
			}
			analyses.releaseAll()
			analyses.waitClean(t, sha)
			path := filepath.Join(watched, "f00.bin")
			waitFinal(t, h, path)
			h.mu.RLock()
			mon, _ := h.monitor.(*Monitor)
			h.mu.RUnlock()
			if f, _ := mon.table.Get(path); f.attempts != 0 || f.resource != 0 {
				t.Errorf("attempts = %d, resource = %d after 10 cuts: a cut is not a failure", f.attempts, f.resource)
			}
		})
	}
}
