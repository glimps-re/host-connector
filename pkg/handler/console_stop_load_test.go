package handler

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
)

const loadFiles = 50

// configureRunning waits until a Configure or a Stop holds the lock of h.
func configureRunning(t *testing.T, h *Handler) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for h.mu.TryRLock() {
		h.mu.RUnlock()
		if time.Now().After(deadline) {
			t.Fatal("the order never started")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// waitTracked waits until the running monitor of h tracks n files: a file the
// monitor has not seen yet is not carried, and nothing else would find it
// without pre_scan (T168).
func waitTracked(t *testing.T, h *Handler, n int) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		h.mu.RLock()
		mon, _ := h.monitor.(*Monitor)
		h.mu.RUnlock()
		if mon != nil && mon.table.Len() >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the monitor does not track %d files", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestConsoleStopLoad_fiftyQueuedFilesAreCutInBoundAndAnalyzedAfter(t *testing.T) {
	for mode, confOf := range carryModes() {
		t.Run(mode, func(t *testing.T) {
			watched := t.TempDir()
			conf := confOf(t, watched)
			conf.Workers = 2
			h := newRunningHandler(t, conf)
			analyses := cutAllAnalyses(t, h)
			deposit(t, watched, loadFiles)
			analyses.waitStart(t)
			waitTracked(t, h, loadFiles)

			pushed := confOf(t, watched)
			pushed.Workers = 2
			reconfigure(t, h, pushed)
			analyses.releaseAll()
			analyses.waitClean(t, depositedSHAs(t, watched)...)
		})
	}
}

// Analyses that ignore their context: only the closing deadline ends the stop.
func TestConsoleStopLoad_fiftyQueuedStuckFilesDoNotHoldTheAck(t *testing.T) {
	for _, order := range []string{"configure", "stop"} {
		t.Run(order, func(t *testing.T) {
			watched := t.TempDir()
			conf := boundedConf(t, watched)
			conf.Workers = 2
			h := newRunningHandler(t, conf)
			started := stuckAnalysis(t, h)
			deposit(t, watched, loadFiles)
			waitStarted(t, started)

			within(t, consoleStopBound, func() error {
				if order == "stop" {
					return h.Stop(t.Context())
				}
				return h.Configure(t.Context(), rawConf(t, conf))
			})
			want := sdk.Started
			if order == "stop" {
				want = sdk.Stopped
			}
			if h.Status() != want {
				t.Errorf("status %v after %s, want %v", h.Status(), order, want)
			}
		})
	}
}

func TestConsoleStopLoad_stopDuringConfigure(t *testing.T) {
	watched := t.TempDir()
	h := newRunningHandler(t, boundedConf(t, watched))
	started := stuckAnalysis(t, h)
	deposit(t, watched, 1)
	waitStarted(t, started)

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Go(func() { errs <- h.Configure(t.Context(), rawConf(t, boundedConf(t, watched))) })
	configureRunning(t, h)
	wg.Go(func() { errs <- h.Stop(t.Context()) })

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2*consoleStopBound + 2*time.Second):
		t.Fatal("Configure and Stop still running: deadlock")
	}
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("order failed: %v", err)
		}
	}
	if h.Status() != sdk.Stopped {
		t.Errorf("status %v after Configure then Stop, want Stopped", h.Status())
	}
}

// The console ctx ends during Configure (the process is stopping), then the
// signal stop runs: no deadlock, no console error.
func TestConsoleStopLoad_cancelDuringConfigureThenShutdown(t *testing.T) {
	rec := recordEvents(t)
	watched := t.TempDir()
	h := newRunningHandler(t, boundedConf(t, watched))
	started := stuckAnalysis(t, h)
	deposit(t, watched, 1)
	waitStarted(t, started)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	configured := make(chan error, 1)
	go func() { configured <- h.Configure(ctx, rawConf(t, boundedConf(t, watched))) }()
	configureRunning(t, h)
	cancel()

	select {
	case err := <-configured:
		if err != nil && !errors.Is(err, errStopping) {
			t.Errorf("Configure() error = %v, want nil or errStopping", err)
		}
	case <-time.After(consoleStopBound + time.Second):
		t.Fatal("Configure still running after the cancellation")
	}

	drain, stopDrain := context.WithTimeout(t.Context(), consoleStopTimeout/2)
	defer stopDrain()
	closing, stopClosing := context.WithTimeout(context.WithoutCancel(t.Context()), consoleStopTimeout)
	defer stopClosing()
	shut := make(chan error, 1)
	go func() {
		_, err := h.Shutdown(drain, closing)
		shut <- err
	}()
	select {
	case err := <-shut:
		if err != nil {
			t.Errorf("Shutdown() error = %v", err)
		}
	case <-time.After(consoleStopBound + time.Second):
		t.Fatal("Shutdown still running: deadlock")
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	for _, r := range rec.records {
		if r.kind == "error" {
			t.Errorf("console error %q raised while stopping: %s", r.key, r.msg)
		}
	}
}

func settledGoroutines(limit int) int {
	deadline := time.Now().Add(10 * time.Second)
	n := runtime.NumGoroutine()
	for n > limit && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		n = runtime.NumGoroutine()
	}
	return n
}

func TestConsoleStopLoad_twentyReconfigurationsLeakNothingAndLoseNothing(t *testing.T) {
	for mode, confOf := range carryModes() {
		t.Run(mode, func(t *testing.T) {
			watched := t.TempDir()
			h := newRunningHandler(t, confOf(t, watched))
			analyses := cutAllAnalyses(t, h)
			deposit(t, watched, 5)
			analyses.waitStart(t)
			waitTracked(t, h, 5)
			reconfigure(t, h, confOf(t, watched))
			analyses.waitStart(t)
			before := runtime.NumGoroutine()

			for range 20 {
				for len(analyses.started) > 0 {
					<-analyses.started
				}
				reconfigure(t, h, confOf(t, watched))
				analyses.waitStart(t)
			}
			if h.Status() != sdk.Started {
				t.Fatalf("status %v, want Started", h.Status())
			}
			analyses.releaseAll()
			analyses.waitClean(t, depositedSHAs(t, watched)...)
			for i := range 5 {
				waitFinal(t, h, filepath.Join(watched, fmt.Sprintf("f%02d.bin", i)))
			}
			const slack = 4
			if after := settledGoroutines(before + slack); after > before+slack {
				buf := make([]byte, 1<<20)
				t.Errorf("%d goroutines before, %d after 20 reconfigurations:\n%s", before, after, buf[:runtime.Stack(buf, true)])
			}
		})
	}
}
