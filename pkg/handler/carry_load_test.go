package handler

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const (
	continuousFiles = 150
	folderRounds    = 5
	folderFiles     = 10
	stoppedFiles    = 5
	// The absence of an analysis can only be shown by waiting.
	quietPeriod = time.Second
)

func writeDistinct(t *testing.T, dir, prefix string, i int) string {
	t.Helper()
	name := filepath.Join(dir, fmt.Sprintf("%s%03d.bin", prefix, i))
	if err := os.WriteFile(name, fmt.Appendf(nil, "%s content %d", prefix, i), 0o600); err != nil {
		t.Error(err)
	}
	return shaOfFile(t, name)
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func TestCarryLoad_filesDepositedDuringConfigureAreAllAnalyzed(t *testing.T) {
	for mode, confOf := range carryModes() {
		t.Run(mode, func(t *testing.T) {
			watched := t.TempDir()
			conf := confOf(t, watched)
			h := newRunningHandler(t, conf)
			analyses := cutAllAnalyses(t, h)
			analyses.releaseAll()

			var wg sync.WaitGroup
			stop := make(chan struct{})
			t.Cleanup(func() { close(stop); wg.Wait() })
			written := make(chan struct{})
			shas := make([]string, 0, continuousFiles)
			wg.Go(func() {
				defer close(written)
				for i := range continuousFiles {
					shas = append(shas, writeDistinct(t, watched, "c", i))
					select {
					case <-stop:
						return
					case <-time.After(2 * time.Millisecond):
					}
				}
			})
			for i := 0; i < 6 || !isClosed(written); i++ {
				reconfigure(t, h, conf)
			}
			<-written
			analyses.waitClean(t, shas...)
		})
	}
}

// The folder is created, with files, right before the reconfiguration: its
// walk may still be queued or running when the monitor closes.
func TestCarryLoad_aFolderCreatedJustBeforeTheReconfigurationIsWalkedAfter(t *testing.T) {
	for mode, confOf := range carryModes() {
		t.Run(mode, func(t *testing.T) {
			watched := t.TempDir()
			conf := confOf(t, watched)
			h := newRunningHandler(t, conf)
			analyses := cutAllAnalyses(t, h)
			analyses.releaseAll()

			shas := make([]string, 0, folderRounds*folderFiles)
			for round := range folderRounds {
				dir := filepath.Join(watched, fmt.Sprintf("d%d", round))
				if err := os.Mkdir(dir, 0o750); err != nil {
					t.Fatal(err)
				}
				for i := range folderFiles {
					shas = append(shas, writeDistinct(t, dir, "s", i+round*folderFiles))
				}
				reconfigure(t, h, conf)
			}
			analyses.waitClean(t, shas...)
		})
	}
}

// A console Stop closes the watcher. What was written before the
// Stop is analyzed at Start, what was written while stopped is not without
// prescan or period.
func TestCarryLoad_stopThenStartAnalyzesWhatWasWrittenBeforeTheStopOnly(t *testing.T) {
	for mode, confOf := range carryModes() {
		t.Run(mode, func(t *testing.T) {
			watched := t.TempDir()
			conf := confOf(t, watched)
			h := newRunningHandler(t, conf)
			analyses := cutAllAnalyses(t, h)
			deposit(t, watched, loadFiles)
			analyses.waitStart(t)
			before := depositedSHAs(t, watched)

			within(t, consoleStopBound, func() error { return h.Stop(t.Context()) })
			stoppedShas := make([]string, 0, stoppedFiles)
			for i := range stoppedFiles {
				stoppedShas = append(stoppedShas, writeDistinct(t, watched, "w", i))
			}
			if err := h.Start(t.Context()); err != nil {
				t.Fatalf("Start() error = %v", err)
			}
			analyses.releaseAll()
			analyses.waitClean(t, before...)

			time.Sleep(quietPeriod)
			for _, sha := range stoppedShas {
				if analyses.cleanCount(sha) != 0 {
					t.Errorf("file written while stopped (sha %s) analyzed without prescan or period", sha)
				}
			}
		})
	}
}
