package monitorstate

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

const (
	childEnv   = "MONITORSTATE_TEST_CHILD"
	childPath  = "MONITORSTATE_TEST_PATH"
	childRows  = 120
	childReady = "READY"
	childDone  = "WRITTEN"
)

// TestChildProcess is the body of the helper process started by the tests
// below; it does nothing in a normal run.
func TestChildProcess(t *testing.T) {
	mode := os.Getenv(childEnv)
	if mode == "" {
		t.Skip("helper process only")
	}
	path := os.Getenv(childPath)
	switch mode {
	case "hold":
		s, err := openErr(path)
		if err != nil {
			fmt.Println("ERR", err)
			os.Exit(3)
		}
		_ = s
		fmt.Println(childReady)
		time.Sleep(time.Minute)
	case "written", "unflushed":
		tu := fastTuning()
		if mode == "unflushed" {
			tu.batchInterval = time.Hour
		}
		s, err := openTuned(context.Background(), Options{Path: path, MaxBytes: MinMaxBytes}, tu)
		if err != nil {
			fmt.Println("ERR", err)
			os.Exit(3)
		}
		b, err := s.Bind(context.Background(), fpOf(1))
		if err != nil {
			fmt.Println("ERR", err)
			os.Exit(3)
		}
		for i := range childRows {
			b.Put(fmt.Sprintf("/child/%d", i), record(i))
		}
		if mode == "written" {
			for {
				if _, found, _ := b.Lookup(context.Background(), fmt.Sprintf("/child/%d", childRows-1)); found {
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
		}
		fmt.Println(childDone)
		time.Sleep(time.Minute)
	}
}

func startChild(t *testing.T, mode, path string) (*exec.Cmd, *bufio.Scanner) {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), os.Args[0], "-test.run=^TestChildProcess$", "-test.count=1") //nolint:gosec // G204: the test binary re-run on its own helper test, to share a database file between two processes
	cmd.Env = append(os.Environ(), childEnv+"="+mode, childPath+"="+path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState != nil {
			return
		}
		if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Logf("kill: %v", err)
		}
		if err := cmd.Wait(); err != nil {
			t.Logf("child: %v", err)
		}
	})
	return cmd, bufio.NewScanner(out)
}

func waitLine(t *testing.T, sc *bufio.Scanner, want string) {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		for sc.Scan() {
			if line := sc.Text(); line == want || len(line) >= 3 && line[:3] == "ERR" {
				got <- line
				return
			}
		}
		got <- "EOF"
	}()
	select {
	case line := <-got:
		if line != want {
			t.Fatalf("child said %q, want %q", line, want)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("child never said %q", want)
	}
}

func kill(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("the child exited cleanly")
	}
}

func TestSecondOpenIsLockedWithinBoundedTime(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	s := newStore(t, path)
	start := time.Now()
	s2, err := openErr(path)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrLocked) {
		closeIfOpen(t, s2)
		t.Fatalf("second Open = %v, want ErrLocked", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("ErrLocked after %v", elapsed)
	}
	mustClose(t, s)
	mustClose(t, newStore(t, path))
}

func TestLockedByAnotherProcessThenReleasedWhenKilled(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	cmd, sc := startChild(t, "hold", path)
	waitLine(t, sc, childReady)

	start := time.Now()
	s, err := openErr(path)
	if !errors.Is(err, ErrLocked) {
		closeIfOpen(t, s)
		t.Fatalf("Open while another process holds the database = %v, want ErrLocked", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("ErrLocked after %v", elapsed)
	}
	kill(t, cmd)

	s, err = openErr(path)
	if err != nil {
		t.Fatalf("Open after the holder was killed: %v", err)
	}
	if s.Recovered() != "" {
		t.Fatalf("a killed process left a database taken for corrupt: %q", s.Recovered())
	}
	mustClose(t, s)
}

func TestKilledAfterWriteKeepsDatabaseUsable(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	cmd, sc := startChild(t, "written", path)
	waitLine(t, sc, childDone)
	kill(t, cmd)

	s, b := newBound(t, path, fpOf(1))
	defer mustClose(t, s)
	if s.Recovered() != "" {
		t.Fatalf("Recovered = %q after a kill", s.Recovered())
	}
	for i := range childRows {
		got, found := mustLookup(t, b, "/child/"+strconv.Itoa(i))
		if !found || got != record(i) {
			t.Fatalf("row %d after the kill: %+v found=%v", i, got, found)
		}
	}
}

func TestKilledBeforeFlushLosesRowsNeverCorruptsThem(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	cmd, sc := startChild(t, "unflushed", path)
	waitLine(t, sc, childDone)
	kill(t, cmd)

	s, err := openErr(path)
	if err != nil {
		t.Fatalf("Open after a kill before any flush: %v", err)
	}
	defer mustClose(t, s)
	if s.Recovered() != "" {
		t.Fatalf("our own database taken for foreign or corrupt: %q", s.Recovered())
	}
	b, err := s.Bind(context.Background(), fpOf(1))
	if err != nil {
		t.Fatal(err)
	}
	for i := range childRows {
		if got, found := mustLookup(t, b, "/child/"+strconv.Itoa(i)); found && got != record(i) {
			t.Fatalf("row %d is wrong: %+v", i, got)
		}
	}
}

func TestKilledImmediatelyAfterCreationLeavesOurHeader(t *testing.T) {
	path := filepath.Join(tempDir(t), "state.db")
	cmd, sc := startChild(t, "hold", path)
	waitLine(t, sc, childReady)
	kill(t, cmd)
	s, err := openErr(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer mustClose(t, s)
	if s.Recovered() != "" {
		t.Fatalf("Recovered = %q", s.Recovered())
	}
}
