//go:build unix

package handler

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/internal/pathutil"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

func TestMonitor_rootBackUnderAnUnsafeAncestorStaysLostWithAWarning(t *testing.T) {
	f := &rewatchFixture{logs: captureLogs(t), console: captureConsole(t), scanned: make(chan string, 64)}
	recordEvents(t)
	share := filepath.Join(rootTempDir(t), "share")
	f.root = filepath.Join(share, "dept", "in")
	if err := os.MkdirAll(f.root, privateMode); err != nil {
		t.Fatal(err)
	}
	m, err := NewMonitor(func(string, scanner.FileIdentity) (bool, error) { return true, nil }, defaultRootCfg())
	if err != nil {
		t.Fatal(err)
	}
	m.rootCheck = testRootCheck
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	m.Start()
	if err := m.Add(f.root); err != nil {
		t.Fatal(err)
	}
	f.m = m

	f.removeRoot(t)
	if err := os.Chmod(share, groupSharedMode); err != nil { //nolint:gosec // G302: the loose mode is the case under test
		t.Fatal(err)
	}
	if err := os.Mkdir(f.root, privateMode); err != nil {
		t.Fatal(err)
	}
	const unwatchable = "watched folder is back but cannot be watched: "
	f.console.waitCount(t, slog.LevelWarn, unwatchable, 1)
	f.waitChecks(t, 2)
	for name, c := range map[string]*logCapture{"console": f.console, "process log": f.logs} {
		var lines []string
		for _, r := range c.snapshot() {
			if r.level == slog.LevelWarn && strings.HasPrefix(r.msg, unwatchable) {
				lines = append(lines, r.msg)
			}
		}
		if len(lines) != 1 {
			t.Fatalf("%s: %d unwatchable line(s) %q, want 1 per loss", name, len(lines), lines)
		}
		for _, want := range []string{pathutil.ErrUnsafeAncestor.Error(), "chmod go-w " + share} {
			if !strings.Contains(lines[0], want) {
				t.Errorf("%s line %q does not contain %q", name, lines[0], want)
			}
		}
	}
	if got := f.console.count(slog.LevelWarn, watchedFolderBackMsg+": "+f.root+" is watched again"); got != 0 {
		t.Errorf("back lines = %d, want 0 while the ancestor is unsafe", got)
	}
	for deadline := time.Now().Add(logDeadline); !f.lost(); time.Sleep(testRootCheck / 4) {
		if time.Now().After(deadline) {
			t.Fatal("root no longer lost, want it checked again")
		}
	}

	if err := os.Chmod(share, privateMode); err != nil { //nolint:gosec // G302: a folder needs its execute bit to be used
		t.Fatal(err)
	}
	f.waitBack(t)
	if f.lost() {
		t.Error("root still lost after the ancestor was fixed")
	}
}
