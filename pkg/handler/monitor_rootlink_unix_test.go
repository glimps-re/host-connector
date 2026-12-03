//go:build unix

package handler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/pkg/scanner"
)

// newSwappedRoot gives a root holding a.txt and a folder out of the tree
// holding evil.txt; swap replaces the root by a link to that folder.
func newSwappedRoot(t *testing.T) (root, evil string, swap func()) {
	t.Helper()
	root = filepath.Join(t.TempDir(), "in")
	writeTestFile(t, filepath.Join(root, "a.txt"))
	out := t.TempDir()
	evil = filepath.Join(out, "evil.txt")
	writeTestFile(t, evil)
	return root, filepath.Join(root, "evil.txt"), func() {
		if err := os.Rename(root, root+".real"); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(out, root); err != nil {
			t.Error(err)
		}
	}
}

func TestMonitor_walkRootNeverFollowsARootSwappedForALink(t *testing.T) {
	for _, tc := range []struct {
		name          string
		walked, early bool
	}{
		{"event walk, swapped before the walk", false, false},
		{"rescan, swapped before the walk", true, false},
		{"rescan, already a link", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, evilInTree, swap := newSwappedRoot(t)
			if tc.early {
				swap()
			} else {
				prev := beforeWalk
				t.Cleanup(func() { beforeWalk = prev })
				beforeWalk = func(string) { swap() }
			}
			logs := captureHandlerLogs(t)
			m := newTestMonitor(t, 0, func(string, scanner.FileIdentity) (bool, error) { return true, nil })
			unreadable, _, files := m.walkRoot(root, maxUnreadableDirs, tc.walked)
			if _, ok := m.table.Get(evilInTree); ok || m.table.Len() != 0 || files != 0 {
				t.Errorf("tracked %d file(s) (%d discovered) through a root swapped for a link", m.table.Len(), files)
			}
			if tc.walked && (len(unreadable) != 1 || unreadable[0] != root) {
				t.Errorf("unreadable = %v, want the root: its cursors must be kept", unreadable)
			}
			if !strings.Contains(logs.String(), "link to a folder ignored") {
				t.Errorf("no warning: %s", logs.String())
			}
		})
	}
}

func TestMonitor_walkRootDropsWhatItListedThroughARootSwappedDuringTheWalk(t *testing.T) {
	for _, tc := range []struct {
		name    string
		walked  bool
		folders bool
	}{
		{"rescan, seen at the end of the walk", true, false},
		{"rescan, seen at a folder", true, true},
		{"event walk, seen at a folder", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "in")
			writeTestFile(t, filepath.Join(root, "a.txt"))
			out := t.TempDir()
			writeTestFile(t, filepath.Join(out, "a_evil.txt"))
			writeTestFile(t, filepath.Join(out, "z_evil.txt"))
			if tc.folders {
				writeTestFile(t, filepath.Join(out, "m_sub", "b_evil.txt"))
			}
			logs := captureHandlerLogs(t)
			m := newTestMonitor(t, 0, func(string, scanner.FileIdentity) (bool, error) { return true, nil })
			done := false
			// skip is called for the root after WalkDir examined it and before
			// it reads it by name: the worst moment for a swap.
			m.skip = func(path string) bool {
				if path == root && !done {
					done = true
					if err := os.Rename(root, root+".real"); err != nil {
						t.Error(err)
					}
					if err := os.Symlink(out, root); err != nil {
						t.Error(err)
					}
				}
				return false
			}
			unreadable, _, files := m.walkRoot(root, maxUnreadableDirs, tc.walked)
			if !done {
				t.Fatal("the root was never swapped")
			}
			if m.table.Len() != 0 || files != 0 {
				t.Errorf("kept %d file(s) (%d counted) listed through a root swapped during the walk", m.table.Len(), files)
			}
			if tc.walked && (len(unreadable) != 1 || unreadable[0] != root) {
				t.Errorf("unreadable = %v, want the root", unreadable)
			}
			if !strings.Contains(logs.String(), "link to a folder ignored") {
				t.Errorf("no warning: %s", logs.String())
			}
		})
	}
}
