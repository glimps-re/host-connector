//go:build unix

package handler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/internal/pathutil"
	"github.com/glimps-re/host-connector/internal/pathutil/trustedtest"
)

// E-16: what the check of move.destination accepts and refuses beyond the
// basic cases: the destination may be open to its consumers, its ancestors may
// not.
func TestPrepare_moveDestinationHostileLayouts(t *testing.T) {
	base := trustedtest.Base(t, pathutil.CheckTrustedAncestors)
	mk := func(rel string, mode os.FileMode) string {
		p := filepath.Join(base, rel)
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	openDest := mk("open", 0o777)
	stickyDest := mk("sticky", 0o777|os.ModeSticky)
	groupAncestor := mk("g", 0o775)
	worldAncestor := mk("w", 0o777)
	mk(filepath.Join("w", "inner"), 0o700)
	dangling := filepath.Join(base, "dangling")
	if err := os.Symlink(filepath.Join(base, "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		dest    string
		wantErr bool
	}{
		{"the destination writable by everybody", openDest, false},
		{"the destination sticky and writable by everybody", stickyDest, false},
		{"missing folders below an open destination", filepath.Join(openDest, "a", "b"), true},
		{"an ancestor 0775", filepath.Join(groupAncestor, "dest"), true},
		{"a private parent below an ancestor 0777", filepath.Join(worldAncestor, "inner", "dest"), true},
		{"the destination a dangling link", dangling, true},
		{"below a dangling link", filepath.Join(dangling, "dest"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := os.Chmod(base, privateMode); err != nil { //nolint:gosec // G302: a folder needs its execute bit to be used
				t.Fatal(err)
			}
			conf := validConf(t, t.TempDir())
			conf.Actions.Move = true
			conf.Move.Destination, conf.Move.Source = tt.dest, t.TempDir()
			_, err := new(Handler).prepare(conf)
			if (err != nil) != tt.wantErr {
				t.Fatalf("prepare() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "move.destination") {
				t.Errorf("error = %v, want it to name move.destination", err)
			}
		})
	}
}
