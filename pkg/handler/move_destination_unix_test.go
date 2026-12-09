//go:build unix

package handler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/internal/pathutil/trustedtest"

	"github.com/glimps-re/host-connector/internal/pathutil"
)

// Modes of the folders above a destination.
const (
	privateMode   os.FileMode = 0o700
	groupWritable os.FileMode = 0o770
)

// A move.destination that is a link, or below a folder another account can
// write, is refused when the configuration is applied: such an account could
// redirect the writes of the connector anywhere.
func TestPrepare_refusesAMoveDestinationOthersCanRedirect(t *testing.T) {
	base := trustedtest.Base(t, pathutil.CheckTrustedAncestors)
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(base, "shared")
	if err := os.Mkdir(shared, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, groupWritable); err != nil { //nolint:gosec // G302: the loose mode is the case under test
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		dest    string
		move    bool
		wantErr bool
	}{
		{"the destination is a link", link, true, true},
		{"a folder above is writable by its group", filepath.Join(shared, "dest"), true, true},
		{"below a link to a folder", filepath.Join(link, "dest"), true, true},
		{"a private folder", realDir, true, false},
		{"missing folders are created later", filepath.Join(realDir, "a", "b"), true, false},
		{"the move action is off", link, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conf := validConf(t, t.TempDir())
			conf.Actions.Move = tt.move
			conf.Move.Destination, conf.Move.Source = tt.dest, t.TempDir()
			p, err := new(Handler).prepare(conf)
			if (err != nil) != tt.wantErr {
				t.Fatalf("prepare() = (%v, %v), wantErr %v", p, err, tt.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "move.destination") {
				t.Errorf("error = %v, want it to name move.destination", err)
			}
		})
	}
}
