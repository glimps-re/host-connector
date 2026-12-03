//go:build linux

package main

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/internal/safepath"
)

// exportLayout is an export folder next to outside, a folder the plugin must
// never write.
type exportLayout struct {
	export, outside string
}

func newExportLayout(t *testing.T) exportLayout {
	t.Helper()
	root := t.TempDir()
	l := exportLayout{export: filepath.Join(root, "export"), outside: filepath.Join(root, "outside")}
	for _, d := range []string{l.export, l.outside} {
		if err := os.Mkdir(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

// assertConfined checks that nothing was created next to the export nor
// outside.
func (l exportLayout) assertConfined(t *testing.T) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(l.export))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("next to the export: %v, want only export and outside", entries)
	}
	if out, err := os.ReadDir(l.outside); err != nil || len(out) != 0 {
		t.Errorf("outside holds %v (%v)", out, err)
	}
}

func quietPlugin() *SessionPlugin {
	return &SessionPlugin{logger: slog.New(slog.DiscardHandler), consoleLogger: slog.New(slog.DiscardHandler)}
}

// Session folders are named by depositors: a relative part that would climb
// out of the export is refused, a name the system refuses fails, and any other
// byte sequence stays inside the export.
func TestReportDir_hostileSessionNames(t *testing.T) {
	tests := []struct {
		name    string
		rel     string
		wantErr error // nil with ok: must open inside the export
		ok      bool
	}{
		{"parent", "..", safepath.ErrBadPath, false},
		{"climb", "../escape", safepath.ErrBadPath, false},
		{"climb after a folder", "team/../../escape", safepath.ErrBadPath, false},
		{"absolute stays inside", "/etc/cron.d", nil, true},
		{"too long a component", strings.Repeat("x", 256), nil, false},
		{"weird bytes", "-x \n\t\xff\xfe;$(id)", nil, true},
		{"dots", "...", nil, true},
		{"deep", "a/b/c/d/e/f/g/h", nil, true},
		{"255 bytes", strings.Repeat("x", 255), nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := newExportLayout(t)
			d := reportDir{export: l.export, rel: tt.rel}
			r, err := d.open()
			if r != nil {
				defer func() { _ = r.Close() }()
			}
			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("open() error = %v, want %v", err, tt.wantErr)
				}
			case tt.ok:
				if err != nil {
					t.Fatalf("open() error = %v", err)
				}
				if fi, err := os.Lstat(filepath.Join(l.export, tt.rel)); err != nil || !fi.IsDir() {
					t.Errorf("session folder not created inside the export: %v", err)
				}
			default:
				if err == nil {
					t.Fatal("open() succeeded, want a refusal")
				}
			}
			l.assertConfined(t)
		})
	}
}

// A link planted at any depth of a session folder: the report is refused and
// nothing is created where it points.
func TestSaveReport_aLinkAtAnyDepthOfTheSessionFolderIsRefused(t *testing.T) {
	parts := []string{"a", "b", "c", "d"}
	for level := 1; level <= len(parts); level++ {
		t.Run(strings.Join(parts[:level], "/"), func(t *testing.T) {
			l := newExportLayout(t)
			above := filepath.Join(append([]string{l.export}, parts[:level-1]...)...)
			if err := os.MkdirAll(above, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(l.outside, filepath.Join(above, parts[level-1])); err != nil {
				t.Fatal(err)
			}
			target := reportTarget{dir: reportDir{export: l.export, rel: filepath.Join(parts...)}, name: "Report-Session-x.json"}
			res := quietPlugin().saveReport(writeString("report"), target)
			if len(res) != 1 || !errors.Is(res[0].err, safepath.ErrSymlink) {
				t.Fatalf("results = %+v, want ErrSymlink", res)
			}
			l.assertConfined(t)
		})
	}
}

// A writer of the session folder plants, at the report name, a hard link or a
// symbolic link to a file outside: it is never written, the report takes a
// conflict name.
func TestSaveReport_aNamePlantedAtTheReportNameIsNeverWritten(t *testing.T) {
	for _, kind := range []string{"hard link", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			l := newExportLayout(t)
			victim := filepath.Join(l.outside, "victim")
			if err := os.WriteFile(victim, []byte("victim"), 0o600); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(l.export, "team")
			if err := os.Mkdir(dir, 0o750); err != nil {
				t.Fatal(err)
			}
			planted := filepath.Join(dir, "Report-Session-x.json")
			var err error
			if kind == "hard link" {
				err = os.Link(victim, planted)
			} else {
				err = os.Symlink(victim, planted)
			}
			if err != nil {
				t.Fatal(err)
			}
			res := quietPlugin().saveReport(writeString("report"), reportTarget{dir: reportDir{export: l.export, rel: "team"}, name: "Report-Session-x.json"})
			if len(res) != 1 || res[0].err != nil {
				t.Fatalf("results = %+v", res)
			}
			if res[0].path == planted || filepath.Dir(res[0].path) != dir {
				t.Errorf("report written as %q, want a conflict name in %q", res[0].path, dir)
			}
			if b, err := os.ReadFile(filepath.Clean(victim)); err != nil || string(b) != "victim" {
				t.Errorf("victim = %q, %v", b, err)
			}
			if b, err := os.ReadFile(filepath.Clean(res[0].path)); err != nil || string(b) != "report" {
				t.Errorf("report = %q, %v", b, err)
			}
			entries, _ := os.ReadDir(dir)
			if len(entries) != 2 {
				t.Errorf("session folder holds %v, want the planted name and the report (no temporary file left)", entries)
			}
		})
	}
}
