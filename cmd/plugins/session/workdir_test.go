//go:build linux

package main

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSessionPlugin_ignoresWorkDir(t *testing.T) {
	root := filepath.Join(t.TempDir(), "in")
	plugin := &SessionPlugin{}
	hcc := newMockHCC(t)
	hcc.WorkDir = root + "/tmp/gmhost-abc"
	if err := plugin.Init(&Config{ReportTimeout: time.Minute, MaxDuration: 24 * time.Hour, MaxSpoolSize: "1GiB", InflightTimeout: 24 * time.Hour, RootFolder: root, Depth: 1, Delay: time.Second}, hcc); err != nil {
		t.Fatalf("Init() error = %v, a work directory deeper than the root is only a warning case", err)
	}
	t.Cleanup(func() {
		if err := plugin.Close(t.Context()); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})

	tests := []struct {
		name string
		path string
		want string
	}{
		{"user deposit", root + "/team/a.txt", "team"},
		{"work dir file", root + "/tmp/gmhost-abc/extract/x-1/a.txt", ""},
		{"work dir itself", root + "/tmp/gmhost-abc", ""},
		{"sibling with the same prefix", root + "/tmp/gmhost-abcd/a.txt", "tmp"},
		{"folder named ..x stays in its session", root + "/..x/a.txt", "..x"},
		{"outside root", filepath.Dir(root) + "/other/a.txt", ""},
		{"parent of root", filepath.Dir(root) + "/a.txt", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := plugin.getSession(tt.path, true)
			switch {
			case tt.want == "" && got != nil:
				t.Errorf("getSession(%q) = session %q, want none", tt.path, got.ID)
			case tt.want != "" && (got == nil || got.ID != tt.want):
				t.Errorf("getSession(%q) = %+v, want session %q", tt.path, got, tt.want)
			}
		})
	}
}

func TestSessionPlugin_InitRefusesWorkDirBaseAsRoot(t *testing.T) {
	for _, root := range []string{"/srv/in", "/srv/in/"} {
		plugin := &SessionPlugin{}
		hcc := newMockHCC(t)
		hcc.WorkDir = "/srv/in/gmhost-abc"
		err := plugin.Init(&Config{ReportTimeout: time.Minute, MaxDuration: 24 * time.Hour, MaxSpoolSize: "1GiB", InflightTimeout: 24 * time.Hour, RootFolder: root, Depth: 1, Delay: time.Second}, hcc)
		if err == nil || !strings.Contains(err.Error(), "work_dir") {
			t.Errorf("Init(root %q) error = %v, want a refusal naming work_dir", root, err)
		}
	}
}

func TestSessionPlugin_InitRefusesRootFolderLinkedToWorkDirBase(t *testing.T) {
	base := t.TempDir()
	link := filepath.Join(t.TempDir(), "root-link")
	if err := os.Symlink(base, link); err != nil {
		t.Fatal(err)
	}
	plugin := &SessionPlugin{}
	hcc := newMockHCC(t)
	hcc.WorkDir = filepath.Join(base, "gmhost-abc")
	err := plugin.Init(&Config{ReportTimeout: time.Minute, MaxDuration: 24 * time.Hour, MaxSpoolSize: "1GiB", InflightTimeout: 24 * time.Hour, RootFolder: link, Depth: 1, Delay: time.Second}, hcc)
	if err == nil || !strings.Contains(err.Error(), "work_dir") {
		t.Errorf("Init() error = %v, want a refusal: root_folder is a link to the work_dir base", err)
	}
}

func TestSessionPlugin_InitWarnsWorkDirUnderRoot(t *testing.T) {
	var logs, console bytes.Buffer
	hcc := newMockHCC(t)
	hcc.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	hcc.ConsoleLogger = slog.New(slog.NewJSONHandler(&console, nil))
	root := filepath.Join(t.TempDir(), "in")
	hcc.WorkDir = root + "/tmp/gmhost-abc"
	plugin := &SessionPlugin{}
	if err := plugin.Init(&Config{ReportTimeout: time.Minute, MaxDuration: 24 * time.Hour, MaxSpoolSize: "1GiB", InflightTimeout: 24 * time.Hour, RootFolder: root, Depth: 1, Delay: time.Second}, hcc); err != nil {
		t.Fatalf("Init() error = %v: a work directory under root_folder is only a warning", err)
	}
	t.Cleanup(func() {
		if err := plugin.Close(t.Context()); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	for name, buf := range map[string]*bytes.Buffer{"log": &logs, "console": &console} {
		if !strings.Contains(buf.String(), "work directory") || !strings.Contains(buf.String(), `"level":"WARN"`) {
			t.Errorf("%s = %q, want a Warn about the work directory under root_folder", name, buf.String())
		}
	}
}

func TestSessionPlugin_DeclaresTrackingOwnersWithAnAbsoluteRoot(t *testing.T) {
	hcc := newMockHCC(t)
	plugin := &SessionPlugin{}
	if err := plugin.Init(&Config{ReportTimeout: time.Minute, MaxDuration: 24 * time.Hour, MaxSpoolSize: "1GiB", InflightTimeout: 24 * time.Hour, RootFolder: "relative/in", Depth: 2, Delay: time.Hour}, hcc); err != nil {
		t.Fatalf("Init() error = %v: a relative root_folder must not stop the start", err)
	}
	t.Cleanup(func() {
		if err := plugin.Close(t.Context()); err != nil {
			t.Errorf("Close() error = %v", err)
		}
	})
	abs, err := filepath.Abs("relative/in")
	if err != nil {
		t.Fatal(err)
	}
	if hcc.OwnerRoot != abs || hcc.OwnerDepth != 2 {
		t.Errorf("declared (%q, %d), want (%q, 2)", hcc.OwnerRoot, hcc.OwnerDepth, abs)
	}
	if plugin.config.RootFolder != abs {
		t.Errorf("the plugin keeps root_folder %q, want the absolute %q for getSession", plugin.config.RootFolder, abs)
	}
}

func TestSessionPlugin_InitFailsWhenTheDeclarationIsRefused(t *testing.T) {
	hcc := newMockHCC(t)
	hcc.OwnersErr = errors.New("overlap")
	plugin := &SessionPlugin{}
	if err := plugin.Init(&Config{ReportTimeout: time.Minute, MaxDuration: 24 * time.Hour, MaxSpoolSize: "1GiB", InflightTimeout: 24 * time.Hour, RootFolder: "/srv/in", Depth: 1, Delay: time.Hour}, hcc); err == nil || !strings.Contains(err.Error(), "overlap") {
		t.Errorf("Init() error = %v, want the refusal", err)
	}
}
