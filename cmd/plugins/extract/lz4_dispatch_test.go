//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The core extracts an LZ4 itself: whatever the head, the plugin hands the file to 7z.
func TestSniffContentNeverRoutesLZ4(t *testing.T) {
	body := bytes.Repeat([]byte{0x11}, 64)
	for name, head := range map[string][]byte{
		"standard":  {0x04, 0x22, 0x4D, 0x18},
		"skippable": {0x50, 0x2A, 0x4D, 0x18},
		"legacy":    {0x02, 0x21, 0x4C, 0x18},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "x.lz4")
			if err := os.WriteFile(path, append(bytes.Clone(head), body...), 0o600); err != nil {
				t.Fatal(err)
			}
			kind, f, _, err := sniffContent(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = f.Close(); err != nil {
				t.Fatal(err)
			}
			if kind != kindSevenZip {
				t.Fatalf("kind = %v, want kindSevenZip", kind)
			}
		})
	}
}

// The plugin is built with -buildmode=plugin, where the assembler of pierrec/lz4
// does not build: it must not depend on it, nor on the core's LZ4 package.
func TestPluginDoesNotDependOnLZ4Code(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	cmd := exec.CommandContext(context.WithoutCancel(t.Context()), "go", "list", "-deps", ".")
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOFLAGS=-mod=readonly")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Skipf("go list needs more than the local module cache: %v: %s", err, stderr.String())
	}
	for dep := range strings.FieldsSeq(stdout.String()) {
		if strings.Contains(dep, "pierrec") || strings.Contains(dep, "lz4") {
			t.Errorf("the plugin depends on %s", dep)
		}
	}
	if !strings.Contains(stdout.String(), "host-connector/internal/extractrule") {
		t.Errorf("go list gave %d bytes without internal/extractrule: the guard did not read the right package", stdout.Len())
	}
}
