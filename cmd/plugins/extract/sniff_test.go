//go:build linux

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

// legacyLZ4Head is the start of a legacy LZ4 frame, which the plugin gives to 7z.
var legacyLZ4Head = []byte{0x02, 0x21, 0x4C, 0x18, 1, 0, 0, 0, 0x10}

var sniffTestLimits = plugins.ExtractLimits{MaxFileSize: 1 << 30, MaxFiles: 10, MaxTotalSize: 1 << 30}

func TestExtractLZ4LegacyHeadGoesTo7z(t *testing.T) {
	archive, _ := writeSniffFile(t, "x.lz4", legacyLZ4Head)
	kind, f, _, err := sniffContent(archive)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if kind != kindSevenZip {
		t.Fatalf("kind = %v, want kindSevenZip", kind)
	}
}

func TestSniffContentFailureIsPlain(t *testing.T) {
	_, _, _, err := sniffContent(filepath.Join(t.TempDir(), "gone.lz4"))
	if err == nil || errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, plugins.ErrUnsupportedFormat) {
		t.Fatalf("error = %v, want a plain error", err)
	}
}

func TestExtractLZ4LegacyHeadIsLeftTo7z(t *testing.T) {
	archive, outputDir := writeSniffFile(t, "legacy.lz4", slices.Concat(legacyLZ4Head, bytes.Repeat([]byte{0x11}, 64)))
	got, err := realPlugin(t).ExtractFile(archive, outputDir, sniffTestLimits)
	if !errors.Is(err, plugins.ErrUnsupportedFormat) || len(got.Files) != 0 {
		t.Fatalf("%+v, %v; want ErrUnsupportedFormat", got, err)
	}
	if errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Fatalf("a legacy head is no LZ4 anomaly: %v", err)
	}
}

func TestSniffContentFifoGoesTo7z(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "pipe.lz4")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("no fifo: %v", err)
	}
	done := make(chan struct{})
	var kind contentKind
	var f *os.File
	var err error
	go func() {
		defer close(done)
		kind, f, _, err = sniffContent(fifo)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("sniffContent blocks on a fifo")
	}
	if err != nil || kind != kindSevenZip || f == nil {
		t.Fatalf("kind = %v, file = %v, err = %v; want kindSevenZip and an open file", kind, f, err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}

// A sysfs attribute reports a size of 4096 and reads shorter: the same short
// ReadAt as a file truncated between the stat and the read.
func TestSniffContentShortReadIsPlain(t *testing.T) {
	const path = "/sys/kernel/mm/transparent_hugepage/enabled"
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() < sniffHeadSize {
		t.Skipf("no short-reading regular file: %v", err)
	}
	_, f, _, err := sniffContent(path)
	if !errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, plugins.ErrArchiveAnomaly) || f != nil {
		t.Fatalf("file = %v, err = %v; want a plain io.ErrUnexpectedEOF and no file", f, err)
	}
}

// writeSniffFile writes data as dir/name and returns its path and a new output folder.
func writeSniffFile(t *testing.T, name string, data []byte) (archive, outputDir string) {
	t.Helper()
	dir := t.TempDir()
	archive = filepath.Join(dir, name)
	if err := os.WriteFile(archive, data, 0o600); err != nil {
		t.Fatal(err)
	}
	outputDir = filepath.Join(dir, "out")
	if err := os.Mkdir(outputDir, 0o750); err != nil {
		t.Fatal(err)
	}
	return archive, outputDir
}
