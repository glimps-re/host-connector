//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pierrec/lz4/v4"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

const (
	testLZ4Size          = 9000
	testLZ4ContentSHA256 = "5dc1cd2593633394f225b7071c3296d499e9392c90c83c562fd00cc6b60d8059"
)

var lz4TestLimits = plugins.ExtractLimits{MaxFileSize: 1 << 30, MaxFiles: 10, MaxTotalSize: 1 << 30}

func newLZ4TestPlugin() *SevenZipExtractPlugin {
	logger := slog.New(slog.DiscardHandler)
	return &SevenZipExtractPlugin{logger: logger, consoleLogger: logger}
}

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(filepath.Join("testdata", name)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func lz4Frame(t *testing.T, content []byte, options ...lz4.Option) []byte {
	t.Helper()
	var out bytes.Buffer
	w := lz4.NewWriter(&out)
	if err := w.Apply(options...); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// writeArchive writes data as dir/name and returns its path and a new output folder.
func writeArchive(t *testing.T, name string, data []byte) (archive, outputDir string) {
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

func outputEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestExtractLZ4Sample(t *testing.T) {
	archive, outputDir := writeArchive(t, "test.lz4", readTestdata(t, "test.lz4"))
	p := newLZ4TestPlugin()

	got, err := p.ExtractFile(archive, outputDir, lz4TestLimits)
	if err != nil {
		t.Fatalf("extraction: %v", err)
	}
	want := filepath.Join(outputDir, "test")
	if !slices.Equal(got.Files, []string{want}) || got.Size != testLZ4Size || got.SkippedCount != 0 {
		t.Fatalf("extraction = %+v, want the one member %s of %d bytes", got, want, testLZ4Size)
	}
	content, err := os.ReadFile(filepath.Clean(want))
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(content); hex.EncodeToString(sum[:]) != testLZ4ContentSHA256 {
		t.Fatalf("member content sha256 = %x", sum)
	}

	names, err := p.ExtractFile(archive, t.TempDir(), plugins.ExtractLimits{MaxFiles: 10, NamesOnly: true})
	if err != nil || !slices.Equal(names.Names, []string{"test"}) {
		t.Fatalf("names only = %+v, %v; want [test]", names, err)
	}

	checkDir := t.TempDir()
	check, err := p.ExtractFile(archive, checkDir, plugins.ExtractLimits{MaxFiles: 10, MaxTotalSize: testLZ4Size, CheckOnly: true})
	if err != nil || check.SkippedCount != 0 || len(check.Files) != 0 {
		t.Fatalf("check only = %+v, %v; want nothing", check, err)
	}
	if left := outputEntries(t, checkDir); len(left) != 0 {
		t.Fatalf("check only wrote %v", left)
	}
}

func TestExtractLZ4Anomalies(t *testing.T) {
	sample := readTestdata(t, "test.lz4")
	tests := map[string][]byte{
		"skippable at the start": slices.Concat(lz4Skippable, sample),
		"skippable at the end":   slices.Concat(sample, lz4Skippable),
		"trailing bytes":         slices.Concat(sample, []byte("junk")),
		"legacy after a frame":   slices.Concat(sample, lz4Legacy),
		"truncated":              sample[:len(sample)-3],
		"bad content checksum":   corruptContentChecksum(sample),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			archive, outputDir := writeArchive(t, "test.lz4", data)
			p := newLZ4TestPlugin()
			for _, limits := range []plugins.ExtractLimits{lz4TestLimits, {MaxFiles: 10, MaxTotalSize: 1 << 30, CheckOnly: true}} {
				got, err := p.ExtractFile(archive, outputDir, limits)
				if !errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, plugins.ErrEncryptionPossible) {
					t.Fatalf("check=%v: error = %v, want an anomaly without encryption possible", limits.CheckOnly, err)
				}
				if len(got.Files) != 0 || got.SkippedCount != 1 || got.Skipped[0].Reason != datamodel.NotAnalyzedExtractError {
					t.Fatalf("check=%v: extraction = %+v, want one extract-error entry", limits.CheckOnly, got)
				}
				if left := outputEntries(t, outputDir); len(left) != 0 {
					t.Fatalf("check=%v: left %v", limits.CheckOnly, left)
				}
			}
		})
	}
}

// corruptContentChecksum changes the content checksum of the sample, whose
// frame ends with an EndMark and a 4-byte content checksum.
func corruptContentChecksum(sample []byte) []byte {
	out := slices.Clone(sample)
	out[len(out)-1] ^= 0xFF
	return out
}

func TestExtractLZ4LegacyHeadGoesTo7z(t *testing.T) {
	archive, _ := writeArchive(t, "x.lz4", lz4Legacy)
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

func TestExtractLZ4OverBudget(t *testing.T) {
	archive, outputDir := writeArchive(t, "test.lz4", readTestdata(t, "test.lz4"))
	p := newLZ4TestPlugin()
	for name, limits := range map[string]plugins.ExtractLimits{
		"no file left":       {MaxFileSize: 1 << 30, MaxFiles: 0, MaxTotalSize: 1 << 30},
		"one byte short":     {MaxFileSize: 1 << 30, MaxFiles: 1, MaxTotalSize: testLZ4Size - 1},
		"member over limit":  {MaxFileSize: testLZ4Size - 1, MaxFiles: 1, MaxTotalSize: 1 << 30},
		"check one byte off": {MaxFiles: 1, MaxTotalSize: testLZ4Size - 1, CheckOnly: true},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := p.ExtractFile(archive, outputDir, limits)
			if err != nil {
				t.Fatalf("error = %v, want none", err)
			}
			want := []datamodel.NotAnalyzedFile{{FileName: "test", Reason: datamodel.NotAnalyzedExtractLimit}}
			if len(got.Files) != 0 || got.SkippedCount != 1 || !slices.Equal(got.Skipped, want) {
				t.Fatalf("extraction = %+v, want test skipped as extract-limit", got)
			}
			if left := outputEntries(t, outputDir); len(left) != 0 {
				t.Fatalf("left %v", left)
			}
		})
	}
	got, err := p.ExtractFile(archive, outputDir, plugins.ExtractLimits{MaxFileSize: testLZ4Size, MaxFiles: 1, MaxTotalSize: testLZ4Size})
	if err != nil || got.Size != testLZ4Size {
		t.Fatalf("exact budget: %+v, %v; want the member extracted", got, err)
	}
}

func TestExtractLZ4Frames(t *testing.T) {
	a, b := bytes.Repeat([]byte("first "), 20000), bytes.Repeat([]byte("second"), 30000)
	data := slices.Concat(
		lz4Frame(t, a, lz4.ChecksumOption(true), lz4.BlockChecksumOption(true), lz4.SizeOption(uint64(len(a)))),
		lz4Frame(t, b, lz4.BlockSizeOption(lz4.Block4Mb), lz4.ChecksumOption(false)),
	)
	archive, outputDir := writeArchive(t, "two.tlz4", data)
	got, err := newLZ4TestPlugin().ExtractFile(archive, outputDir, lz4TestLimits)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Files, []string{filepath.Join(outputDir, "two.tar")}) {
		t.Fatalf("files = %v, want two.tar", got.Files)
	}
	content, err := os.ReadFile(got.Files[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(content, slices.Concat(a, b)) {
		t.Fatal("the member is not the content of both frames")
	}
}

func TestLZ4LayoutFrameCount(t *testing.T) {
	frame := lz4Frame(t, []byte("x"))
	for _, tc := range []struct {
		frames  int
		anomaly bool
	}{{1, false}, {lz4MaxFrames, false}, {lz4MaxFrames + 1, true}} {
		data := bytes.Repeat(frame, tc.frames)
		err := lz4Layout(bytes.NewReader(data), int64(len(data)))
		if got := errors.Is(err, errLZ4Layout); got != tc.anomaly {
			t.Fatalf("%d frames: error = %v, want anomaly %v", tc.frames, err, tc.anomaly)
		}
	}
}

func TestLZ4LayoutHeaderFields(t *testing.T) {
	sample := readTestdata(t, "test.lz4")
	tests := map[string]func([]byte){
		"version 00":       func(d []byte) { d[4] &^= 0x40 },
		"reserved FLG bit": func(d []byte) { d[4] |= 0x02 },
		"dictionary":       func(d []byte) { d[4] |= 0x01 },
		"reserved BD bit":  func(d []byte) { d[5] |= 0x01 },
		"block size 0":     func(d []byte) { d[5] = 0x00 },
		"header checksum":  func(d []byte) { d[6] ^= 0xFF },
		"block over max":   func(d []byte) { d[7], d[8], d[9], d[10] = 0x01, 0x00, 0x01, 0x00 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			data := slices.Clone(sample)
			mutate(data)
			if err := lz4Layout(bytes.NewReader(data), int64(len(data))); !errors.Is(err, errLZ4Layout) {
				t.Fatalf("error = %v, want errLZ4Layout", err)
			}
		})
	}
	if err := lz4Layout(bytes.NewReader(sample), int64(len(sample))); err != nil {
		t.Fatalf("sample: %v", err)
	}
}

func TestLZ4LayoutReadFailureIsPlain(t *testing.T) {
	err := lz4Layout(failingReaderAt{err: os.ErrPermission}, 100)
	if err == nil || errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Fatalf("error = %v, want a plain read error", err)
	}
}

func TestExtractLZ4ContextCancelled(t *testing.T) {
	data := lz4Frame(t, bytes.Repeat([]byte{0}, 1<<20))
	archive, outputDir := writeArchive(t, "zeros.lz4", data)
	f, err := os.Open(filepath.Clean(archive))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = newLZ4TestPlugin().extractLZ4(ctx, f, int64(len(data)), archive, outputDir, lz4TestLimits)
	if !errors.Is(err, context.Canceled) || errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Fatalf("error = %v, want context.Canceled, not an anomaly", err)
	}
	if left := outputEntries(t, outputDir); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
}

func TestLZ4MemberName(t *testing.T) {
	for in, want := range map[string]string{
		"/in/test.lz4":     "test",
		"X.LZ4":            "X",
		"a.tar.lz4":        "a.tar",
		"a.tlz4":           "a.tar",
		"a.TLZ4":           "a.tar",
		".lz4":             "archive",
		"..lz4":            "archive",
		"noext":            "noext.out",
		"evil\nname.lz4":   "evil_name",
		"/in/\xff\xfe.lz4": "__",
	} {
		if got := lz4MemberName(in); got != want {
			t.Errorf("lz4MemberName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsLZ4(t *testing.T) {
	for _, tc := range []struct {
		head []byte
		want bool
	}{
		{[]byte{0x04, 0x22, 0x4D, 0x18}, true},
		{[]byte{0x50, 0x2A, 0x4D, 0x18}, true},
		{[]byte{0x5F, 0x2A, 0x4D, 0x18}, true},
		{[]byte{0x60, 0x2A, 0x4D, 0x18}, false},
		{[]byte{0x02, 0x21, 0x4C, 0x18}, false},
		{[]byte{0x04, 0x22, 0x4D}, false},
	} {
		if got := isLZ4(tc.head); got != tc.want {
			t.Errorf("isLZ4(% x) = %v, want %v", tc.head, got, tc.want)
		}
	}
}

func TestSniffContentFailureIsPlain(t *testing.T) {
	_, _, _, err := sniffContent(filepath.Join(t.TempDir(), "gone.lz4"))
	if err == nil || errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, plugins.ErrUnsupportedFormat) {
		t.Fatalf("error = %v, want a plain error", err)
	}
}

func BenchmarkExtractLZ4(b *testing.B) {
	content := make([]byte, 16<<20)
	for i := range content {
		content[i] = byte(i * 7 >> 9)
	}
	var out bytes.Buffer
	w := lz4.NewWriter(&out)
	if _, err := w.Write(content); err != nil {
		b.Fatal(err)
	}
	if err := w.Close(); err != nil {
		b.Fatal(err)
	}
	dir := b.TempDir()
	archive := filepath.Join(dir, "bench.lz4")
	if err := os.WriteFile(archive, out.Bytes(), 0o600); err != nil {
		b.Fatal(err)
	}
	outputDir := filepath.Join(dir, "out")
	if err := os.Mkdir(outputDir, 0o750); err != nil {
		b.Fatal(err)
	}
	p := newLZ4TestPlugin()
	b.SetBytes(int64(len(content)))
	for b.Loop() {
		got, err := p.ExtractFile(archive, outputDir, lz4TestLimits)
		if err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		if err := os.Remove(got.Files[0]); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
	}
}
