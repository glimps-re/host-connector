//go:build linux

package main

import (
	"bytes"
	"context"
	byteorder "encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pierrec/lz4/v4"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

var (
	lz4Skippable = []byte{0x50, 0x2A, 0x4D, 0x18, 8, 0, 0, 0, 'E', 'V', 'I', 'L', 'E', 'V', 'I', 'L'}
	lz4Legacy    = []byte{0x02, 0x21, 0x4C, 0x18, 1, 0, 0, 0, 0x10}
)

// lz4Multi is a frame of three blocks with block checksums, a content size and
// a content checksum: every optional field of a frame is present.
func lz4Multi(t *testing.T) []byte {
	t.Helper()
	content := bytes.Repeat([]byte("0123456789abcdef"), 40000)
	return lz4Frame(t, content,
		lz4.BlockSizeOption(lz4.Block64Kb), lz4.BlockChecksumOption(true),
		lz4.ChecksumOption(true), lz4.SizeOption(uint64(len(content))))
}

func layoutOf(data []byte) error {
	return lz4Layout(bytes.NewReader(data), int64(len(data)))
}

// rawFrame builds a frame header from flg and bd, with a valid header checksum
// computed over the descriptor, followed by body.
// headerCheck is the header checksum byte of the frame descriptor desc.
func headerCheck(desc []byte) byte {
	return byte(xxh32Short(desc) >> 8 & 0xFF)
}

func rawFrame(flg, bd byte, contentSize []byte, body ...byte) []byte {
	desc := slices.Concat([]byte{flg, bd}, contentSize)
	out := byteorder.LittleEndian.AppendUint32(nil, lz4FrameMagic)
	out = append(out, desc...)
	out = append(out, headerCheck(desc))
	return append(out, body...)
}

func TestXXH32ShortVectors(t *testing.T) {
	for in, want := range map[string]uint32{
		"":    0x02CC5D05,
		"a":   0x550D7456,
		"abc": 0x32D153FF,
	} {
		if got := xxh32Short([]byte(in)); got != want {
			t.Errorf("xxh32Short(%q) = %#x, want %#x", in, got, want)
		}
	}
}

func TestExtractLZ4ConcatenatedFrames(t *testing.T) {
	frame := lz4Frame(t, []byte("x"))
	for _, tc := range []struct {
		frames  int
		anomaly bool
	}{{2, false}, {lz4MaxFrames, false}, {lz4MaxFrames + 1, true}} {
		archive, outputDir := writeArchive(t, "many.lz4", bytes.Repeat(frame, tc.frames))
		got, err := newLZ4TestPlugin().ExtractFile(archive, outputDir, lz4TestLimits)
		if tc.anomaly {
			if !errors.Is(err, plugins.ErrArchiveAnomaly) || len(got.Files) != 0 || len(outputEntries(t, outputDir)) != 0 {
				t.Fatalf("%d frames: %+v, %v; want an anomaly and no member", tc.frames, got, err)
			}
			continue
		}
		if err != nil || len(got.Files) != 1 {
			t.Fatalf("%d frames: %+v, %v; want one member", tc.frames, got, err)
		}
		if fi, serr := os.Stat(got.Files[0]); serr != nil || fi.Size() != int64(tc.frames) {
			t.Fatalf("%d frames: member %v, %v; want %d bytes", tc.frames, fi, serr, tc.frames)
		}
		if !slices.Equal(outputEntries(t, outputDir), []string{"many"}) {
			t.Fatalf("%d frames: output = %v", tc.frames, outputEntries(t, outputDir))
		}
	}
}

func TestExtractLZ4SkippableAnywhereIsAnAnomaly(t *testing.T) {
	sample := readTestdata(t, "test.lz4")
	tests := map[string][]byte{
		"head":    slices.Concat(lz4Skippable, sample),
		"middle":  slices.Concat(sample, lz4Skippable, sample),
		"end":     slices.Concat(sample, lz4Skippable),
		"only":    lz4Skippable,
		"last id": slices.Concat([]byte{0x5F, 0x2A, 0x4D, 0x18, 0, 0, 0, 0}, sample),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			archive, outputDir := writeArchive(t, "evil.lz4", data)
			p := newLZ4TestPlugin()
			for _, limits := range []plugins.ExtractLimits{lz4TestLimits, {MaxFiles: 10, MaxTotalSize: 1 << 30, CheckOnly: true}} {
				got, err := p.ExtractFile(archive, outputDir, limits)
				if !errors.Is(err, plugins.ErrArchiveAnomaly) || len(got.Files) != 0 || len(got.Names) != 0 {
					t.Fatalf("check=%v: %+v, %v; want an anomaly and no member", limits.CheckOnly, got, err)
				}
			}
			names, err := p.ExtractFile(archive, outputDir, plugins.ExtractLimits{MaxFiles: 10, NamesOnly: true})
			if err != nil || len(names.Names) != 0 {
				t.Fatalf("names only: %+v, %v; want no name and no error", names, err)
			}
			if left := outputEntries(t, outputDir); len(left) != 0 {
				t.Fatalf("left %v", left)
			}
		})
	}
}

func TestExtractLZ4LegacyHeadIsLeftTo7z(t *testing.T) {
	archive, outputDir := writeArchive(t, "legacy.lz4", slices.Concat(lz4Legacy, bytes.Repeat([]byte{0x11}, 64)))
	got, err := realPlugin(t).ExtractFile(archive, outputDir, lz4TestLimits)
	if !errors.Is(err, plugins.ErrUnsupportedFormat) || len(got.Files) != 0 {
		t.Fatalf("%+v, %v; want ErrUnsupportedFormat", got, err)
	}
	if errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Fatalf("a legacy head is no LZ4 anomaly: %v", err)
	}
}

// Every proper prefix of a frame is a truncation, whatever the field it cuts.
func TestLZ4LayoutEveryTruncationIsAnAnomaly(t *testing.T) {
	for name, data := range map[string][]byte{
		"all fields": lz4Multi(t),
		"sample":     readTestdata(t, "test.lz4"),
		"two frames": slices.Concat(lz4Frame(t, []byte("a")), lz4Frame(t, []byte("b"))),
	} {
		t.Run(name, func(t *testing.T) {
			if err := layoutOf(data); err != nil {
				t.Fatalf("whole: %v", err)
			}
			cuts := make([]int, 0, len(data))
			for i := range data {
				cuts = append(cuts, i)
			}
			if len(data) > 2000 {
				cuts = slices.Concat(cuts[:64], cuts[len(cuts)-64:])
				for _, off := range []int{2<<10 - 1, 64 << 10, 64<<10 + 4, 64<<10 + 8} {
					if off < len(data) {
						cuts = append(cuts, off)
					}
				}
			}
			firstEnd := -1
			if name == "two frames" {
				firstEnd = len(data) / 2
			}
			for _, n := range cuts {
				if n == firstEnd {
					continue
				}
				if err := layoutOf(data[:n]); !errors.Is(err, errLZ4Layout) {
					t.Fatalf("cut at %d of %d: error = %v, want errLZ4Layout", n, len(data), err)
				}
			}
		})
	}
}

func TestLZ4LayoutMissingEndMark(t *testing.T) {
	data := rawFrame(0x60, 0x40, nil, 3, 0, 0, 0, 'a', 'b', 'c')
	if err := layoutOf(data); !errors.Is(err, errLZ4Layout) {
		t.Fatalf("no EndMark: %v", err)
	}
	if err := layoutOf(append(data, 0, 0, 0, 0)); err != nil {
		t.Fatalf("with EndMark: %v", err)
	}
}

func TestLZ4LayoutBlockSizeBoundaries(t *testing.T) {
	for sizeID, blockMax := range map[byte]uint32{4: 64 << 10, 5: 256 << 10, 6: 1 << 20, 7: 4 << 20} {
		bd := sizeID << 4
		for _, flag := range []uint32{0, lz4BlockUncompressed} {
			for delta, ok := range map[uint32]bool{0: true, 1: false} {
				n := blockMax + delta
				body := byteorder.LittleEndian.AppendUint32(nil, n|flag)
				body = append(body, make([]byte, n)...)
				body = append(body, 0, 0, 0, 0)
				err := layoutOf(rawFrame(0x60, bd, nil, body...))
				if ok != (err == nil) {
					t.Errorf("block id %d, +%d, uncompressed flag %#x: error = %v", sizeID, delta, flag, err)
				}
			}
		}
	}
	for _, huge := range []uint32{0x7FFFFFFF, 0xFFFFFFFF, 0x80000000 | 0x7FFFFFFF} {
		body := byteorder.LittleEndian.AppendUint32(nil, huge)
		if err := layoutOf(rawFrame(0x60, 0x70, nil, body...)); !errors.Is(err, errLZ4Layout) {
			t.Errorf("block size word %#x: error = %v", huge, err)
		}
	}
}

func TestLZ4LayoutBlockSizeIDs(t *testing.T) {
	for id := range byte(8) {
		err := layoutOf(rawFrame(0x60, id<<4, nil, 0, 0, 0, 0))
		if (id >= 4) != (err == nil) {
			t.Errorf("block size id %d: error = %v", id, err)
		}
	}
}

func TestLZ4LayoutReservedAndVersionBits(t *testing.T) {
	for flg := range 256 {
		f := byte(flg)
		if f&lz4FlagContentSize != 0 || f&lz4FlagDictID != 0 {
			continue
		}
		body := []byte{0, 0, 0, 0}
		if f&lz4FlagContentCheck != 0 {
			body = append(body, 0, 0, 0, 0)
		}
		err := layoutOf(rawFrame(f, 0x40, nil, body...))
		valid := f&0xC0 == 0x40 && f&lz4FlagReserved == 0
		if valid != (err == nil) {
			t.Errorf("FLG %#02x: error = %v, want valid=%v", f, err, valid)
		}
	}
	for bd := range 256 {
		err := layoutOf(rawFrame(0x60, byte(bd), nil, 0, 0, 0, 0))
		valid := bd&0x8F == 0 && bd>>4&7 >= 4
		if valid != (err == nil) {
			t.Errorf("BD %#02x: error = %v, want valid=%v", bd, err, valid)
		}
	}
	if err := layoutOf(rawFrame(0x61, 0x40, []byte{1, 2, 3, 4}, 0, 0, 0, 0)); !errors.Is(err, errLZ4Layout) {
		t.Errorf("dictionary id: %v", err)
	}
}

func TestLZ4LayoutContentSizeFieldIsSkipped(t *testing.T) {
	data := rawFrame(0x68, 0x40, make([]byte, 8), 0, 0, 0, 0)
	if err := layoutOf(data); err != nil {
		t.Fatalf("content size present: %v", err)
	}
	bad := slices.Clone(data)
	bad[len(bad)-5] ^= 0x01
	if err := layoutOf(bad); !errors.Is(err, errLZ4Layout) {
		t.Fatalf("bad header checksum over the content size: %v", err)
	}
}

func TestLZ4LayoutBlockChecksumFieldIsSkipped(t *testing.T) {
	body := []byte{2, 0, 0, 0, 'a', 'b', 9, 9, 9, 9, 0, 0, 0, 0}
	if err := layoutOf(rawFrame(0x70, 0x40, nil, body...)); err != nil {
		t.Fatalf("with block checksum: %v", err)
	}
	if err := layoutOf(rawFrame(0x60, 0x40, nil, body...)); !errors.Is(err, errLZ4Layout) {
		t.Fatalf("block checksum announced nowhere: %v", err)
	}
}

func TestLZ4LayoutEmptyAndTrailing(t *testing.T) {
	if err := lz4Layout(bytes.NewReader(nil), 0); !errors.Is(err, errLZ4Layout) {
		t.Fatalf("empty file: %v", err)
	}
	frame := lz4Frame(t, []byte("x"))
	for _, tail := range [][]byte{{0}, {0, 0, 0, 0}, []byte("junk"), frame[:3]} {
		if err := layoutOf(slices.Concat(frame, tail)); !errors.Is(err, errLZ4Layout) {
			t.Errorf("tail % x: %v", tail, err)
		}
	}
}

// bytesAt reads from r and counts how far it reads.
type windowedReader struct {
	r     io.ReaderAt
	reads int
}

func (w *windowedReader) ReadAt(p []byte, off int64) (int, error) {
	w.reads++
	return w.r.ReadAt(p, off)
}

func TestLZ4LayoutReadsInWindows(t *testing.T) {
	data := lz4Multi(t)
	w := &windowedReader{r: bytes.NewReader(data)}
	if err := lz4Layout(w, int64(len(data))); err != nil {
		t.Fatal(err)
	}
	if w.reads > len(data)/lz4LayoutWindow+8 {
		t.Fatalf("%d reads for %d bytes: layout is not windowed", w.reads, len(data))
	}
}

// wrongContentSize is a frame whose header announces one byte more than it holds,
// with a header checksum that is right.
func wrongContentSize(t *testing.T) []byte {
	t.Helper()
	data := lz4Frame(t, []byte("hello"), lz4.SizeOption(5), lz4.ChecksumOption(false))
	data[6]++
	data[14] = headerCheck(data[4:14])
	return data
}

func TestExtractLZ4DecoderFindsWhatLayoutSkips(t *testing.T) {
	good := lz4Multi(t)
	bad := slices.Clone(good)
	// First byte after the first block's header: inside its data.
	bad[7+8+1+4+10] ^= 0xFF
	tests := map[string][]byte{
		"corrupt block data":  bad,
		"wrong content size":  wrongContentSize(t),
		"literal overrun":     rawFrame(0x60, 0x40, nil, 5, 0, 0, 0, 0xF0, 'a', 'b', 'c', 'd', 0, 0, 0, 0),
		"wrong block sum":     slices.Concat(rawFrame(0x70, 0x40, nil, 1, 0, 0, 0x80, 'a', 1, 2, 3, 4, 0, 0, 0, 0)),
		"offset before start": rawFrame(0x60, 0x40, nil, 6, 0, 0, 0, 0x10, 'a', 0x05, 0x00, 0x00, 0x00, 0, 0, 0, 0),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			if err := layoutOf(data); err != nil {
				t.Fatalf("the layout must accept it, the decoder must find it: %v", err)
			}
			archive, outputDir := writeArchive(t, "bad.lz4", data)
			got, err := newLZ4TestPlugin().ExtractFile(archive, outputDir, lz4TestLimits)
			if !errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, plugins.ErrEncryptionPossible) {
				t.Fatalf("%+v, %v; want an anomaly", got, err)
			}
			if left := outputEntries(t, outputDir); len(left) != 0 {
				t.Fatalf("partial member left: %v", left)
			}
		})
	}
}

func TestExtractLZ4BudgetMidStreamRemovesPartialMember(t *testing.T) {
	content := bytes.Repeat([]byte{7}, 1<<20)
	archive, outputDir := writeArchive(t, "big.lz4", lz4Frame(t, content))
	p := newLZ4TestPlugin()
	for name, limits := range map[string]plugins.ExtractLimits{
		"file limit":  {MaxFileSize: lz4CopyBuffer + 1, MaxFiles: 1, MaxTotalSize: 1 << 30},
		"total limit": {MaxFileSize: 1 << 30, MaxFiles: 1, MaxTotalSize: lz4CopyBuffer + 1},
		"zero total":  {MaxFileSize: 1 << 30, MaxFiles: 1, MaxTotalSize: 0},
		"check total": {MaxFiles: 1, MaxTotalSize: lz4CopyBuffer + 1, CheckOnly: true},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := p.ExtractFile(archive, outputDir, limits)
			want := []datamodel.NotAnalyzedFile{{FileName: "big", Reason: datamodel.NotAnalyzedExtractLimit}}
			if err != nil || len(got.Files) != 0 || got.SkippedCount != 1 || !slices.Equal(got.Skipped, want) {
				t.Fatalf("%+v, %v; want big skipped as extract-limit", got, err)
			}
			if left := outputEntries(t, outputDir); len(left) != 0 {
				t.Fatalf("left %v", left)
			}
		})
	}
	exact := plugins.ExtractLimits{MaxFileSize: int64(len(content)), MaxFiles: 1, MaxTotalSize: int64(len(content))}
	if got, err := p.ExtractFile(archive, outputDir, exact); err != nil || got.Size != uint64(len(content)) {
		t.Fatalf("exact fit: %+v, %v", got, err)
	}
}

func TestExtractLZ4CheckOnlyIgnoresMaxFileSize(t *testing.T) {
	archive, outputDir := writeArchive(t, "test.lz4", readTestdata(t, "test.lz4"))
	got, err := newLZ4TestPlugin().ExtractFile(archive, outputDir, plugins.ExtractLimits{MaxFileSize: 1, MaxFiles: 1, MaxTotalSize: 1 << 20, CheckOnly: true})
	if err != nil || got.SkippedCount != 0 {
		t.Fatalf("%+v, %v; want a check that passes", got, err)
	}
}

func TestExtractLZ4NamesOnlyWithoutFileBudget(t *testing.T) {
	archive, outputDir := writeArchive(t, "test.lz4", readTestdata(t, "test.lz4"))
	got, err := newLZ4TestPlugin().ExtractFile(archive, outputDir, plugins.ExtractLimits{MaxFiles: 0, NamesOnly: true})
	if err != nil || len(got.Names) != 0 {
		t.Fatalf("%+v, %v; want no name", got, err)
	}
}

func TestExtractLZ4ExistingMemberIsKept(t *testing.T) {
	archive, outputDir := writeArchive(t, "test.lz4", readTestdata(t, "test.lz4"))
	existing := filepath.Join(outputDir, "test")
	if err := os.WriteFile(existing, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := newLZ4TestPlugin().ExtractFile(archive, outputDir, lz4TestLimits)
	if err == nil || errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Fatalf("error = %v, want a plain error", err)
	}
	if content, rerr := os.ReadFile(filepath.Clean(existing)); rerr != nil || string(content) != "mine" {
		t.Fatalf("the existing file was touched: %q, %v", content, rerr)
	}
}

func TestExtractLZ4MissingOutputDirIsPlain(t *testing.T) {
	archive, outputDir := writeArchive(t, "test.lz4", readTestdata(t, "test.lz4"))
	_, err := newLZ4TestPlugin().ExtractFile(archive, filepath.Join(outputDir, "absent"), lz4TestLimits)
	if err == nil || errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Fatalf("error = %v, want a plain error", err)
	}
}

func TestExtractLZ4MemberIsPrivate(t *testing.T) {
	archive, outputDir := writeArchive(t, "test.lz4", readTestdata(t, "test.lz4"))
	got, err := newLZ4TestPlugin().ExtractFile(archive, outputDir, lz4TestLimits)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(got.Files[0])
	if err != nil || fi.Mode() != 0o600 {
		t.Fatalf("member mode = %v, %v; want 0600", fi, err)
	}
}

func TestInflateLZ4HostFailuresArePlain(t *testing.T) {
	data := lz4Multi(t)
	ctx := t.Context()

	src := &hostSource{ctx: ctx, r: failingReaderAt{err: os.ErrPermission}}
	_, err := inflateLZ4(ctx, src, int64(len(data)), io.Discard, lz4TestLimits)
	if !errors.Is(err, os.ErrPermission) || errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Fatalf("read failure: %v, want the host error, not an anomaly", err)
	}

	src = &hostSource{ctx: ctx, r: bytes.NewReader(data)}
	_, err = inflateLZ4(ctx, src, int64(len(data)), failingWriter{}, lz4TestLimits)
	if err == nil || errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, errLZ4OverBudget) {
		t.Fatalf("write failure: %v, want a plain error", err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, syscall.ENOSPC }

// cancellingReaderAt cancels its context on its second read, while the member
// is half written.
type cancellingReaderAt struct {
	r      io.ReaderAt
	cancel context.CancelFunc
	reads  int
}

func (c *cancellingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	c.reads++
	if c.reads == 2 {
		c.cancel()
	}
	return c.r.ReadAt(p, off)
}

func TestExtractLZ4ContextCancelledMidStream(t *testing.T) {
	content := make([]byte, 400<<10)
	x := uint32(7)
	for i := range content {
		x = x*1664525 + 1013904223
		content[i] = byte(x >> 24)
	}
	data := lz4Frame(t, content)
	_, outputDir := writeArchive(t, "noise.lz4", data)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reader := &cancellingReaderAt{r: bytes.NewReader(data), cancel: cancel}
	src := &hostSource{ctx: ctx, r: reader}
	got, err := newLZ4TestPlugin().writeLZ4Member(ctx, src, int64(len(data)), "/in/noise.lz4", outputDir, "noise", lz4TestLimits)
	if reader.reads < 2 {
		t.Fatalf("only %d reads: the cancel never happened", reader.reads)
	}
	if !errors.Is(err, context.Canceled) || errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Fatalf("%+v, %v; want context.Canceled, not an anomaly", got, err)
	}
	if left := outputEntries(t, outputDir); len(left) != 0 {
		t.Fatalf("partial member left: %v", left)
	}
}

func TestLZ4SourceStopsOnceContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	src := &hostSource{ctx: ctx, r: bytes.NewReader([]byte("abcd"))}
	buf := make([]byte, 2)
	if n, err := src.ReadAt(buf, 0); n != 2 || err != nil {
		t.Fatalf("live: %d, %v", n, err)
	}
	cancel()
	if _, err := src.ReadAt(buf, 0); !errors.Is(err, context.Canceled) || !errors.Is(src.err, context.Canceled) {
		t.Fatalf("cancelled: %v, recorded %v", err, src.err)
	}
}

func TestLZ4LayoutContextCancelledStopsTheWalk(t *testing.T) {
	data := bytes.Repeat(lz4Frame(t, []byte("x")), lz4MaxFrames)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := lz4Layout(&hostSource{ctx: ctx, r: bytes.NewReader(data)}, int64(len(data)))
	if !errors.Is(err, context.Canceled) || errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}

func TestLZ4MemberNameLimits(t *testing.T) {
	for _, in := range []string{
		strings.Repeat("a", 300) + ".lz4",
		strings.Repeat("é", 300) + ".lz4",
		strings.Repeat("a", 300) + ".tlz4",
		strings.Repeat("a", 300),
		"a\x00b\x1b[2J\r\n.lz4",
		"\xc3\x28\xa0\xa1.lz4",
		"..",
		"...lz4",
		"a/b/..\\c.lz4",
		"dir/.lz4",
	} {
		got := lz4MemberName(in)
		if got == "" || got == "." || got == ".." || len(got) >= 255 || strings.ContainsAny(got, "/\\\x00") {
			t.Errorf("lz4MemberName(%q) = %q: not a safe file name", in, got)
		}
		for _, r := range got {
			if r < 0x20 || r == 0x7f || r > 0x7e {
				t.Errorf("lz4MemberName(%q) = %q: control or non-ASCII byte", in, got)
				break
			}
		}
	}
	for in, want := range map[string]string{
		"x.Lz4":       "x",
		"x.lz4.lz4":   "x.lz4",
		"x.TLZ4":      "x.tar",
		"a/b/c.lz4":   "c",
		"...lz4":      "archive",
		"noext.LZ44":  "noext.LZ44.out",
		"a.tar.LZ4":   "a.tar",
		"sp ace.lz4":  "sp ace",
		"évil.lz4":    "_vil",
		"a\x00b.lz4":  "a_b",
		"tar.tlz4":    "tar.tar",
		"\xff.tlz4":   "_.tar",
		"dir/.lz4":    "archive",
		"UPPER.TLZ4":  "UPPER.tar",
		"a.lz4 ":      "a.lz4 .out",
		"a.lz4/":      "a",
		"x.tar.lz4.1": "x.tar.lz4.1.out",
	} {
		if got := lz4MemberName(in); got != want {
			t.Errorf("lz4MemberName(%q) = %q, want %q", in, got, want)
		}
	}
}

// buildBomb writes at path a valid LZ4 file of zeros that decompress to total
// bytes, built as a stream: nothing close to total is held in memory.
func buildBomb(t *testing.T, path string, total int64) int64 {
	t.Helper()
	out, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	w := lz4.NewWriter(out)
	if err = w.Apply(lz4.BlockSizeOption(lz4.Block4Mb), lz4.ConcurrencyOption(-1)); err != nil {
		t.Fatal(err)
	}
	zeros := make([]byte, 4<<20)
	for written := int64(0); written < total; {
		n := min(int64(len(zeros)), total-written)
		if _, err = w.Write(zeros[:n]); err != nil {
			t.Fatal(err)
		}
		written += n
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	size, err := out.Seek(0, io.SeekCurrent)
	if err != nil {
		t.Fatal(err)
	}
	if err = out.Close(); err != nil {
		t.Fatal(err)
	}
	return size
}

func freeBytes(t *testing.T, dir string) uint64 {
	t.Helper()
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		t.Fatal(err)
	}
	blockSize, err := strconv.ParseUint(strconv.FormatInt(st.Bsize, 10), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return st.Bavail * blockSize
}

func TestExtractLZ4Bomb(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a 3.1 GB stream of zeros")
	}
	const total = 3_100_000_000
	dir := t.TempDir()
	archive := filepath.Join(dir, "bomb.lz4")
	packed := buildBomb(t, archive, total)
	if total/packed <= zipBombRatio {
		t.Fatalf("the sample is not a bomb: ratio %d", total/packed)
	}
	// Above the bomb threshold, so that the budget does not stop it first.
	big := plugins.ExtractLimits{MaxFileSize: 1 << 40, MaxFiles: 10, MaxTotalSize: 1 << 40}
	p := newLZ4TestPlugin()

	t.Run("check only", func(t *testing.T) {
		limits := big
		limits.CheckOnly = true
		got, err := p.ExtractFile(archive, t.TempDir(), limits)
		assertBomb(t, got, err)
	})
	t.Run("extraction", func(t *testing.T) {
		outputDir := filepath.Join(dir, "out")
		if err := os.Mkdir(outputDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if freeBytes(t, outputDir) < 4<<30 {
			t.Skip("needs 4 GB of free disk for the bytes written before the bomb is seen")
		}
		got, err := p.ExtractFile(archive, outputDir, big)
		assertBomb(t, got, err)
		if left := outputEntries(t, outputDir); len(left) != 0 {
			t.Fatalf("partial member left: %v", left)
		}
	})
	t.Run("budget below the threshold stops first", func(t *testing.T) {
		limits := big
		limits.MaxTotalSize = 1 << 30
		got, err := p.ExtractFile(archive, t.TempDir(), plugins.ExtractLimits{MaxFiles: 10, MaxTotalSize: limits.MaxTotalSize, CheckOnly: true})
		if err != nil || got.SkippedCount != 1 || got.Skipped[0].Reason != datamodel.NotAnalyzedExtractLimit {
			t.Fatalf("%+v, %v; want extract-limit without error", got, err)
		}
	})
}

func assertBomb(t *testing.T, got plugins.Extraction, err error) {
	t.Helper()
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, plugins.ErrEncryptionPossible) || !strings.Contains(err.Error(), "ZipBomb") {
		t.Fatalf("error = %v, want a ZipBomb anomaly", err)
	}
	if len(got.Files) != 0 || got.SkippedCount != 1 || got.Skipped[0].Reason != datamodel.NotAnalyzedExtractError {
		t.Fatalf("extraction = %+v, want one extract-error entry", got)
	}
}

func FuzzLZ4(f *testing.F) {
	sample, err := os.ReadFile(filepath.Join("testdata", "test.lz4"))
	if err != nil {
		f.Fatal(err)
	}
	multi := mustFrame(f, bytes.Repeat([]byte("0123456789abcdef"), 5000), lz4.BlockSizeOption(lz4.Block64Kb), lz4.BlockChecksumOption(true), lz4.SizeOption(80000))
	for _, seed := range [][]byte{
		sample, multi, lz4Skippable, lz4Legacy, nil,
		{0x04, 0x22, 0x4D, 0x18},
		slices.Concat(sample, sample), slices.Concat(sample, lz4Skippable), sample[:len(sample)/2],
		rawFrame(0x60, 0x70, nil, 0xFF, 0xFF, 0xFF, 0x7F),
		rawFrame(0x68, 0x40, make([]byte, 8), 0, 0, 0, 0),
	} {
		f.Add(seed)
	}
	dir := f.TempDir()
	archive := filepath.Join(dir, "fuzz.lz4")
	outputDir := filepath.Join(dir, "out")
	if err = os.Mkdir(outputDir, 0o750); err != nil {
		f.Fatal(err)
	}
	p := newLZ4TestPlugin()
	f.Fuzz(func(t *testing.T, data []byte) {
		layout := layoutOf(data)
		if layout != nil && !errors.Is(layout, errLZ4Layout) {
			t.Fatalf("layout of a memory reader failed plainly: %v", layout)
		}
		if err := os.WriteFile(archive, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if !isLZ4(data) {
			return
		}
		names, err := p.ExtractFile(archive, outputDir, plugins.ExtractLimits{MaxFiles: 10, NamesOnly: true})
		if err != nil {
			t.Fatalf("names only: %v", err)
		}
		if layout == nil && len(names.Names) != 1 {
			t.Fatalf("a valid layout must name its member: %+v", names)
		}
		if layout != nil && len(names.Names) != 0 {
			t.Fatalf("an invalid layout named a member: %+v", names)
		}
		limits := plugins.ExtractLimits{MaxFileSize: 8 << 20, MaxFiles: 10, MaxTotalSize: 8 << 20}
		for _, check := range []bool{true, false} {
			limits.CheckOnly = check
			got, err := p.ExtractFile(archive, outputDir, limits)
			if err != nil && !errors.Is(err, plugins.ErrArchiveAnomaly) {
				t.Fatalf("check=%v: plain error on a readable file: %v", check, err)
			}
			if errors.Is(err, plugins.ErrEncryptionPossible) {
				t.Fatalf("check=%v: an LZ4 anomaly is never encryption: %v", check, err)
			}
			if left := outputEntries(t, outputDir); len(got.Files) == 0 && len(left) != 0 {
				t.Fatalf("check=%v: %v left with no listed file (err %v)", check, left, err)
			}
			for _, name := range outputEntries(t, outputDir) {
				if rerr := os.Remove(filepath.Join(outputDir, name)); rerr != nil {
					t.Fatal(rerr)
				}
			}
		}
	})
}

// mustFrame is lz4Frame for a fuzz or benchmark function.
func mustFrame(tb testing.TB, content []byte, options ...lz4.Option) []byte {
	tb.Helper()
	var out bytes.Buffer
	w := lz4.NewWriter(&out)
	if err := w.Apply(options...); err != nil {
		tb.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		tb.Fatal(err)
	}
	if err := w.Close(); err != nil {
		tb.Fatal(err)
	}
	return out.Bytes()
}

func lz4BenchContent(n int) []byte {
	content := make([]byte, n)
	x := uint32(1)
	for i := range content {
		x = x*1664525 + 1013904223
		if i&0x3F < 40 {
			content[i] = byte(i >> 6)
		} else {
			content[i] = byte(x >> 24)
		}
	}
	return content
}

func benchArchive(b *testing.B, content []byte) string {
	b.Helper()
	var out bytes.Buffer
	w := lz4.NewWriter(&out)
	if _, err := w.Write(content); err != nil {
		b.Fatal(err)
	}
	if err := w.Close(); err != nil {
		b.Fatal(err)
	}
	archive := filepath.Join(b.TempDir(), "bench.lz4")
	if err := os.WriteFile(archive, out.Bytes(), 0o600); err != nil {
		b.Fatal(err)
	}
	return archive
}

func BenchmarkLZ4Member64MiB(b *testing.B) {
	content := lz4BenchContent(64 << 20)
	archive := benchArchive(b, content)
	p := newLZ4TestPlugin()
	for name, check := range map[string]bool{"extract": false, "check": true} {
		b.Run(name, func(b *testing.B) {
			limits := lz4TestLimits
			limits.CheckOnly = check
			b.SetBytes(int64(len(content)))
			b.ReportAllocs()
			outputDir := b.TempDir()
			for b.Loop() {
				got, err := p.ExtractFile(archive, outputDir, limits)
				if err != nil {
					b.Fatal(err)
				}
				for _, f := range got.Files {
					if err = os.Remove(f); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}

func BenchmarkLZ4Layout1024Frames(b *testing.B) {
	data := bytes.Repeat(mustFrame(b, []byte("x")), lz4MaxFrames)
	r := bytes.NewReader(data)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if err := lz4Layout(r, int64(len(data))); err != nil {
			b.Fatal(err)
		}
	}
}

// Whatever the first four bytes of a frame are, only the standard magic opens
// one: the rest of these frames is perfectly valid.
func TestLZ4LayoutOnlyTheStandardMagicOpensAFrame(t *testing.T) {
	magics := make([]uint32, 0, 22)
	magics = append(magics, 0x184C2102, 0, 0xFFFFFFFF, lz4FrameMagic+1, lz4FrameMagic-1, lz4FrameMagic^0x80000000)
	for id := range uint32(16) {
		magics = append(magics, 0x184D2A50+id)
	}
	for _, magic := range magics {
		data := rawFrame(0x60, 0x40, nil, 0, 0, 0, 0)
		byteorder.LittleEndian.PutUint32(data, magic)
		if err := layoutOf(data); !errors.Is(err, errLZ4Layout) {
			t.Errorf("magic %#x: error = %v, want errLZ4Layout", magic, err)
		}
		if err := layoutOf(slices.Concat(lz4Frame(t, []byte("x")), data)); !errors.Is(err, errLZ4Layout) {
			t.Errorf("magic %#x after a frame: error = %v, want errLZ4Layout", magic, err)
		}
	}
	if err := layoutOf(rawFrame(0x60, 0x40, nil, 0, 0, 0, 0)); err != nil {
		t.Fatalf("control frame: %v", err)
	}
}

// dictionaryFrameLookingStandard is a frame with a dictionary id whose bytes
// also read as a valid frame without that field: only the DictID rule can tell.
func dictionaryFrameLookingStandard(t *testing.T) []byte {
	t.Helper()
	flg, bd := byte(0x61), byte(0x40)
	first := headerCheck([]byte{flg, bd})
	for b1 := range 256 {
		for b2 := range 256 {
			desc := []byte{flg, bd, first, byte(b1), byte(b2), 0}
			if xxh32Short(desc)>>8&0xFF != 0 {
				continue
			}
			data := byteorder.LittleEndian.AppendUint32(nil, lz4FrameMagic)
			data = append(data, desc...)
			data = append(data, 0)
			data = append(data, make([]byte, b1|b2<<8)...)
			return append(data, 0, 0, 0, 0)
		}
	}
	t.Fatal("no dictionary id found")
	return nil
}

func TestLZ4LayoutDictionaryIDIsAnAnomalyWhateverFollows(t *testing.T) {
	data := dictionaryFrameLookingStandard(t)
	if err := layoutOf(data); !errors.Is(err, errLZ4Layout) {
		t.Fatalf("error = %v, want errLZ4Layout", err)
	}
}

func TestExtractLZ4EmptyMemberNeedsAFileSlot(t *testing.T) {
	archive, outputDir := writeArchive(t, "empty.lz4", lz4Frame(t, nil))
	p := newLZ4TestPlugin()
	got, err := p.ExtractFile(archive, outputDir, plugins.ExtractLimits{MaxFileSize: 1 << 20, MaxFiles: 0, MaxTotalSize: 1 << 20})
	if err != nil || len(got.Files) != 0 || got.SkippedCount != 1 || got.Skipped[0].Reason != datamodel.NotAnalyzedExtractLimit {
		t.Fatalf("no slot: %+v, %v; want extract-limit", got, err)
	}
	if left := outputEntries(t, outputDir); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
	got, err = p.ExtractFile(archive, outputDir, plugins.ExtractLimits{MaxFileSize: 1 << 20, MaxFiles: 1, MaxTotalSize: 1 << 20})
	if err != nil || len(got.Files) != 1 || got.Size != 0 {
		t.Fatalf("one slot: %+v, %v; want one empty member", got, err)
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

// lockingReaderAt makes the output folder read-only on its first read, which
// is after the member is created, and then fails like a host would.
type lockingReaderAt struct {
	dir string
	err error
}

func (l lockingReaderAt) ReadAt([]byte, int64) (int, error) {
	if err := syscall.Chmod(l.dir, 0o500); err != nil {
		return 0, err
	}
	return 0, l.err
}

func TestExtractLZ4PartialMemberNotRemovableIsPlain(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can always remove the file")
	}
	data := lz4Frame(t, []byte("hello"))
	_, outputDir := writeArchive(t, "x.lz4", data)
	t.Cleanup(func() {
		if err := syscall.Chmod(outputDir, 0o700); err != nil {
			t.Error(err)
		}
	})
	src := &hostSource{ctx: t.Context(), r: lockingReaderAt{dir: outputDir, err: os.ErrPermission}}
	got, err := newLZ4TestPlugin().writeLZ4Member(t.Context(), src, int64(len(data)), "/in/x.lz4", outputDir, "x", lz4TestLimits)
	if err == nil || !strings.Contains(err.Error(), "cannot remove the partial LZ4 member") || errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Fatalf("%+v, %v; want a plain 'cannot remove' error", got, err)
	}
	if len(got.Files) != 0 || got.SkippedCount != 0 {
		t.Fatalf("extraction = %+v, want nothing listed", got)
	}
}

type panickingWriter struct{}

func (panickingWriter) Write([]byte) (int, error) { panic("writer panic") }

func TestInflateLZ4PanicIsAnAnomaly(t *testing.T) {
	data := lz4Frame(t, []byte("hello"))
	src := &hostSource{ctx: t.Context(), r: bytes.NewReader(data)}
	_, err := inflateLZ4(t.Context(), src, int64(len(data)), panickingWriter{}, lz4TestLimits)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, plugins.ErrEncryptionPossible) {
		t.Fatalf("error = %v, want an anomaly", err)
	}
	got, err := newLZ4TestPlugin().lz4Outcome("/in/x.lz4", "x", err)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || got.SkippedCount != 1 || got.Skipped[0].Reason != datamodel.NotAnalyzedExtractError {
		t.Fatalf("%+v, %v; want one extract-error entry", got, err)
	}
}
