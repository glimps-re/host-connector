//go:build linux

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	le "encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

// forgedStreamSize is what every forged header below announces: 3.75 GiB.
const forgedStreamSize = 0xF0000000

// streamPayloadLen is the length of streamPayload.
const streamPayloadLen = 13 * 80

var streamPayload = bytes.Repeat([]byte("not that big "), 80)

// lzmaAlonePayload is streamPayload in the lzma-alone format (props 0x5d,
// dictionary 1 MiB, size unknown, end marker), made with Python's lzma module
// since the standard library has no lzma encoder:
//
//	lzma.compress(b"not that big " * 80, format=lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 20, "lc": 3, "lp": 0, "pb": 2}])
const lzmaAlonePayload = "5d00001000ffffffffffffffff00371bcaea25f2c88da0da9c88e94cc74f3680daa32c2119c1fffff8e54000"

func gzipStream(t *testing.T, data []byte, size uint32) []byte {
	t.Helper()
	raw := honestGzip(t, data)
	le.LittleEndian.PutUint32(raw[len(raw)-4:], size)
	return raw
}

func honestGzip(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// xzStream compresses src with 7-Zip; a size other than 0 replaces the
// uncompressed size of the single index record, with the index and footer CRCs
// recomputed so that only the decoder can tell.
func xzStream(t *testing.T, plugin *SevenZipExtractPlugin, src string, size uint64) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s.xz")
	if out, err := runCmd(t.Context(), plugin.sze.sevenZipPath, "a", "-txz", path, src); err != nil {
		t.Fatalf("cannot build the xz: %v %s", err, out)
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if size == 0 {
		return raw
	}
	footer := raw[len(raw)-12:]
	indexLen := int(le.LittleEndian.Uint32(footer[4:8])+1) * 4
	start := len(raw) - 12 - indexLen
	index := raw[start : start+indexLen]
	if index[0] != 0 || index[1] != 1 {
		t.Fatalf("index %x: want one record", index)
	}
	unpadded, n := le.Uvarint(index[2:])
	if n <= 0 {
		t.Fatalf("index %x: bad unpadded size", index)
	}
	rec := le.AppendUvarint(le.AppendUvarint([]byte{0, 1}, unpadded), size)
	for len(rec)%4 != 0 {
		rec = append(rec, 0)
	}
	rec = le.LittleEndian.AppendUint32(rec, crc32.ChecksumIEEE(rec))
	newFooter := make([]byte, 12)
	// Backward Size is the index length in 4-byte words, minus one.
	var words uint32
	for i := 4; i < len(rec); i += 4 {
		words++
	}
	le.LittleEndian.PutUint32(newFooter[4:8], words)
	copy(newFooter[8:], footer[8:])
	le.LittleEndian.PutUint32(newFooter[0:4], crc32.ChecksumIEEE(newFooter[4:10]))
	return append(append(append([]byte{}, raw[:start]...), rec...), newFooter...)
}

func lzmaStream(t *testing.T, size uint64) []byte {
	t.Helper()
	raw, err := hex.DecodeString(lzmaAlonePayload)
	if err != nil {
		t.Fatal(err)
	}
	le.LittleEndian.PutUint64(raw[5:13], size)
	return raw
}

// swfcStream is a zlib-compressed SWF (CWS) whose FileLength announces size.
func swfcStream(t *testing.T, size uint32) []byte {
	t.Helper()
	var body bytes.Buffer
	zw := zlib.NewWriter(&body)
	// Frame rect, rate, count and an End tag, then the payload.
	if _, err := zw.Write(append([]byte{0x78, 0x00, 0x05, 0x5f, 0x00, 0x00, 0x0f, 0xa0, 0x00, 0x00, 0x18, 0x01, 0x00, 0x40, 0x00, 0x00, 0x00}, streamPayload...)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return append(le.LittleEndian.AppendUint32([]byte("CWS\x0a"), size), body.Bytes()...)
}

// szddStream is an SZDD (MsLZ) file of literals only: a flag byte of ones
// before each run of eight bytes.
func szddStream(size uint32) []byte {
	out := le.LittleEndian.AppendUint32([]byte("SZDD\x88\xf0\x27\x33A_"), size)
	for i := 0; i < len(streamPayload); i += 8 {
		chunk := streamPayload[i:min(i+8, len(streamPayload))]
		out = append(out, byte(1<<len(chunk)-1))
		out = append(out, chunk...)
	}
	return out
}

type streamCase struct {
	name string
	// build gives the stream; forged makes its header announce forgedStreamSize.
	build func(t *testing.T, plugin *SevenZipExtractPlugin, forged bool) []byte
}

func streamCases() []streamCase {
	pick := func(forged bool, honest uint32) uint32 {
		if forged {
			return forgedStreamSize
		}
		return honest
	}
	return []streamCase{
		{"s.gz", func(t *testing.T, _ *SevenZipExtractPlugin, forged bool) []byte {
			return gzipStream(t, streamPayload, pick(forged, streamPayloadLen))
		}},
		{"s.xz", func(t *testing.T, plugin *SevenZipExtractPlugin, forged bool) []byte {
			src := filepath.Join(t.TempDir(), "s")
			if err := os.WriteFile(src, streamPayload, 0o600); err != nil {
				t.Fatal(err)
			}
			if forged {
				return xzStream(t, plugin, src, forgedStreamSize)
			}
			return xzStream(t, plugin, src, 0)
		}},
		{"s.lzma", func(t *testing.T, _ *SevenZipExtractPlugin, forged bool) []byte {
			return lzmaStream(t, uint64(pick(forged, streamPayloadLen)))
		}},
		{"s.lzma86", func(t *testing.T, _ *SevenZipExtractPlugin, forged bool) []byte {
			// lzma86: a filter byte (0, no x86 filter) before the lzma header.
			return append([]byte{0}, lzmaStream(t, uint64(pick(forged, streamPayloadLen)))...)
		}},
		{"s.swf", func(t *testing.T, _ *SevenZipExtractPlugin, forged bool) []byte {
			return swfcStream(t, pick(forged, 8+17+streamPayloadLen))
		}},
		{"s.ex_", func(_ *testing.T, _ *SevenZipExtractPlugin, forged bool) []byte {
			return szddStream(pick(forged, streamPayloadLen))
		}},
	}
}

func writeFixture(t *testing.T, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func requireEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("the output folder still holds %d entries", len(entries))
	}
}

func requireNoLimitSkip(t *testing.T, ex plugins.Extraction) {
	t.Helper()
	for _, s := range ex.Skipped {
		if s.Reason == datamodel.NotAnalyzedExtractLimit || s.Reason == datamodel.NotAnalyzedTooBig {
			t.Fatalf("Extraction = %+v: a stream whose header lies about its size must not be left out as too big", ex)
		}
	}
}

// A stream whose header announces 3.75 GiB, for 1 KiB of data and a budget of
// 4 MiB, is extracted: 7-Zip writes the real bytes then fails, so it is damaged.
// Left out unread as extract-limit, it would be delivered unanalyzed under
// too_big: pass and encrypted: pass.
func TestRealSevenZip_aStreamWithAForgedSizeIsExtractedAndDamaged(t *testing.T) {
	limits := plugins.ExtractLimits{MaxFileSize: 4 * mib, MaxFiles: 100, MaxTotalSize: 4 * mib}
	for _, c := range streamCases() {
		t.Run(c.name, func(t *testing.T) {
			plugin := realPlugin(t)
			path := writeFixture(t, c.name, c.build(t, plugin, true))
			ex, err := plugin.ExtractFile(path, t.TempDir(), limits)
			requireNoLimitSkip(t, ex)
			requireDamaged(t, ex, err, path)
		})
	}
}

// The same streams with an honest header are extracted whole: the size of a
// stream is no longer read from its header, which must not cost the plain case.
func TestRealSevenZip_aStreamWithAnHonestSizeIsExtracted(t *testing.T) {
	limits := plugins.ExtractLimits{MaxFileSize: 4 * mib, MaxFiles: 100, MaxTotalSize: 4 * mib}
	for _, c := range streamCases() {
		t.Run(c.name, func(t *testing.T) {
			plugin := realPlugin(t)
			path := writeFixture(t, c.name, c.build(t, plugin, false))
			ex, err := plugin.ExtractFile(path, t.TempDir(), limits)
			if err != nil || len(ex.Files) != 1 || len(ex.Skipped) != 0 {
				t.Fatalf("ExtractFile() = %+v, %v, want the one member extracted", ex, err)
			}
		})
	}
}

// With a budget smaller than its real bytes, a stream with a forged size is
// stopped at the budget and left out as extract-limit, which is measured, not
// read from the header: nothing is handed over or left on disk.
func TestRealSevenZip_aForgedGzipOverTheBudgetIsStoppedAtTheBudget(t *testing.T) {
	limits := plugins.ExtractLimits{MaxFileSize: 64 * 1024, MaxFiles: 100, MaxTotalSize: 64 * 1024}
	var data bytes.Buffer
	for i := range 20000 {
		data.WriteString(hex.EncodeToString([]byte{byte(i), byte(i >> 8), byte(i * 7)}))
	}
	path := writeFixture(t, "s.gz", gzipStream(t, data.Bytes(), forgedStreamSize))
	out := t.TempDir()
	peak := peakWatcher(t, out)
	ex, err := realPlugin(t).ExtractFile(path, out, limits)
	if err != nil || len(ex.Files) != 0 || len(ex.Skipped) != 1 || ex.Skipped[0].Reason != datamodel.NotAnalyzedExtractLimit {
		t.Fatalf("ExtractFile() = %+v, %v, want the one member extract-limit and nothing extracted", ex, err)
	}
	requireEmptyDir(t, out)
	if p := peak(); p > limits.MaxTotalSize+slack {
		t.Errorf("up to %d bytes were written for a budget of %d", p, limits.MaxTotalSize)
	}
}

// A stream really over the budget is decompressed up to the budget, then left
// out as extract-limit, with nothing left in the output folder.
func TestRealSevenZip_aStreamReallyOverTheBudgetIsMeasuredAndLeftOut(t *testing.T) {
	limits := plugins.ExtractLimits{MaxFileSize: 4 * mib, MaxFiles: 100, MaxTotalSize: 4 * mib}
	build := map[string]func(t *testing.T, plugin *SevenZipExtractPlugin) []byte{
		"zeros.gz": func(t *testing.T, _ *SevenZipExtractPlugin) []byte {
			path := filepath.Join(t.TempDir(), "z.gz")
			gzipOfZeros(t, path, 24, false)
			raw, err := os.ReadFile(filepath.Clean(path))
			if err != nil {
				t.Fatal(err)
			}
			return raw
		},
		"zeros.xz": func(t *testing.T, plugin *SevenZipExtractPlugin) []byte {
			src := filepath.Join(t.TempDir(), "zeros")
			if err := os.WriteFile(src, make([]byte, 24*mib), 0o600); err != nil {
				t.Fatal(err)
			}
			return xzStream(t, plugin, src, 0)
		},
	}
	for name, mk := range build {
		t.Run(name, func(t *testing.T) {
			plugin := realPlugin(t)
			path := writeFixture(t, name, mk(t, plugin))
			out := t.TempDir()
			peak := peakWatcher(t, out)
			ex, err := plugin.ExtractFile(path, out, limits)
			if err != nil {
				t.Fatalf("ExtractFile() error = %v", err)
			}
			if len(ex.Files) != 0 || len(ex.Skipped) != 1 || ex.Skipped[0].Reason != datamodel.NotAnalyzedExtractLimit {
				t.Errorf("Extraction = %+v, want the one member extract-limit and nothing extracted", ex)
			}
			requireEmptyDir(t, out)
			if p := peak(); p > limits.MaxFileSize+slack {
				t.Errorf("up to %d MiB were written for a budget of 4 MiB", p/mib)
			}
		})
	}
}

// zerosCRC32 is the CRC-32 of n MiB of zeros, for the sizes the tests use:
// hashing 3 GiB on every run is not worth it.
var zerosCRC32 = map[uint32]uint32{3328: 0xe11f2992, 3500: 0xf11191f3}

// honestGzipOfZeros is a valid gzip of n MiB of zeros, built without
// compressing them: one deflate block of 1 MiB of zeros, flushed so that it
// ends on a byte and starts with a literal, repeated n times. ISIZE and the CRC
// are the real ones.
func honestGzipOfZeros(t *testing.T, mebibytes uint32) []byte {
	t.Helper()
	sum, known := zerosCRC32[mebibytes]
	if !known {
		crc := crc32.NewIEEE()
		if _, err := io.CopyN(crc, zeroes{}, int64(mebibytes)*mib); err != nil {
			t.Fatal(err)
		}
		sum = crc.Sum32()
	}
	var block bytes.Buffer
	fw, err := flate.NewWriter(&block, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fw.Write(make([]byte, mib)); err != nil {
		t.Fatal(err)
	}
	if err = fw.Flush(); err != nil {
		t.Fatal(err)
	}
	out := []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff}
	for range mebibytes {
		out = append(out, block.Bytes()...)
	}
	// The final, empty, fixed-Huffman block.
	out = append(out, 0x03, 0x00)
	out = le.LittleEndian.AppendUint32(out, sum)
	return le.LittleEndian.AppendUint32(out, mebibytes*mib)
}

type zeroes struct{}

func (zeroes) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestHonestGzipOfZeros_knownCRCsAreTheRealOnes(t *testing.T) {
	if testing.Short() {
		t.Skip("hashes 6.7 GiB of zeros")
	}
	for mebibytes, want := range zerosCRC32 {
		crc := crc32.NewIEEE()
		if _, err := io.CopyN(crc, zeroes{}, int64(mebibytes)*mib); err != nil {
			t.Fatal(err)
		}
		if crc.Sum32() != want {
			t.Errorf("CRC of %d MiB of zeros = %#x, want %#x", mebibytes, crc.Sum32(), want)
		}
	}
}

// requireRoomForABomb skips a test that would write about 3 GiB if the bomb
// rule regressed: under -short, or when the temporary folder has not the room.
func requireRoomForABomb(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("could write 3 GiB if the bomb rule regressed")
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(t.TempDir(), &st); err != nil {
		t.Fatal(err)
	}
	// Bsize is an int64 on linux/amd64; going through its text avoids a
	// conversion and refuses a negative one.
	bsize, err := strconv.ParseUint(strconv.FormatInt(st.Bsize, 10), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if free := st.Bavail * bsize; free < 7<<29 {
		t.Skipf("%d MiB free in the temporary folder, 3.5 GiB needed should the bomb rule regress", free/mib)
	}
}

func TestHonestGzipOfZeros_isValid(t *testing.T) {
	zr, err := gzip.NewReader(bytes.NewReader(honestGzipOfZeros(t, 3)))
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.CopyN(io.Discard, zr, 3*mib+1)
	if !errors.Is(err, io.EOF) || n != 3*mib {
		t.Fatalf("decompressed %d bytes, %v, want 3 MiB and a valid CRC", n, err)
	}
}

// D-142: the size a stream announces stays in the bomb rule. A gzip announcing
// more than the bomb threshold, within the budget, for a few MiB, is refused at
// the listing, nothing written, whether its header tells the truth or not.
func TestRealSevenZip_aGzipBombWithinTheBudgetIsStillRefusedAtTheListing(t *testing.T) {
	requireRoomForABomb(t)
	limits := plugins.ExtractLimits{MaxFileSize: 4 << 30, MaxFiles: 100, MaxTotalSize: 4 << 30}
	build := map[string]func(t *testing.T) []byte{
		"honest 3.25 GiB of zeros": func(t *testing.T) []byte { return honestGzipOfZeros(t, 3328) },
		"1 KiB announcing 3.75 GiB": func(t *testing.T) []byte {
			return gzipStream(t, streamPayload, forgedStreamSize)
		},
	}
	for name, mk := range build {
		t.Run(name, func(t *testing.T) {
			path := writeFixture(t, "bomb.gz", mk(t))
			out := t.TempDir()
			peak := peakWatcher(t, out)
			ex, err := realPlugin(t).ExtractFile(path, out, limits)
			requireNoLimitSkip(t, ex)
			requireAnomaly(t, ex, err, path)
			if len(ex.Files) != 0 {
				t.Errorf("Extraction = %+v: nothing may be extracted from a bomb", ex)
			}
			if p := peak(); p > 0 {
				t.Errorf("%d bytes were written: a bomb is refused at the listing", p)
			}
		})
	}
}

// D-143: an honest stream announcing more than the budget left, and more than
// the bomb threshold, is a bomb at the listing: its announced size is weighed,
// nothing is decompressed.
func TestRealSevenZip_anHonestStreamOverTheBudgetAndTheThresholdIsABomb(t *testing.T) {
	requireRoomForABomb(t)
	limits := plugins.ExtractLimits{MaxFileSize: 13 << 28, MaxFiles: 100, MaxTotalSize: 13 << 28}
	path := writeFixture(t, "bomb.gz", honestGzipOfZeros(t, 3500))
	out := t.TempDir()
	peak := peakWatcher(t, out)
	ex, err := realPlugin(t).ExtractFile(path, out, limits)
	requireNoLimitSkip(t, ex)
	requireAnomaly(t, ex, err, path)
	if len(ex.Files) != 0 {
		t.Errorf("Extraction = %+v: nothing may be extracted from a bomb", ex)
	}
	if p := peak(); p > 0 {
		t.Errorf("%d bytes were written: a bomb is refused at the listing", p)
	}
}

// B1: a split volume (f.gz.001) is listed as Split, then as the gzip it holds.
// The forged size of that gzip must not get it left out unread either.
func TestRealSevenZip_aForgedGzipInASplitVolumeIsDamaged(t *testing.T) {
	plugin := realPlugin(t)
	path := writeFixture(t, "f.gz.001", gzipStream(t, streamPayload, forgedStreamSize))
	ex, err := plugin.ExtractFile(path, t.TempDir(), plugins.ExtractLimits{MaxFileSize: 4 * mib, MaxFiles: 100, MaxTotalSize: 4 * mib})
	requireNoLimitSkip(t, ex)
	requireDamaged(t, ex, err, path)
}

// Through the whole pipeline, with a budget of 1 GiB and too_big and encrypted
// both at pass, a gzip announcing 3.75 GiB, alone or in a zip, stays in INPUT as
// damaged: it is never delivered unanalyzed.
func TestPipeline_aForgedGzipIsNeverDeliveredUnanalyzed(t *testing.T) {
	forged := gzipStream(t, streamPayload, forgedStreamSize)
	pass := scanner.Unanalyzable{TooBig: scanner.PolicyPass, Encrypted: scanner.PolicyPass}
	// A top-level archive found damaged stops the pipeline before the actions (as
	// in truncated_real_test.go): it is only seen held in INPUT and not submitted;
	// its report is checked by the e2e scenario.
	t.Run("forged.gz", func(t *testing.T) {
		r := runPipeline(t, pipelineSetup{name: "forged.gz", content: forged, policy: pass})
		notDelivered(t, r, "forged.gz")
		if _, ran := r.maybe("forged.gz"); ran || r.submissionsOf("forged.gz") != 0 {
			t.Errorf("actions ran %t, %d submission(s): a damaged archive is held before both", ran, r.submissionsOf("forged.gz"))
		}
	})
	t.Run("outer.zip", func(t *testing.T) {
		content := zipOf(t, map[string][]byte{"ok.txt": []byte("a plain member beside a forged gzip"), "forged.gz": forged})
		r := runPipeline(t, pipelineSetup{name: "outer.zip", content: content, policy: pass})
		notDelivered(t, r, "outer.zip")
		got := r.one(t, "outer.zip")
		if got.result.Error == nil || !strings.Contains(got.result.Error.Error(), "damaged or inconsistent") {
			t.Errorf("error = %v, want the nested gzip damaged", got.result.Error)
		}
		for _, f := range got.result.NotAnalyzedSubfiles {
			if f.Reason == datamodel.NotAnalyzedExtractLimit || f.Reason == datamodel.NotAnalyzedTooBig {
				t.Errorf("member %s left out as %s: a forged size must not leave it unread", f.FileName, f.Reason)
			}
		}
	})
}

// commentedZip is a zip of n members whose comment, printed by 7-Zip before the
// member table, forges a "Type = gzip" line.
func commentedZip(t *testing.T, n int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if err := zw.SetComment("\n--\nType = gzip\n"); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		w, err := zw.Create(fmt.Sprintf("m%d.txt", i))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(bytes.Repeat([]byte("a plain member "), 20)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// D-145: a forged "Type = gzip" line must not make a zip of two members a
// stream whose second member is left out unread: two members under a stream
// type are damaged.
func TestRealSevenZip_aZipWhoseCommentForgesAStreamTypeIsDamaged(t *testing.T) {
	path := writeFixture(t, "c.zip", commentedZip(t, 2))
	ex, err := realPlugin(t).ExtractFile(path, t.TempDir(), plugins.ExtractLimits{MaxFileSize: 4 * mib, MaxFiles: 100, MaxTotalSize: 4 * mib})
	requireNoLimitSkip(t, ex)
	requireAnomaly(t, ex, err, path)
}

// The same zip with one member is extracted: weighed as a stream, it is measured.
func TestRealSevenZip_aZipOfOneMemberWhoseCommentForgesAStreamTypeIsExtracted(t *testing.T) {
	path := writeFixture(t, "c.zip", commentedZip(t, 1))
	ex, err := realPlugin(t).ExtractFile(path, t.TempDir(), plugins.ExtractLimits{MaxFileSize: 4 * mib, MaxFiles: 100, MaxTotalSize: 4 * mib})
	if err != nil || len(ex.Files) != 1 || len(ex.Skipped) != 0 {
		t.Fatalf("ExtractFile() = %+v, %v, want the one member extracted", ex, err)
	}
}

// Split volumes (*.001) holding an honest tar.gz or 7z keep their behaviour:
// the level under Split is extracted.
func TestRealSevenZip_honestSplitVolumesAreUnchanged(t *testing.T) {
	plugin := realPlugin(t)
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for i := range 2 {
		body := bytes.Repeat([]byte("a tar member "), 20)
		if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("t%d.txt", i), Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "a.txt")
	if err := os.WriteFile(src, bytes.Repeat([]byte("a 7z member "), 20), 0o600); err != nil {
		t.Fatal(err)
	}
	sevenZ := filepath.Join(t.TempDir(), "a.7z")
	if out, err := runCmd(t.Context(), plugin.sze.sevenZipPath, "a", "-t7z", sevenZ, src); err != nil {
		t.Fatalf("cannot build the 7z: %v %s", err, out)
	}
	raw7z, err := os.ReadFile(filepath.Clean(sevenZ))
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		content []byte
		files   int
	}{
		"a.tar.gz.001": {honestGzip(t, tarBuf.Bytes()), 1},
		"a.7z.001":     {raw7z, 1},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeFixture(t, name, tt.content)
			ex, err := plugin.ExtractFile(path, t.TempDir(), plugins.ExtractLimits{MaxFileSize: 4 * mib, MaxFiles: 100, MaxTotalSize: 4 * mib})
			if err != nil || len(ex.Files) != tt.files || len(ex.Skipped) != 0 {
				t.Fatalf("ExtractFile() = %+v, %v, want %d member(s) extracted and none left out", ex, err, tt.files)
			}
		})
	}
}
