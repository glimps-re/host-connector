//go:build linux

package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	binenc "encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

const (
	fixedDiskBytes = 64 * 1024

	vhdFooterSize       = 512
	vhdFeatures         = 2
	vhdFormatVersion    = 0x00010000
	vhdNoDynamicHeader  = ^uint64(0)
	vhdCreatorVersion   = 0x00010000
	vhdTypeFixed        = 2
	vhdOffCookie        = 0
	vhdOffFeatures      = 8
	vhdOffFileVersion   = 12
	vhdOffDataOffset    = 16
	vhdOffCreatorApp    = 28
	vhdOffCreatorVer    = 32
	vhdOffCreatorOS     = 36
	vhdOffOriginalSize  = 40
	vhdOffCurrentSize   = 48
	vhdOffGeometry      = 56
	vhdOffDiskType      = 60
	vhdOffChecksum      = 64
	vhdOffUniqueID      = 68
	vhdGeometryCylinder = 1
	vhdGeometryHeads    = 4
	vhdGeometrySectors  = 17
)

// sample is a disk image of testdata, gzip-compressed, and what its unpacked
// file must be (see testdata/README.md).
type sample struct {
	name string
	size int64
	sha  string
}

var (
	vhdSample = sample{"test.vhd", 2100224, "78898e3d4848ed344a3f2897f88be0b7cf7f69707aac0759b4afb02232f88f7a"}

	// vhdPlusPayload is test.vhd followed by 4 096 bytes, converted by qemu-img: 7-Zip
	// opens the container, then the VHD with its tail, then the file system.
	vhdPlusPayload = []sample{
		{"appended.vdi", 2098176, "8ba4b42468f18904e069512a1a5d378e52c57f6ad3456191b9ea6846225c0f4a"},
		{"appended.vpc", 4197888, "8ba8cc2fcdbc4ba5b58652b638e7aaee1affdbd1e106c2bff211ccb810239631"},
		{"appended.qcow2", 524288, "d69934eb34c89ce2adffabcc2432e57d6f774041e2ca3e56f77c409d156e8699"},
		{"appended.vmdk", 262144, "d65e6300401c6b823c3d016de529c73eac56a2c584d89139ee19b357d1246f03"},
	}

	// diskOfTheVHD is the disk of test.vhd converted by qemu-img as it is.
	diskOfTheVHD = []sample{
		{"clean.vdi", 1049600, "96962808f5d81f5002f03031d6354693501ac55e98fcf6ccb742fcef5bfb58fc"},
		{"clean.vmdk", 196608, "0486c0eb65335068fd1dd56d3d671d4ffa561331e77f93d082352f141a82652f"},
	}
)

// unpack streams a sample into a file of the test directory, bounded by its size,
// and checks the unpacked bytes are the ones the README gives the hash of. The
// bytes given are written after that check, so it covers the sample alone.
func unpack(t *testing.T, sm sample, appended ...byte) string {
	t.Helper()
	in, err := os.Open(filepath.Join("testdata", sm.name+".gz"))
	if err != nil {
		t.Fatalf("sample %s not available: %v", sm.name, err)
	}
	defer func() {
		if e := in.Close(); e != nil {
			t.Error(e)
		}
	}()
	zr, err := gzip.NewReader(in)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if e := zr.Close(); e != nil {
			t.Error(e)
		}
	}()
	path := filepath.Join(t.TempDir(), sm.name)
	out, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if e := out.Close(); e != nil && !errors.Is(e, os.ErrClosed) {
			t.Error(e)
		}
	}()
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, sum), io.LimitReader(zr, sm.size+1))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); n != sm.size || got != sm.sha {
		t.Fatalf("unpacked %s: %d bytes, sha256 %s, want %d bytes, %s", sm.name, n, got, sm.size, sm.sha)
	}
	if _, err := out.Write(appended); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func unpackVHD(t *testing.T, appended ...byte) string {
	t.Helper()
	return unpack(t, vhdSample, appended...)
}

// The VHD of the e2e scenario, a 1 MiB ext4 in a 1 MiB + 30 KiB disk, is
// extracted whole and clean.
func TestRealSevenZip_aDiskImageSmallerThanItsDiskIsExtracted(t *testing.T) {
	path := unpackVHD(t)
	out := t.TempDir()
	ex, err := realPlugin(t).ExtractFile(path, out, openLimits)
	if err != nil {
		t.Fatalf("ExtractFile() error = %v, want none: the free space after the file system is not an anomaly", err)
	}
	if ex.SkippedCount != 0 || len(ex.Skipped) != 0 || len(ex.Links) != 0 {
		t.Errorf("Extraction = %+v, want nothing skipped", ex)
	}
	got := map[string]int64{}
	for _, f := range ex.Files {
		rel, err := filepath.Rel(out, f)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		got[filepath.Base(rel)] = info.Size()
	}
	want := map[string]int64{"test1": 10000, "test2": 11000, "test3": 12000}
	if len(got) != len(want) || len(ex.Files) != len(want) {
		t.Fatalf("members = %v (%d files), want %v", got, len(ex.Files), want)
	}
	for name, size := range want {
		if got[name] != size {
			t.Errorf("member %s has %d bytes, want %d", name, got[name], size)
		}
	}
}

func TestRealSevenZip_theNamesOfADiskImageSmallerThanItsDisk(t *testing.T) {
	ex, err := realPlugin(t).ExtractFile(unpackVHD(t), t.TempDir(), namesOnly)
	if err != nil {
		t.Fatalf("ExtractFile() error = %v", err)
	}
	names := slices.Clone(ex.Names)
	slices.Sort(names)
	if want := []string{"folder/test2", "folder/test3", "test1"}; !slices.Equal(names, want) {
		t.Errorf("Names = %#v, want %v: the names are given only when nothing is wrong with the archive", ex.Names, want)
	}
}

// The tail is tolerated by the two analyzers: the listing and the technical one.
func TestRealSevenZip_theTwoAnalyzersTolerateTheFreeSpaceOfTheImage(t *testing.T) {
	p := realPlugin(t)
	path := unpackVHD(t)
	files := newListSink(1<<30, 100, 1<<30)
	if err := p.sze.list(t.Context(), path, nil, files); err != nil {
		t.Fatalf("list() error = %v", err)
	}
	if files.tail || len(files.anomalies) > 0 {
		t.Errorf("list: tail = %v, anomalies = %q, want none", files.tail, files.anomalies)
	}
	info, err := p.sze.encryptionInfo(t.Context(), path, 0)
	if err != nil {
		t.Fatalf("encryptionInfo() error = %v", err)
	}
	if info.attached {
		t.Error("encryptionInfo: attached = true, want the free space of the image not counted as data attached to the archive")
	}
}

// Bytes appended after the VHD: 7-Zip no longer finds the VHD footer and opens
// the file system at an offset, so the rejection comes from level 1.
func TestRealSevenZip_bytesAppendedToADiskImageAreAnAnomaly(t *testing.T) {
	path := unpackVHD(t, bytes.Repeat([]byte{0xAA}, 512)...)
	ex, err := realPlugin(t).ExtractFile(path, t.TempDir(), openLimits)
	requireDataAfterTheArchive(t, ex, err, path)
}

// requireDataAfterTheArchive checks data hides after the archive: an anomaly with
// one extract-error entry, and the encryption possible since that data can be
// another archive.
func requireDataAfterTheArchive(t *testing.T, ex plugins.Extraction, err error, archive string) {
	t.Helper()
	requireAnomaly(t, ex, err, archive)
	if !errors.Is(err, plugins.ErrEncryptionPossible) {
		t.Errorf("ExtractFile() error = %v, want the encryption possible", err)
	}
	if ex.SkippedCount != 1 || len(ex.Skipped) != 1 {
		t.Errorf("Extraction = %+v, want one entry skipped", ex)
	}
}

// fixedVHD is a fixed virtual hard disk of fixedDiskBytes: the disk, then the 512
// bytes footer (Microsoft VHD specification 1.0, "Hard Disk Footer Format").
func fixedVHD(t *testing.T, disk []byte) []byte {
	t.Helper()
	if len(disk) != fixedDiskBytes {
		t.Fatalf("disk of %d bytes, want %d", len(disk), fixedDiskBytes)
	}
	f := make([]byte, vhdFooterSize)
	copy(f[vhdOffCookie:], "conectix")
	binenc.BigEndian.PutUint32(f[vhdOffFeatures:], vhdFeatures)
	binenc.BigEndian.PutUint32(f[vhdOffFileVersion:], vhdFormatVersion)
	binenc.BigEndian.PutUint64(f[vhdOffDataOffset:], vhdNoDynamicHeader)
	copy(f[vhdOffCreatorApp:], "t88b")
	binenc.BigEndian.PutUint32(f[vhdOffCreatorVer:], vhdCreatorVersion)
	copy(f[vhdOffCreatorOS:], "Wi2k")
	binenc.BigEndian.PutUint64(f[vhdOffOriginalSize:], fixedDiskBytes)
	binenc.BigEndian.PutUint64(f[vhdOffCurrentSize:], fixedDiskBytes)
	f[vhdOffGeometry], f[vhdOffGeometry+1], f[vhdOffGeometry+2] = vhdGeometryCylinder, vhdGeometryHeads, vhdGeometrySectors
	binenc.BigEndian.PutUint32(f[vhdOffDiskType:], vhdTypeFixed)
	copy(f[vhdOffUniqueID:], "0123456789abcdef")
	var sum uint32
	for _, b := range f {
		sum += uint32(b)
	}
	binenc.BigEndian.PutUint32(f[vhdOffChecksum:], ^sum)
	return slices.Concat(disk, f)
}

// A zip hidden in the disk of a VHD, followed by zeros: the tail that follows is
// on a level that is not a file system, so it stays an anomaly.
func TestRealSevenZip_aZipInTheDiskOfAVHDIsNotAFreeSpace(t *testing.T) {
	zipBytes := plainZipWith(t, "hidden.txt")
	disk := slices.Concat(zipBytes, make([]byte, fixedDiskBytes-len(zipBytes)))
	path := writeNamed(t, "fixed.vhd", fixedVHD(t, disk))
	p := realPlugin(t)

	files := newListSink(1<<30, 100, 1<<30)
	if err := p.sze.list(t.Context(), path, nil, files); err != nil {
		t.Fatalf("list() error = %v", err)
	}
	if !files.tail {
		t.Fatalf("list: tail = false, anomalies = %q, want the tail of the zip level noted", files.anomalies)
	}
	_, err := p.ExtractFile(path, t.TempDir(), openLimits)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Errorf("ExtractFile() error = %v, want an anomaly: the zip hides data behind a disk image", err)
	}
}

// A disk image with bytes appended, inside another container: the tail of the
// VHD is data appended to a file, not the free space of a file system.
func TestRealSevenZip_aDiskImageWithBytesAppendedInAContainerIsAnAnomaly(t *testing.T) {
	for _, sm := range vhdPlusPayload {
		t.Run(sm.name, func(t *testing.T) {
			path := unpack(t, sm)
			ex, err := realPlugin(t).ExtractFile(path, t.TempDir(), openLimits)
			requireDataAfterTheArchive(t, ex, err, path)
		})
	}
}

// The disk of test.vhd in a VMDK or a VDI, whose descriptor holds a multi-line
// comment: the free space of the file system is still tolerated.
func TestRealSevenZip_theDiskOfAVHDInAnotherContainerIsExtracted(t *testing.T) {
	for _, sm := range diskOfTheVHD {
		t.Run(sm.name, func(t *testing.T) {
			ex, err := realPlugin(t).ExtractFile(unpack(t, sm), t.TempDir(), openLimits)
			if err != nil {
				t.Fatalf("ExtractFile() error = %v, want none", err)
			}
			names := baseNames(ex.Files)
			slices.Sort(names)
			if want := []string{"test1", "test2", "test3"}; !slices.Equal(names, want) || ex.SkippedCount != 0 {
				t.Errorf("Extraction = %+v, members %v, want %v and nothing skipped", ex, names, want)
			}
		})
	}
}
