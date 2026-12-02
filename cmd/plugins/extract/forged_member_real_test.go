//go:build linux

package main

import (
	"bytes"
	le "encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

const forgedGiB = 1 << 30

var forgedMemberData = bytes.Repeat([]byte("not that big "), 80)

// forgedMemberZip is a zip of one stored member of 1 KiB whose directory
// declares size bytes, with a ZIP64 entry when size does not fit 32 bits.
func forgedMemberZip(t *testing.T, size uint64) []byte {
	t.Helper()
	n := uint64(len(forgedMemberData))
	return rawZip{entries: []rawEntry{{
		name: "forged.bin", data: forgedMemberData, crc: crc32.ChecksumIEEE(forgedMemberData),
		localComp: n, localUncomp: size, centralComp: n, centralUncomp: size,
		zip64Local: size >= zipSaturated32, zip64Central: size >= zipSaturated32,
	}}}.bytes(t)
}

// forged7z is a 7z of one member stored with the copy coder, whose header
// (not compressed) declares size bytes for the 1 KiB it holds.
func forged7z(t *testing.T, size uint64) []byte {
	t.Helper()
	// Property ids: 0x06 PackInfo, 0x07 UnpackInfo, 0x0B Folder, 0x0C CodersUnpackSize,
	// 0x05 FilesInfo, 0x11 Names; 0x00 ends a property, 0xFF starts a 64-bit number.
	num := func(v uint64) []byte { return le.LittleEndian.AppendUint64([]byte{0xFF}, v) }
	h := append(make([]byte, 0, 64), 0x01, 0x04, 0x06, 0x00, 0x01, 0x09)
	h = append(h, num(uint64(len(forgedMemberData)))...)
	h = append(h, 0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C)
	h = append(h, num(size)...)
	h = append(h, 0x00, 0x00, 0x05, 0x01, 0x11)
	name := []byte{'f', 0, 'o', 0, 'r', 0, 'g', 0, 'e', 0, 'd', 0, 0, 0}
	h = append(h, num(uint64(len(name)+1))...)
	h = append(h, 0x00)
	h = append(h, name...)
	h = append(h, 0x00, 0x00)
	start := le.LittleEndian.AppendUint64(nil, uint64(len(forgedMemberData)))
	start = le.LittleEndian.AppendUint64(start, uint64(len(h)))
	start = le.LittleEndian.AppendUint32(start, crc32.ChecksumIEEE(h))
	out := []byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4}
	out = le.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(start))
	out = append(out, start...)
	out = append(out, forgedMemberData...)
	return append(out, h...)
}

type forgedArchive struct {
	name  string
	build func(t *testing.T, size uint64) []byte
}

var forgedArchives = []forgedArchive{{"zip", forgedMemberZip}, {"7z", forged7z}}

func forgedLimits(budget int64) plugins.ExtractLimits {
	return plugins.ExtractLimits{MaxFileSize: budget, MaxFiles: 100, MaxTotalSize: budget}
}

// A member announcing more than the budget, at a bomb's ratio, makes the
// archive a bomb at the listing: damaged, nothing written (E-7).
func TestRealSevenZip_aForgedMemberOverTheBudgetAtABombRatioIsRefusedAtTheListing(t *testing.T) {
	for _, fa := range forgedArchives {
		for _, tt := range []struct {
			name string
			size uint64
		}{
			{"4 GB, within the budget", 4_000_000_000},
			{"8 GiB, over the 5 GB budget", 8 * forgedGiB},
			{"64 GiB, over the 5 GB budget", 64 * forgedGiB},
		} {
			t.Run(fa.name+"/"+tt.name, func(t *testing.T) {
				plugin := realPlugin(t)
				path := writeFixture(t, "forged."+fa.name, fa.build(t, tt.size))
				out := t.TempDir()
				ex, err := plugin.ExtractFile(path, out, forgedLimits(5_000_000_000))
				requireNoLimitSkip(t, ex)
				requireAnomaly(t, ex, err, path)
				if !strings.Contains(err.Error(), bombText) {
					t.Errorf("error = %v, want the zip bomb anomaly", err)
				}
				if len(ex.Files) != 0 {
					t.Errorf("Extraction = %+v: nothing may be extracted from a bomb", ex)
				}
				requireEmptyDir(t, out)
			})
		}
	}
}

// Known risk, documented: under the bomb threshold, a forged member over the
// budget is still left out unread as extract-limit.
func TestRealSevenZip_aForgedMemberOverABudgetUnderTheBombThresholdIsStillSkipped(t *testing.T) {
	for _, fa := range forgedArchives {
		t.Run(fa.name, func(t *testing.T) {
			plugin := realPlugin(t)
			path := writeFixture(t, "forged."+fa.name, fa.build(t, 4*forgedGiB))
			out := t.TempDir()
			ex, err := plugin.ExtractFile(path, out, forgedLimits(2_000_000_000))
			if err != nil {
				t.Fatalf("ExtractFile() error = %v", err)
			}
			if len(ex.Files) != 0 || len(ex.Skipped) != 1 || ex.Skipped[0].Reason != datamodel.NotAnalyzedExtractLimit {
				t.Errorf("Extraction = %+v, want the one member extract-limit", ex)
			}
			requireEmptyDir(t, out)
		})
	}
}

// The fixtures, with an honest declared size, are extracted: the refusals above
// come from the forged size alone.
func TestRealSevenZip_theForgedFixturesExtractWhenHonest(t *testing.T) {
	for _, fa := range forgedArchives {
		t.Run(fa.name, func(t *testing.T) {
			plugin := realPlugin(t)
			path := writeFixture(t, "ok."+fa.name, fa.build(t, uint64(len(forgedMemberData))))
			ex, err := plugin.ExtractFile(path, t.TempDir(), forgedLimits(5_000_000_000))
			if err != nil || len(ex.Files) != 1 || len(ex.Skipped) != 0 {
				t.Fatalf("Extraction = %+v, %v, want the one member", ex, err)
			}
			if _, e := os.Stat(filepath.Clean(ex.Files[0])); e != nil {
				t.Error(e)
			}
		})
	}
}
