//go:build linux

package main

import (
	binenc "encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

// A file named *.001 is listed by 7-Zip as Split, then as what it holds. The
// image exemptions (folder entries, bomb ratio) are keyed on the first Type
// line, Split, so they never apply under it, and the free space after the file
// system of a virtual disk is tolerated only when level 1 is the disk (D-158).

func renamed(t *testing.T, path, name string) string {
	t.Helper()
	dst := filepath.Join(filepath.Dir(path), name)
	if err := os.Rename(path, dst); err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestRealSevenZip_aWholeVHDNamedAsASplitVolumeIsDamaged(t *testing.T) {
	plugin := realPlugin(t)
	vhd := unpackVHD(t)
	if ex, err := plugin.ExtractFile(vhd, t.TempDir(), openLimits); err != nil || len(ex.Files) == 0 {
		t.Fatalf("ExtractFile(vhd) = %+v, %v, want its members extracted", ex, err)
	}
	path := renamed(t, vhd, "whole.vhd.001")
	ex, err := plugin.ExtractFile(path, t.TempDir(), openLimits)
	requireAnomaly(t, ex, err, path)
	if !strings.Contains(err.Error(), "data after the end of the archive") {
		t.Errorf("error = %v, want the free space of the disk reported as data after the end", err)
	}
}

func TestRealSevenZip_aDMGNamedAsASplitVolumeIsExtractedAsItself(t *testing.T) {
	plugin := realPlugin(t)
	dmg := realDMGFile(t)
	plain, err := plugin.ExtractFile(dmg, t.TempDir(), openLimits)
	if err != nil || len(plain.Files) == 0 {
		t.Fatalf("ExtractFile(dmg) = %+v, %v, want its members extracted", plain, err)
	}
	split := renamed(t, dmg, "image.dmg.001")
	got, err := plugin.ExtractFile(split, t.TempDir(), openLimits)
	if err != nil {
		t.Fatalf("ExtractFile(dmg.001) error = %v", err)
	}
	gotNames, want := baseNames(got.Files), baseNames(plain.Files)
	slices.Sort(gotNames)
	slices.Sort(want)
	if !slices.Equal(gotNames, want) || len(got.Skipped) != 0 {
		t.Errorf("Files = %v, Skipped = %v, want %v and none left out", gotNames, got.Skipped, want)
	}
}

// emptyQCOW2 is a QCOW2 image of a 10 GiB disk with no cluster allocated: an L1
// table of zeros and no refcount block, 192 KiB in all.
func emptyQCOW2() []byte {
	const (
		clusterBits = 16
		cluster     = 1 << clusterBits
		diskSize    = 10 << 30
		l2Span      = cluster * (cluster / 8)
	)
	img := make([]byte, 3*cluster)
	be := binenc.BigEndian
	copy(img, "QFI\xfb")
	be.PutUint32(img[4:], 2)
	be.PutUint32(img[20:], clusterBits)
	be.PutUint64(img[24:], diskSize)
	be.PutUint32(img[36:], diskSize/l2Span)
	be.PutUint64(img[40:], cluster)
	be.PutUint64(img[48:], 2*cluster)
	be.PutUint32(img[56:], 1)
	return img
}

func TestRealSevenZip_aSparseQCOW2NamedAsASplitVolumeIsABomb(t *testing.T) {
	plugin := realPlugin(t)
	plain := writeFixture(t, "disk.qcow2", emptyQCOW2())
	oneMiB := plugins.ExtractLimits{MaxFileSize: 1 << 20, MaxFiles: 100, MaxTotalSize: 1 << 20}
	ex, err := plugin.ExtractFile(plain, t.TempDir(), oneMiB)
	if err != nil || len(ex.Files) != 0 || len(ex.Skipped) != 1 {
		t.Fatalf("ExtractFile(qcow2) = %+v, %v, want its one member left out over the limit", ex, err)
	}
	split := writeFixture(t, "disk.qcow2.001", emptyQCOW2())
	ex, err = plugin.ExtractFile(split, t.TempDir(), fourGiBLimits)
	requireAnomaly(t, ex, err, split)
	if !strings.Contains(err.Error(), zipBombAnomaly) {
		t.Errorf("error = %v, want a bomb", err)
	}
}

// forgedVHDComment is a zip comment 7-Zip prints after the zip's own Type line,
// as a level of type VHD.
const forgedVHDComment = "\n--\nType = VHD\n"

func TestRealSevenZip_aSplitZipWhoseCommentForgesAnImageTypeKeepsTheZipRules(t *testing.T) {
	data := []byte("0123456789")
	crc := crc32.ChecksumIEEE(data)
	for _, tt := range []struct {
		name, want string
		member     rawEntry
	}{
		{"folder.zip.001", anomalyFolderData, rawEntry{name: "evil.exe", attrs: 0x10, data: data, localComp: 10, localUncomp: 10, centralComp: 10, centralUncomp: 10, crc: crc}},
		{"bomb.zip.001", zipBombAnomaly, rawEntry{name: "big.bin", data: data, localComp: 10, localUncomp: 3_500_000_000, centralComp: 10, centralUncomp: 3_500_000_000, crc: crc}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			content := rawZip{comment: forgedVHDComment, entries: []rawEntry{fileEntry("a.txt", string(data)), tt.member}}.bytes(t)
			path := writeFixture(t, tt.name, content)
			ex, err := realPlugin(t).ExtractFile(path, t.TempDir(), fourGiBLimits)
			requireAnomaly(t, ex, err, path)
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
		})
	}
}
