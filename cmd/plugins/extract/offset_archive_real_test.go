//go:build linux

package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	byteorder "encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

// offsetPrefixSize is the random head of the files that 7-Zip opens at an
// offset: the shape of the .snb files.
const offsetPrefixSize = 4096

// noise is n deterministic bytes that no archive signature can start (SHA-256 in
// counter mode, the first block altered so that it never begins with one).
func offsetNoise(n int) []byte {
	out := make([]byte, 0, n+sha256.Size)
	for i := uint64(0); len(out) < n; i++ {
		var ctr [8]byte
		byteorder.LittleEndian.PutUint64(ctr[:], i)
		sum := sha256.Sum256(ctr[:])
		out = append(out, sum[:]...)
	}
	out = out[:n]
	copy(out, "\xffnoise\xff")
	return out
}

func writeOffsetSample(t *testing.T, name string, parts ...[]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, bytes.Join(parts, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func offsetZipBytes(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "member.zip")
	writeZip(t, path, "", zipMember{name: "a.txt", data: "member of a zip behind other data"})
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func offsetDMGBytes(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(realDMGFile(t))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func requireNotAnArchiveAtItsStart(t *testing.T, ex plugins.Extraction, err error) {
	t.Helper()
	if !errors.Is(err, plugins.ErrUnsupportedFormat) {
		t.Fatalf("ExtractFile() = %+v, %v, want ErrUnsupportedFormat: an archive behind other data is no archive", ex, err)
	}
	if len(ex.Files) != 0 {
		t.Errorf("Files = %v, want nothing extracted from the middle of a file", baseNames(ex.Files))
	}
}

// The real 7-Zip finds a stream behind random bytes (the .snb files: a 4 KiB
// head and a bzip2 stream; any container the same way): the file is no archive.
func TestRealSevenZip_anArchiveBehindOtherDataIsUnsupported(t *testing.T) {
	bz2, err := os.ReadFile(fixture(t, "sample.bz2"))
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string][]byte{
		"4 KiB of noise then bzip2": append(offsetNoise(offsetPrefixSize), bz2...),
		"4 KiB of noise then a zip": append(offsetNoise(offsetPrefixSize), offsetZipBytes(t)...),
		"4 KiB of noise then a DMG": append(offsetNoise(offsetPrefixSize), offsetDMGBytes(t)...),
		"one byte then a zip":       append([]byte{0xff}, offsetZipBytes(t)...),
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			path := writeOffsetSample(t, "sample.bin", content)
			ex, err := realPlugin(t).ExtractFile(path, t.TempDir(), openLimits)
			requireNotAnArchiveAtItsStart(t, ex, err)
		})
	}
}

func TestRealSevenZip_anArchiveBehindOtherDataIsUnsupportedInEveryMode(t *testing.T) {
	path := writeOffsetSample(t, "sample.bin", offsetNoise(offsetPrefixSize), offsetZipBytes(t))
	for mode, limits := range offsetModes {
		t.Run(mode, func(t *testing.T) {
			ex, err := realPlugin(t).ExtractFile(path, t.TempDir(), limits)
			requireNotAnArchiveAtItsStart(t, ex, err)
		})
	}
}

// Bytes after the end of an archive that starts the file are still data after
// the archive: an anomaly, never "not an archive".
func TestRealSevenZip_aZipFollowedByBytesIsStillAnAnomaly(t *testing.T) {
	for name, tail := range map[string][]byte{
		"22 bytes":  offsetNoise(22),
		"4 KiB":     offsetNoise(offsetPrefixSize),
		"one byte":  {0},
		"a 2nd zip": offsetZipBytes(t),
	} {
		t.Run(name, func(t *testing.T) {
			path := writeOffsetSample(t, "tailed.zip", offsetZipBytes(t), tail)
			ex, err := realPlugin(t).ExtractFile(path, t.TempDir(), openLimits)
			if errors.Is(err, plugins.ErrUnsupportedFormat) {
				t.Fatalf("ExtractFile() error = %v: an archive that starts the file is not an unsupported file", err)
			}
			requireAnomaly(t, ex, err, path)
		})
	}
}

// A zip that starts the file and holds an archive-like blob keeps its members.
func TestRealSevenZip_aSoundZipIsNotAffected(t *testing.T) {
	path := writeOffsetSample(t, "sound.zip", offsetZipBytes(t))
	ex, err := realPlugin(t).ExtractFile(path, t.TempDir(), openLimits)
	if err != nil || len(ex.Files) != 1 {
		t.Fatalf("ExtractFile() = %+v, %v, want the one member", ex, err)
	}
}

func offsetDeflatedZip(t *testing.T, size int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "big.bin", Method: zip.Deflate})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// The refusal comes before the limit and bomb rules: a zip behind noise whose
// member is over the budget or is a bomb is still no archive, so it is analyzed
// whole rather than reported as an extraction error.
func TestRealSevenZip_anArchiveBehindOtherDataIsRefusedBeforeTheBudgetAndBombRules(t *testing.T) {
	tests := map[string][]byte{
		"a member over the member limit": offsetDeflatedZip(t, 2*int(openLimits.MaxFileSize)),
		"a bomb":                         offsetDeflatedZip(t, 64<<20),
	}
	for name, z := range tests {
		t.Run(name, func(t *testing.T) {
			path := writeOffsetSample(t, "sample.bin", offsetNoise(offsetPrefixSize), z)
			ex, err := realPlugin(t).ExtractFile(path, t.TempDir(), openLimits)
			requireNotAnArchiveAtItsStart(t, ex, err)
		})
	}
}
