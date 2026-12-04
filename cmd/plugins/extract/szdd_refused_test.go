//go:build linux

package main

import (
	"errors"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

// 7-Zip 26.06 opens an SZDD that announces up to 2^31 bytes and refuses one that
// announces more: both sides of that bound are damaged, never a plain file whose
// content would be analyzed compressed.
// szddLimits leave room for every SZDD below: only its verdict is tested.
var szddLimits = plugins.ExtractLimits{MaxFileSize: 4 * mib, MaxFiles: 100, MaxTotalSize: 4 * mib}

func TestRealSevenZip_aForgedSZDDIsDamagedOnBothSidesOfTheBoundOf7Zip(t *testing.T) {
	for name, size := range map[string]uint32{"2^31, opened": 1 << 31, "2^31+1, refused": 1<<31 + 1, "4 GiB-1, refused": 0xFFFFFFFF} {
		t.Run(name, func(t *testing.T) {
			plugin := realPlugin(t)
			path := writeFixture(t, "s.ex_", szddStream(size))
			ex, err := plugin.ExtractFile(path, t.TempDir(), szddLimits)
			requireNoLimitSkip(t, ex)
			requireDamaged(t, ex, err, path)
		})
	}
}

func TestRealSevenZip_aTruncatedSZDDIsDamaged(t *testing.T) {
	for name, content := range map[string][]byte{
		"magic only":        szddSignature,
		"magic and a byte":  append(append([]byte{}, szddSignature...), 'A'),
		"header, no data":   szddStream(1 << 20)[:14],
		"header and a flag": szddStream(1 << 20)[:15],
		"mode B":            szddMode(szddStream(streamPayloadLen), 'B'),
	} {
		t.Run(name, func(t *testing.T) {
			plugin := realPlugin(t)
			path := writeFixture(t, "s.ex_", content)
			ex, err := plugin.ExtractFile(path, t.TempDir(), szddLimits)
			requireDamaged(t, ex, err, path)
		})
	}
}

func TestRealSevenZip_aRefusedFileWithoutASignatureIsStillNoArchive(t *testing.T) {
	for name, content := range map[string][]byte{
		"text":                 []byte("just some text, no archive here\n"),
		"part of the SZDD sig": szddSignature[:5],
		"SZDD sig not at 0":    append([]byte("x"), szddSignature...),
	} {
		t.Run(name, func(t *testing.T) {
			plugin := realPlugin(t)
			path := writeFixture(t, "f.bin", content)
			_, err := plugin.ExtractFile(path, t.TempDir(), szddLimits)
			if !errors.Is(err, plugins.ErrUnsupportedFormat) {
				t.Errorf("ExtractFile() error = %v, want ErrUnsupportedFormat", err)
			}
		})
	}
}

// szddMode is the SZDD file s with its mode byte (the 9th) set to mode.
func szddMode(s []byte, mode byte) []byte {
	s[8] = mode
	return s
}
