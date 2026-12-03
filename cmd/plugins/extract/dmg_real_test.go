//go:build linux

package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	byteorder "encoding/binary"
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
	testDMGSHA256  = "8b1c9826cb50ca8d938f7d7b5c73a1060301c60d984d139318e1c9747a02ff64"
	testDMGMaxSize = 1 << 20
)

// realDMGFile unzips pkg/scanner/testdata/test.dmg.gz (sha256 in its README) into
// a file of a temporary directory.
func realDMGFile(t *testing.T) string {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "..", "pkg", "scanner", "testdata", "test.dmg.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if e := f.Close(); e != nil {
			t.Error(e)
		}
	}()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var dmg bytes.Buffer
	if _, err = io.Copy(&dmg, io.LimitReader(zr, testDMGMaxSize)); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(dmg.Bytes())
	if got := hex.EncodeToString(sum[:]); got != testDMGSHA256 {
		t.Fatalf("test.dmg sha256 = %s, want %s", got, testDMGSHA256)
	}
	path := filepath.Join(t.TempDir(), "sample.bin")
	if err = os.WriteFile(path, dmg.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// minimalELF is a valid 64-bit ELF with a .text section, which 7-Zip lists as
// an archive of its sections.
func minimalELF() []byte {
	const (
		ehSize  = 64
		shSize  = 64
		textOff = ehSize
		textLen = 4
		strOff  = textOff + textLen
		strLen  = 19
		shOff   = 88
	)
	b := make([]byte, shOff+3*shSize)
	copy(b, "\x7fELF\x02\x01\x01")
	le := byteorder.LittleEndian
	le.PutUint16(b[16:], 2)
	le.PutUint16(b[18:], 0x3e)
	le.PutUint32(b[20:], 1)
	le.PutUint64(b[40:], shOff)
	le.PutUint16(b[52:], ehSize)
	le.PutUint16(b[58:], shSize)
	le.PutUint16(b[60:], 3)
	le.PutUint16(b[62:], 2)
	copy(b[textOff:], "\x90\x90\x90\x90")
	copy(b[strOff:], "\x00.text\x00.shstrtab\x00")
	sh := func(i int, name, typ uint32, off, size uint64) {
		o := shOff + i*shSize
		le.PutUint32(b[o:], name)
		le.PutUint32(b[o+4:], typ)
		le.PutUint64(b[o+24:], off)
		le.PutUint64(b[o+32:], size)
		le.PutUint64(b[o+48:], 1)
	}
	sh(1, 1, 1, textOff, textLen)
	sh(2, 7, 3, strOff, strLen)
	return b
}

func TestRealSevenZip_aDMGIsExtracted(t *testing.T) {
	out := t.TempDir()
	ex, err := realPlugin(t).ExtractFile(realDMGFile(t), out, openLimits)
	if err != nil {
		t.Fatalf("ExtractFile() error = %v", err)
	}
	if !slices.Contains(baseNames(ex.Files), "test") {
		t.Fatalf("Files = %v, want the member test", baseNames(ex.Files))
	}
	got, err := os.ReadFile(filepath.Clean(filepath.Join(out, "sample", "test")))
	if err != nil || len(got) != 9000 {
		t.Errorf("sample/test = %d bytes (err %v), want 9000", len(got), err)
	}
}

func TestRealSevenZip_anExecutableWithAKolyTrailerAloneIsNoArchive(t *testing.T) {
	trailer := make([]byte, 512)
	copy(trailer, "koly")
	byteorder.BigEndian.PutUint32(trailer[4:], 4)
	byteorder.BigEndian.PutUint32(trailer[8:], 512)
	path := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(path, append(minimalELF(), trailer...), 0o600); err != nil {
		t.Fatal(err)
	}
	ex, err := realPlugin(t).ExtractFile(path, t.TempDir(), openLimits)
	if err == nil {
		t.Errorf("ExtractFile() = %+v, nil: a koly trailer alone is no archive", ex)
	}
	if err != nil && !errors.Is(err, plugins.ErrArchiveAnomaly) && !errors.Is(err, plugins.ErrUnsupportedFormat) {
		t.Errorf("ExtractFile() error = %v, want an anomaly or an unsupported format", err)
	}
	for _, f := range baseNames(ex.Files) {
		if f == ".text" || f == ".shstrtab" {
			t.Errorf("Files = %v: the sections of the ELF were extracted as members", baseNames(ex.Files))
		}
	}
}
