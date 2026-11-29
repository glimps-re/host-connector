package scanner

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/gabriel-vasile/mimetype"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

func xxh32Short(b []byte) uint32 {
	const (
		p1 uint32 = 2654435761
		p2 uint32 = 2246822519
		p3 uint32 = 3266489917
		p4 uint32 = 668265263
		p5 uint32 = 374761393
	)
	h := p5 + uint32(len(b)&0xF)
	for ; len(b) >= 4; b = b[4:] {
		h += binary.LittleEndian.Uint32(b) * p3
		h = bits.RotateLeft32(h, 17) * p4
	}
	for _, v := range b {
		h += uint32(v) * p5
		h = bits.RotateLeft32(h, 11) * p1
	}
	h ^= h >> 15
	h *= p2
	h ^= h >> 13
	h *= p3
	h ^= h >> 16
	return h
}

// tarLZ4Polyglot builds an LZ4 file whose first 512 bytes are a valid tar header
// (checksum at bytes 148..155 inside the first stored block), so that mimetype
// types it application/x-tar, and returns it with the content it decodes to.
func tarLZ4Polyglot(t *testing.T) (file, content []byte) {
	t.Helper()
	first := bytes.Repeat([]byte("MZ-payload-"), 100)
	second := bytes.Repeat([]byte("second block "), 50)
	file = []byte{0x04, 0x22, 0x4D, 0x18, 0x60, 0x40}
	file = append(file, byte(xxh32Short(file[4:6])>>8&0xff))
	for _, block := range [][]byte{first, second} {
		file = binary.LittleEndian.AppendUint32(file, uint32(len(block)&0xffff)|0x80000000)
		file = append(file, block...)
	}
	file = append(file, 0, 0, 0, 0)
	header := file[:512]
	for i := 148; i < 156; i++ {
		header[i] = ' '
	}
	sum := 0
	for _, c := range header {
		sum += int(c)
	}
	copy(header[148:156], fmt.Sprintf("%06o\x00 ", sum))
	if got := mimetype.Detect(file).String(); got != "application/x-tar" {
		t.Fatalf("fixture is typed %s by mimetype, want application/x-tar: the polyglot no longer exercises the case", got)
	}
	// The checksum field is part of the first block: it is in the decoded content.
	const firstBlockAt = 7 + 4
	content = append(bytes.Clone(file[firstBlockAt:firstBlockAt+len(first)]), second...)
	return file, content
}

func TestLZ4Polyglot_tarHeaderStillTypedAsLZ4(t *testing.T) {
	file, _ := tarLZ4Polyglot(t)
	path := filepath.Join(t.TempDir(), "poly.lz4")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := detectFileType(path, int64(len(file)))
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.String() != mimeLZ4 {
		t.Fatalf("type = %v, want %s", got, mimeLZ4)
	}
}

func TestLZ4Polyglot_isExtractedByTheCoreNeverGivenToAnExtractor(t *testing.T) {
	file, content := tarLZ4Polyglot(t)
	extractorModes(t, pluginRefusing, func(t *testing.T, wrap func(*atomic.Int32) plugins.ExtractFile) {
		var calls atomic.Int32
		r, _ := scanDeposit(t, "poly.lz4", file, wrap(&calls), func(c *Config) { c.ExtractMinThreshold = 1 })
		if got := r.sent.get(); len(got) != 1 || got[0] != sha256Hex(content) {
			t.Fatalf("submitted %v, want the decoded content %s (both blocks)", got, sha256Hex(content))
		}
	})
}

// A panic of the built-in extractor on hostile bytes is damage of the file, with
// the encryption possible, never a crash of the connector.
func TestRunXtractr_aPanicIsAnArchiveAnomaly(t *testing.T) {
	_, _, err := runXtractr(nil)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || !errors.Is(err, plugins.ErrEncryptionPossible) || !errors.Is(err, errXtractrPanic) {
		t.Fatalf("runXtractr(nil) error = %v, want errXtractrPanic (an archive anomaly, encryption possible)", err)
	}
}
