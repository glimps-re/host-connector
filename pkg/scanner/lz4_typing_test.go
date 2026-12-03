package scanner

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

// mimetype reads the skippable magic of LZ4 (0x184D2A50 to 0x184D2A5F) as the one
// of the zstd skippable frames: the core keeps that type and never retypes it.
const mimeZstd = "application/zstd"

func TestLZ4Typing(t *testing.T) {
	body := append([]byte{0x00, 0x01, 0x02, 0x03}, bytes.Repeat([]byte{0x00, 0xFF, 0x10}, 100)...)
	head := func(magic uint32) []byte {
		return binary.LittleEndian.AppendUint32(nil, magic)
	}
	tests := []struct {
		name    string
		content []byte
		want    string
	}{
		{"standard magic", append(head(0x184D2204), body...), mimeLZ4},
		{"standard magic, magic only", head(0x184D2204), mimeLZ4},
		{"skippable head, first magic", append(head(0x184D2A50), body...), mimeZstd},
		{"skippable head, last magic", append(head(0x184D2A5F), body...), mimeZstd},
		{"legacy head", append(head(0x184C2102), body...), mimeOctetStream},
		{"magic cut at 3 bytes", append([]byte{0x04, 0x22, 0x4D}, body[:0]...), ""},
		{"magic in the middle only", append(body, lz4Magic...), mimeOctetStream},
		{"7z stays 7z", append([]byte{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04}, body...), "application/x-7z-compressed"},
		{"gzip stays gzip", append([]byte{0x1F, 0x8B, 0x08}, body...), "application/gzip"},
		{"zip stays zip", append([]byte("PK\x03\x04"), body...), "application/zip"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "f.bin")
			if err := os.WriteFile(path, tt.content, 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := detectFileType(path, int64(len(tt.content)))
			if err != nil {
				t.Fatal(err)
			}
			if tt.want == "" {
				if got != nil && got.String() == mimeLZ4 {
					t.Fatalf("type = %s, want not LZ4", got)
				}
				return
			}
			if got == nil || got.String() != tt.want {
				t.Fatalf("type = %v, want %s", got, tt.want)
			}
		})
	}
}

func TestLZ4Typing_emptyFileHasNoType(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.lz4")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := detectFileType(path, 0)
	if err != nil || got != nil {
		t.Fatalf("detectFileType() = %v, %v; want no type, no error", got, err)
	}
}

func TestLZ4Typing_isNotAKnownArchiveType(t *testing.T) {
	c, err := NewConnector(Config{Extract: true, WorkDir: t.TempDir()}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(t.Context()) })
	if c.isKnownArchiveType(mimeLZ4) {
		t.Errorf("isKnownArchiveType(%q) = true: the size rule must stay the one of an octet-stream", mimeLZ4)
	}
	if !c.isKnownArchiveType("application/zip") {
		t.Error("isKnownArchiveType(zip) = false: control failed")
	}
}

// A skippable or legacy head takes the normal path of any file: above
// extract_min_size it goes to the extractor, which is the only one to see it.
func TestLZ4Typing_nonStandardHeadTakesTheNormalPath(t *testing.T) {
	file, _ := lz4OfSize(t, 20000)
	for name, magic := range map[string]uint32{"skippable": 0x184D2A50, "legacy": 0x184C2102} {
		t.Run(name, func(t *testing.T) {
			content := bytes.Clone(file)
			binary.LittleEndian.PutUint32(content, magic)
			var calls atomic.Int32
			r, _ := scanDeposit(t, "sample.lz4", content, func(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
				calls.Add(1)
				return plugins.Extraction{}, plugins.ErrUnsupportedFormat
			})
			if calls.Load() == 0 {
				t.Error("the extractor never saw a file that is not an LZ4 for the core")
			}
			for _, sha := range r.sent.get() {
				if sha == sha256Hex(content) {
					return
				}
			}
			t.Errorf("submitted %v, want the file analysed whole after the extractor refused it", r.sent.get())
		})
	}
}

// At the depth limit the LZ4 member is analysed whole, as it was while it was an
// octet-stream: the extraction limit of a file that is not a known archive type
// does not make it unopened.
func TestLZ4Typing_atTheDepthLimitIsAnalysedWhole(t *testing.T) {
	small, _ := lz4OfSize(t, 500)
	zipper := func(_, outputDir string, _ plugins.ExtractLimits) (plugins.Extraction, error) {
		p := filepath.Join(outputDir, "inner.lz4")
		if err := os.WriteFile(p, small, 0o600); err != nil {
			return plugins.Extraction{}, err
		}
		return plugins.Extraction{Size: uint64(len(small)), Files: []string{p}}, nil
	}
	zipBytes := realZip(t)
	var calls atomic.Int32
	r, _ := scanDeposit(t, "outer.zip", zipBytes, noLZ4(t, &calls, zipper), func(c *Config) { c.RecursiveExtractMaxDepth = 1 })
	got := r.sent.get()
	if len(got) != 1 || got[0] != sha256Hex(small) {
		t.Fatalf("submitted %v, want the LZ4 member %s analysed whole", got, sha256Hex(small))
	}
	if reports := r.reportList(); len(reports) != 1 || reports[0].Error != "" {
		t.Errorf("reports = %+v, want one without error", reports)
	}
}

// The head of an LZ4 comes before the trailer of a DMG: a file with both is typed
// LZ4, never a disk image.
func TestLZ4Typing_standardHeadBeatsAUDIFTrailer(t *testing.T) {
	content := make([]byte, 4096)
	copy(content, lz4Magic)
	trailer := content[len(content)-udifTrailerSize:]
	copy(trailer, udifMagic)
	binary.BigEndian.PutUint32(trailer[4:8], udifVersion)
	binary.BigEndian.PutUint32(trailer[8:12], udifTrailerSize)
	if !isUDIFTrailer(trailer) {
		t.Fatal("fixture: the trailer is not a UDIF one")
	}
	path := filepath.Join(t.TempDir(), "both.dmg")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := detectFileType(path, int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.String() != mimeLZ4 {
		t.Fatalf("type = %v, want %s", got, mimeLZ4)
	}
}

// Control: the same trailer without the LZ4 head is a disk image.
func TestLZ4Typing_UDIFTrailerAloneIsADiskImage(t *testing.T) {
	content := make([]byte, 4096)
	trailer := content[len(content)-udifTrailerSize:]
	copy(trailer, udifMagic)
	binary.BigEndian.PutUint32(trailer[4:8], udifVersion)
	binary.BigEndian.PutUint32(trailer[8:12], udifTrailerSize)
	path := filepath.Join(t.TempDir(), "x.dmg")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := detectFileType(path, int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.String() != mimeAppleDiskImage {
		t.Fatalf("type = %v, want %s", got, mimeAppleDiskImage)
	}
}
