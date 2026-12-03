package scanner

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gabriel-vasile/mimetype"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

const (
	testDMGSHA256     = "8b1c9826cb50ca8d938f7d7b5c73a1060301c60d984d139318e1c9747a02ff64"
	testDMGMaxSize    = 1 << 20
	testDMGMime       = "application/x-apple-diskimage"
	testUDIFTrailerSz = 512
)

// realDMG is testdata/test.dmg.gz, unzipped and checked against the sha256 of
// testdata/README.md.
func realDMG(t testing.TB) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "test.dmg.gz"))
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
	var out bytes.Buffer
	if _, err = io.Copy(&out, io.LimitReader(zr, testDMGMaxSize)); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(out.Bytes())
	if got := hex.EncodeToString(sum[:]); got != testDMGSHA256 {
		t.Fatalf("test.dmg sha256 = %s, want %s", got, testDMGSHA256)
	}
	return out.Bytes()
}

func udifTrailer(magic string, version, headerSize uint32, order binary.ByteOrder) []byte {
	b := make([]byte, testUDIFTrailerSz)
	copy(b, magic)
	order.PutUint32(b[4:], version)
	order.PutUint32(b[8:], headerSize)
	return b
}

func validUDIFTrailer() []byte {
	return udifTrailer("koly", 4, 512, binary.BigEndian)
}

func padded(prefix []byte, size int) []byte {
	b := make([]byte, size)
	copy(b, prefix)
	return b
}

var (
	zipMagic  = []byte("PK\x03\x04\x14\x00\x00\x00\x00\x00")
	gzipMagic = []byte{0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3}
	sevenZip  = []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4}
	elfMagic  = append([]byte("\x7fELF\x02\x01\x01"), make([]byte, 9)...)
)

func peMagic() []byte {
	b := make([]byte, 0x100)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], 0x80)
	copy(b[0x80:], "PE\x00\x00")
	return b
}

func withTrailer(content []byte, minSize int) []byte {
	if len(content) < minSize-testUDIFTrailerSz {
		content = padded(content, minSize-testUDIFTrailerSz)
	}
	return append(append([]byte{}, content...), validUDIFTrailer()...)
}

type readCall struct {
	off int64
	n   int
}

type spyReaderAt struct {
	mu    sync.Mutex
	r     io.ReaderAt
	calls []readCall
}

func (s *spyReaderAt) ReadAt(p []byte, off int64) (int, error) {
	s.mu.Lock()
	s.calls = append(s.calls, readCall{off, len(p)})
	s.mu.Unlock()
	return s.r.ReadAt(p, off)
}

type failingReaderAt struct {
	data []byte
	n    int
	err  error
}

func (f failingReaderAt) ReadAt(p []byte, _ int64) (int, error) {
	return copy(p, f.data[:min(f.n, len(f.data))]), f.err
}

func writeFile(t *testing.T, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func openForTest(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := f.Close(); e != nil {
			t.Error(e)
		}
	})
	return f
}

// typeOfBytes runs detectType on a file with these bytes, by its descriptor
// (the deposited file) or by its path (nothing verified).
func typeOfBytes(t *testing.T, c *Connector, content []byte, byDescriptor bool) (*mimetype.MIME, error) {
	t.Helper()
	path := writeFile(t, content)
	if byDescriptor {
		return c.detectType(fileToAnalyze{location: path, size: int64(len(content)), input: &inputFD{f: openForTest(t, path)}})
	}
	return c.detectType(fileToAnalyze{location: path, size: int64(len(content))})
}

func TestIsUDIFTrailer(t *testing.T) {
	dmg := realDMG(t)
	tests := []struct {
		name string
		in   []byte
		want bool
	}{
		{"koly, version 4, header size 512", validUDIFTrailer(), true},
		{"the trailer of the real test.dmg", dmg[len(dmg)-testUDIFTrailerSz:], true},
		{"version 3", udifTrailer("koly", 3, 512, binary.BigEndian), false},
		{"version 5", udifTrailer("koly", 5, 512, binary.BigEndian), false},
		{"version 0", udifTrailer("koly", 0, 512, binary.BigEndian), false},
		{"version 0xffffffff", udifTrailer("koly", 0xffffffff, 512, binary.BigEndian), false},
		{"header size 511", udifTrailer("koly", 4, 511, binary.BigEndian), false},
		{"header size 513", udifTrailer("koly", 4, 513, binary.BigEndian), false},
		{"header size 0", udifTrailer("koly", 4, 0, binary.BigEndian), false},
		{"header size 0xffffffff", udifTrailer("koly", 4, 0xffffffff, binary.BigEndian), false},
		{"upper case magic", udifTrailer("KOLY", 4, 512, binary.BigEndian), false},
		{"little endian", udifTrailer("koly", 4, 512, binary.LittleEndian), false},
		{"magic at offset 1", append([]byte{0}, validUDIFTrailer()[:testUDIFTrailerSz-1]...), false},
		{"magic only", padded([]byte("koly"), testUDIFTrailerSz), false},
		{"zeros", make([]byte, testUDIFTrailerSz), false},
		{"511 bytes", validUDIFTrailer()[:testUDIFTrailerSz-1], false},
		{"empty", []byte{}, false},
		{"nil", nil, false},
		{"4 bytes", []byte("koly"), false},
		{"12 bytes of a valid header", validUDIFTrailer()[:12], false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isUDIFTrailer(tt.in); got != tt.want {
				t.Errorf("isUDIFTrailer() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestContentType_theDMGTypeIsRegistered(t *testing.T) {
	m := mimetype.Lookup(testDMGMime)
	if m == nil {
		t.Fatalf("mimetype.Lookup(%q) = nil, want the registered type", testDMGMime)
	}
	if mimeAppleDiskImage != testDMGMime || m.String() != testDMGMime {
		t.Errorf("mimeAppleDiskImage = %q, Lookup = %q, want %q", mimeAppleDiskImage, m.String(), testDMGMime)
	}
	if !m.Is(testDMGMime) || m.Extension() != ".dmg" {
		t.Errorf("extension = %q, want .dmg", m.Extension())
	}
	if got := mimetype.Detect(append(padded([]byte("a"), 2000), validUDIFTrailer()...)); got.String() == testDMGMime {
		t.Error("mimetype detects a DMG by itself: the trailer is refineType's, not a head signature")
	}
}

func TestDetectType_theRealDMGIsADMG(t *testing.T) {
	dmg := realDMG(t)
	if base := mimetype.Detect(dmg); base.String() == testDMGMime || base.String() == mimeOctetStream {
		t.Fatalf("mimetype types test.dmg %q: the case no longer proves the refinement", base)
	}
	c := policyConnector(t, Unanalyzable{}, 100, cleanSubmitter())
	for _, br := range []struct {
		name         string
		byDescriptor bool
	}{{"descriptor", true}, {"path", false}} {
		t.Run(br.name, func(t *testing.T) {
			m, err := typeOfBytes(t, c, dmg, br.byDescriptor)
			if err != nil || m == nil || m.String() != testDMGMime {
				t.Fatalf("detectType() = %v, %v, want %s", m, err, testDMGMime)
			}
			if !c.isKnownArchiveType(m.String()) {
				t.Error("a DMG is not a known archive type: it would not be sent to the extractor")
			}
		})
	}
}

func TestRefineType_shortContents(t *testing.T) {
	c := policyConnector(t, Unanalyzable{}, 100, cleanSubmitter())
	zlibDetected := mimetype.Detect(zlibHead(t))
	for _, size := range []int{0, 1, 4, 100, 511} {
		data := padded([]byte("koly"), size)
		copy(data[max(0, size-testUDIFTrailerSz):], validUDIFTrailer())
		spy := &spyReaderAt{r: bytes.NewReader(data)}
		got, err := refineType(zlibDetected, spy, int64(size))
		if err != nil || got == nil || got.String() != zlibDetected.String() {
			t.Errorf("size %d: refineType() = %v, %v, want the detected type unchanged", size, got, err)
		}
		if len(spy.calls) != 0 {
			t.Errorf("size %d: %d read(s), want none under %d bytes", size, len(spy.calls), testUDIFTrailerSz)
		}
	}
	t.Run("nothing detected on an empty content", func(t *testing.T) {
		got, err := refineType(nil, bytes.NewReader(nil), 0)
		if err != nil || got != nil {
			t.Errorf("refineType(nil, empty) = %v, %v, want nil, nil", got, err)
		}
	})
	t.Run("exactly 512 bytes, the trailer alone, is a DMG", func(t *testing.T) {
		for _, byDescriptor := range []bool{true, false} {
			m, err := typeOfBytes(t, c, validUDIFTrailer(), byDescriptor)
			if err != nil || m == nil || m.String() != testDMGMime {
				t.Errorf("descriptor=%t: detectType() = %v, %v, want %s", byDescriptor, m, err, testDMGMime)
			}
		}
	})
}

var (
	machoMagic = append([]byte{0xcf, 0xfa, 0xed, 0xfe, 0x07, 0, 0, 1}, make([]byte, 8)...)
	pngMagic   = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	opaque     = []byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8}
)

func zlibHead(t testing.TB) []byte {
	t.Helper()
	return realDMG(t)[:3072]
}

func TestDMGCandidate(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want bool
	}{
		{"octet-stream", opaque, true},
		{"zlib", zlibHead(t), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := dmgCandidate(mimetype.Detect(tt.in)); got != tt.want {
				t.Errorf("dmgCandidate(%s) = %t, want %t", mimetype.Detect(tt.in), got, tt.want)
			}
		})
	}
	if dmgCandidate(nil) {
		t.Error("dmgCandidate(nil) = true")
	}
}

func TestRefineType_aTypeThatIsNotACandidateIsKeptAndNeverRead(t *testing.T) {
	c := policyConnector(t, Unanalyzable{}, 100, cleanSubmitter())
	dmg := realDMG(t)
	text := []byte(strings.Repeat("hello\n", 600))
	kept := map[string][]byte{
		"zip": withTrailer(zipMagic, 4096), "gzip": withTrailer(gzipMagic, 4096), "7z": withTrailer(sevenZip, 4096),
		"bzip2 (UDBZ)": withTrailer([]byte("BZh91AY&SY"), 4096),
		"PE":           withTrailer(peMagic(), 4096), "ELF": withTrailer(elfMagic, 4096),
		"Mach-O": withTrailer(machoMagic, 4096), "png": withTrailer(pngMagic, 4096), "text": withTrailer(text, 4096),
		"ELF and a complete DMG":    append(padded(elfMagic, 8192), dmg...),
		"PE and a complete DMG":     append(padded(peMagic(), 8192), dmg...),
		"Mach-O and a complete DMG": append(padded(machoMagic, 8192), dmg...),
		"text and a complete DMG":   append(append([]byte{}, text...), dmg...),
	}
	for name, content := range kept {
		t.Run(name, func(t *testing.T) {
			detected := mimetype.Detect(content)
			if dmgCandidate(detected) {
				t.Fatalf("%s is typed %q, a candidate: the case proves nothing", name, detected)
			}
			spy := &spyReaderAt{r: bytes.NewReader(content)}
			got, err := refineType(detected, spy, int64(len(content)))
			if err != nil || got == nil || got.String() != detected.String() {
				t.Errorf("refineType() = %v, %v, want %s unchanged", got, err, detected)
			}
			if len(spy.calls) != 0 {
				t.Errorf("%d read(s) %v, want none for a type that is not a candidate", len(spy.calls), spy.calls)
			}
			for _, byDescriptor := range []bool{true, false} {
				m, err := typeOfBytes(t, c, content, byDescriptor)
				if err != nil || m == nil || m.String() != detected.String() {
					t.Errorf("descriptor=%t: detectType() = %v, %v, want %s: a trailer never retypes it", byDescriptor, m, err, detected)
				}
			}
		})
	}
}

func TestRefineType_aCandidateIsReadOnceAtTheEnd(t *testing.T) {
	c := policyConnector(t, Unanalyzable{}, 100, cleanSubmitter())
	for name, head := range map[string][]byte{"octet-stream": opaque, "zlib": zlibHead(t)} {
		t.Run(name, func(t *testing.T) {
			content := withTrailer(head, 4096)
			detected := mimetype.Detect(content)
			if !dmgCandidate(detected) {
				t.Fatalf("content typed %q, not a candidate", detected)
			}
			spy := &spyReaderAt{r: bytes.NewReader(content)}
			got, err := refineType(detected, spy, int64(len(content)))
			if err != nil || got == nil || got.String() != testDMGMime {
				t.Fatalf("refineType() = %v, %v, want %s", got, err, testDMGMime)
			}
			if len(spy.calls) != 1 || spy.calls[0].off != int64(len(content)-testUDIFTrailerSz) || spy.calls[0].n > testUDIFTrailerSz {
				t.Errorf("reads = %v, want one read of the last %d bytes", spy.calls, testUDIFTrailerSz)
			}
			for _, byDescriptor := range []bool{true, false} {
				m, err := typeOfBytes(t, c, content, byDescriptor)
				if err != nil || m == nil || m.String() != testDMGMime {
					t.Errorf("descriptor=%t: detectType() = %v, %v, want %s", byDescriptor, m, err, testDMGMime)
				}
			}
		})
	}
}

func TestDetectType_aCandidateWithoutATrailerKeepsItsType(t *testing.T) {
	c := policyConnector(t, Unanalyzable{}, 100, cleanSubmitter())
	for name, head := range map[string][]byte{"octet-stream": opaque, "zlib": zlibHead(t)} {
		t.Run(name, func(t *testing.T) {
			plain := padded(head, 4096)
			want := mimetype.Detect(plain).String()
			for _, byDescriptor := range []bool{true, false} {
				m, err := typeOfBytes(t, c, plain, byDescriptor)
				if err != nil || m == nil || m.String() != want {
					t.Errorf("descriptor=%t: detectType() = %v, %v, want %s unchanged", byDescriptor, m, err, want)
				}
			}
		})
	}
}

func TestDetectType_anEmptyFileHasTheSameTypeWhateverTheBranch(t *testing.T) {
	c := policyConnector(t, Unanalyzable{}, 100, cleanSubmitter())
	byDescriptor, errDescriptor := typeOfBytes(t, c, nil, true)
	byPath, errPath := typeOfBytes(t, c, nil, false)
	if (errDescriptor != nil) != (errPath != nil) || (byDescriptor == nil) != (byPath == nil) || (byPath != nil && byPath.String() != byDescriptor.String()) {
		t.Errorf("descriptor: %v, %v; path: %v, %v; want the same answer", byDescriptor, errDescriptor, byPath, errPath)
	}
}

func TestDetectType_aTrailerThatIsNotOneLeavesTheTypeAlone(t *testing.T) {
	c := policyConnector(t, Unanalyzable{}, 100, cleanSubmitter())
	for name, trailer := range map[string][]byte{
		"version 3":     udifTrailer("koly", 3, 512, binary.BigEndian),
		"version 5":     udifTrailer("koly", 5, 512, binary.BigEndian),
		"header 511":    udifTrailer("koly", 4, 511, binary.BigEndian),
		"header 513":    udifTrailer("koly", 4, 513, binary.BigEndian),
		"little endian": udifTrailer("koly", 4, 512, binary.LittleEndian),
		"upper case":    udifTrailer("KOLY", 4, 512, binary.BigEndian),
	} {
		t.Run(name, func(t *testing.T) {
			content := append(padded(opaque, 2048), trailer...)
			want := mimetype.Detect(content).String()
			m, err := typeOfBytes(t, c, content, true)
			if err != nil || m == nil || m.String() != want || m.String() == testDMGMime {
				t.Errorf("detectType() = %v, %v, want %s", m, err, want)
			}
		})
	}
}

func TestRefineType_aReadErrorIsATypeError(t *testing.T) {
	c := policyConnector(t, Unanalyzable{}, 100, cleanSubmitter())
	boom := errors.New("input/output error")
	elf := mimetype.Detect(opaque)
	t.Run("nothing and an error", func(t *testing.T) {
		got, err := refineType(elf, failingReaderAt{err: boom}, 4096)
		if !errors.Is(err, boom) {
			t.Errorf("refineType() = %v, %v, want the read error", got, err)
		}
	})
	t.Run("a whole trailer and an error is never typed from what was read", func(t *testing.T) {
		got, err := refineType(elf, failingReaderAt{data: validUDIFTrailer(), n: testUDIFTrailerSz, err: boom}, 4096)
		if !errors.Is(err, boom) {
			t.Errorf("refineType() = %v, %v, want the read error", got, err)
		}
	})
	t.Run("a short read is no DMG and no panic", func(t *testing.T) {
		got, err := refineType(elf, failingReaderAt{data: validUDIFTrailer(), n: 100, err: io.EOF}, 4096)
		if err == nil {
			t.Errorf("refineType() = %v, nil, want an error: the trailer could not be read whole", got)
		}
	})
	t.Run("a short read without an error is no DMG either", func(t *testing.T) {
		got, err := refineType(elf, failingReaderAt{data: validUDIFTrailer(), n: 100}, 4096)
		if err == nil {
			t.Errorf("refineType() = %v, nil, want an error: the trailer could not be read whole", got)
		}
	})
	t.Run("a file shorter than its announced size", func(t *testing.T) {
		path := writeFile(t, padded(opaque, 600))
		m, err := c.detectType(fileToAnalyze{location: path, size: 100_000, input: &inputFD{f: openForTest(t, path)}})
		if err == nil {
			t.Errorf("detectType() = %v, nil, want an error: the file ends before its announced trailer", m)
		}
		if m, err = detectFileType(path, 100_000); err == nil {
			t.Errorf("detectFileType() = %v, nil, want an error", m)
		}
	})
	t.Run("detectType reports it, whatever the branch", func(t *testing.T) {
		path := writeFile(t, withTrailer(opaque, 4096))
		f, err := os.Open(filepath.Clean(path))
		if err != nil {
			t.Fatal(err)
		}
		prev := readProbe
		t.Cleanup(func() { readProbe = prev })
		readProbe = func(r io.ReaderAt, p []byte) (int, error) {
			n, err := prev(r, p)
			if e := f.Close(); e != nil {
				t.Error(e)
			}
			return n, err
		}
		m, err := c.detectType(fileToAnalyze{location: path, size: 4096, input: &inputFD{f: f}})
		if err == nil {
			t.Errorf("detectType() = %v, nil, want an error: the trailer could not be read", m)
		}
	})
}

func TestDetectType_aPathThatCannotBeOpenedIsATypeError(t *testing.T) {
	c := policyConnector(t, Unanalyzable{}, 100, cleanSubmitter())
	m, err := c.detectType(fileToAnalyze{location: filepath.Join(t.TempDir(), "missing"), size: 4096})
	if err == nil {
		t.Errorf("detectType() = %v, nil, want an error", m)
	}
}

func TestExtract_aDMGMemberOfAZipIsTypedAndSentToTheExtractor(t *testing.T) {
	dmg := realDMG(t)
	var mu sync.Mutex
	var seen []string
	extract := func(path, outputDir string, _ plugins.ExtractLimits) (plugins.Extraction, error) {
		mu.Lock()
		seen = append(seen, filepath.Base(path))
		mu.Unlock()
		if filepath.Base(path) == "evil.zip" {
			member := filepath.Join(outputDir, "disk.dmg")
			if err := os.WriteFile(member, dmg, 0o600); err != nil {
				return plugins.Extraction{}, err
			}
			return plugins.Extraction{Files: []string{member}, Size: uint64(len(dmg))}, nil
		}
		return plugins.Extraction{}, plugins.ErrUnsupportedFormat
	}
	runDMG(t, dmgSetup{files: map[string][]byte{"evil.zip": []byte(zipOf(t, 10))}, extract: extract})
	mu.Lock()
	defer mu.Unlock()
	var dmgCalls int
	for _, n := range seen {
		if n == "disk.dmg" {
			dmgCalls++
		}
	}
	if dmgCalls == 0 {
		t.Errorf("extractor called for %v, want disk.dmg among them: a DMG member is an archive", seen)
	}
}

func TestExtract_aDMGUnderTheMinimumSizeIsSentToTheExtractor(t *testing.T) {
	dmg := realDMG(t)
	for name, tt := range map[string]struct {
		content []byte
		want    bool
	}{
		"real DMG":                  {dmg, true},
		"opaque with a trailer":     {withTrailer(opaque, 2048), true},
		"ELF with a trailer":        {withTrailer(elfMagic, 2048), false},
		"plain binary of that size": {padded([]byte{1, 2, 3}, len(dmg)), false},
	} {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []string
			extract := func(path, _ string, _ plugins.ExtractLimits) (plugins.Extraction, error) {
				mu.Lock()
				seen = append(seen, filepath.Base(path))
				mu.Unlock()
				return plugins.Extraction{}, plugins.ErrUnsupportedFormat
			}
			runDMG(t, dmgSetup{files: map[string][]byte{"sample.bin": tt.content}, extract: extract, minThreshold: 1 << 30})
			mu.Lock()
			defer mu.Unlock()
			if got := len(seen) > 0; got != tt.want {
				t.Errorf("extractor called for %v, want called = %t (size %d, far under the minimum)", seen, tt.want, len(tt.content))
			}
		})
	}
}

func BenchmarkDetectType(b *testing.B) {
	c, err := NewConnector(Config{MaxFileSize: 100, WorkDir: b.TempDir()}, nil, cleanSubmitter())
	if err != nil {
		b.Fatal(err)
	}
	dmg := realDMG(b)
	cases := []struct {
		name    string
		content []byte
	}{
		{"text 4KiB", bytes.Repeat([]byte("some plain text. "), 4096/17+1)[:4096]},
		{"binary 1MiB", padded([]byte{0xde, 0xad, 0xbe, 0xef}, 1<<20)},
		{"PE 1MiB", padded(peMagic(), 1<<20)},
		{"zip 4KiB", padded(zipMagic, 4096)},
		{"dmg 25KB", dmg},
	}
	for _, bc := range cases {
		path := filepath.Join(b.TempDir(), "sample.bin")
		if err := os.WriteFile(path, bc.content, 0o600); err != nil {
			b.Fatal(err)
		}
		f, err := os.Open(filepath.Clean(path))
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() {
			if e := f.Close(); e != nil {
				b.Error(e)
			}
		})
		fta := fileToAnalyze{location: path, size: int64(len(bc.content)), input: &inputFD{f: f}}
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.detectType(fta); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

type dmgSetup struct {
	files        map[string][]byte
	extract      plugins.ExtractFile
	minThreshold int64
}

// runDMG runs the pipeline with the extraction on, the files deposited, and the
// given extractor, until the connector is closed.
func runDMG(t *testing.T, s dmgSetup) {
	t.Helper()
	root := t.TempDir()
	in := filepath.Join(root, "in")
	if err := os.MkdirAll(in, 0o750); err != nil {
		t.Fatal(err)
	}
	prev := ExtractFile
	t.Cleanup(func() { ExtractFile = prev })
	ExtractFile = s.extract
	c, err := NewConnector(Config{
		MaxFileSize: testDMGMaxSize, WorkDir: t.TempDir(), Extract: true,
		ExtractMinThreshold: s.minThreshold, Workers: 2, ExtractWorkers: 1, RecursiveExtractMaxDepth: 3,
		MoveFrom: in, MoveTo: filepath.Join(root, "out"), MoveMode: MoveModeCopy,
		Actions: Actions{Move: true},
	}, nil, archiveCleanSubmitter())
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Start(); err != nil {
		t.Fatal(err)
	}
	for name, content := range s.files {
		p := filepath.Join(in, name)
		if err = os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if err = c.ScanFile(t.Context(), p); err != nil {
			t.Errorf("ScanFile(%s) error = %v", name, err)
		}
	}
	c.Close(t.Context())
}

func TestExtract_anExecutableWithATrailerAboveTheLimitIsTooBigNotAnExtractError(t *testing.T) {
	policy := Unanalyzable{ExtractError: PolicyAsFile, Encrypted: PolicyPass, TooBig: PolicyError}
	var calls atomic.Int32
	extract := func(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
		calls.Add(1)
		return plugins.Extraction{}, plugins.ErrUnsupportedFormat
	}
	for name, tt := range map[string]struct {
		content    []byte
		wantTooBig bool
	}{
		"PE":     {withTrailer(peMagic(), accMax+1), true},
		"ELF":    {withTrailer(elfMagic, accMax+1), true},
		"Mach-O": {withTrailer(machoMagic, accMax+1), true},
		"text":   {withTrailer([]byte(strings.Repeat("hello\n", 600)), accMax+1), true},
	} {
		t.Run(name, func(t *testing.T) {
			calls.Store(0)
			r := runAcc(t, accSetup{policy: policy, files: map[string]string{"sample.bin": string(tt.content)}, extract: extract})
			if got := calls.Load(); got != 0 {
				t.Errorf("extractor called %d time(s), want none: an executable with a trailer is never an archive", got)
			}
			got := r.one(t, "sample.bin")
			if !got.src.TooBig || !errors.Is(got.result.Error, errFileTooBig) {
				t.Errorf("TooBig = %t, error = %v, want too big: not an extract error delivered as a file", got.src.TooBig, got.result.Error)
			}
			if r.exists(r.out, "sample.bin") {
				t.Error("the file was delivered without analysis")
			}
		})
	}
	t.Run("an opaque content with a trailer is a DMG sent to the extractor", func(t *testing.T) {
		calls.Store(0)
		runAcc(t, accSetup{policy: policy, files: map[string]string{"sample.bin": string(withTrailer(opaque, accMax+1))}, extract: extract})
		if calls.Load() == 0 {
			t.Error("extractor never called for a DMG")
		}
	})
}
