//go:build linux

package scanner

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func healthyFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(filepath.Join("testdata", "healthy", name)))
	if err != nil {
		t.Fatal(err)
	}
	if name != "sample.iso.gz" {
		return data
	}
	const limit = 1 << 20
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	var unzipped bytes.Buffer
	_, copyErr := io.Copy(&unzipped, io.LimitReader(zr, limit+1))
	if err = errors.Join(copyErr, zr.Close()); err != nil {
		t.Fatal(err)
	}
	if unzipped.Len() > limit {
		t.Fatalf("%s is over %d bytes once unzipped", name, limit)
	}
	return unzipped.Bytes()
}

// Guard of D-056/D-057: a healthy sample of each format the built-in extractor
// reads must never end damaged, whatever the core now checks of what it left.
func TestDefaultExtractor_healthySamplesOfEveryFormatAreNeverDamaged(t *testing.T) {
	samples := map[string][]byte{
		"s.tar": tarOf(t, tarFile("a.txt", "first healthy member\n"), tarFile("sub/b.txt", "second healthy member\n")),
		"s.cpio": cpioNewc(cpioRegularFile("a.txt", "first healthy member\n"), cpioDirectory("sub"),
			cpioRegularFile("sub/b.txt", "second healthy member\n")),
		"s.rpm": rpmOf(t, cpioRegularFile("a.txt", "first healthy member\n"), cpioDirectory("sub"),
			cpioRegularFile("sub/b.txt", "second healthy member\n")),
		"s.zip":   realZip(t),
		"s.tgz":   healthyFixture(t, "s.tgz"),
		"s.tbz2":  healthyFixture(t, "s.tbz2"),
		"s.txz":   healthyFixture(t, "s.txz"),
		"s.tzst":  healthyFixture(t, "s.tzst"),
		"s.7z":    healthyFixture(t, "s.7z"),
		"one.gz":  healthyFixture(t, "one.gz"),
		"one.bz2": healthyFixture(t, "one.bz2"),
		"one.xz":  healthyFixture(t, "one.xz"),
		"one.zst": healthyFixture(t, "one.zst"),
		"s.iso":   healthyFixture(t, "sample.iso.gz"),
	}
	for name, data := range samples {
		t.Run(name, func(t *testing.T) {
			ex, err := extractSettled(writeArchive(t, name, data), freshOut(t), testLimits)
			switch class := errClass(err); class {
			case classOK:
				t.Logf("%s: %d member(s)", name, len(ex.Files))
			case classUnreadable:
				t.Logf("%s: not read by the built-in extractor, analyzed whole", name)
			default:
				t.Fatalf("%s: class %s (%v), a healthy sample must never be damaged", name, class, err)
			}
			run := runDefault(t, name, data, defaultExtractor())
			if run.damaged() {
				t.Errorf("%s: the pipeline ended damaged: %+v", name, run.reports)
			}
		})
	}
}
