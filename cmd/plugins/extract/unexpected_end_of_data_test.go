//go:build linux

package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

// 7-Zip says "Unexpected end of data" for a compressed stream cut short (gzip, xz,
// bzip2): damage, matched on the whole label only, as the other labels of damage.
func TestHandleSevenZipError_unexpectedEndOfData(t *testing.T) {
	sevenZipErr := errors.New("exit status 2")
	tests := []struct {
		name        string
		stderr      string
		recoverable bool
	}{
		{name: "the label and a member", stderr: "ERROR: Unexpected end of data : d.txt\n", recoverable: true},
		{name: "the label alone", stderr: "ERROR: Unexpected end of data\n", recoverable: true},
		{name: "a member named with a forged line, printed with an underscore", stderr: "ERROR: Unexpected end of data : m_ERROR: Wrong password : z\n", recoverable: true},
		{name: "another case", stderr: "ERROR: unexpected end of data : d.txt\n"},
		{name: "a longer label", stderr: "ERROR: Unexpected end of datas : d.txt\n"},
		{name: "a label that only starts like it", stderr: "ERROR: Unexpected end of data. : d.txt\n"},
		{name: "no separator", stderr: "ERROR: Unexpected end of data d.txt\n"},
		{name: "after a name", stderr: "ERROR: d.txt : Unexpected end of data\n"},
		{name: "a line without the error prefix", stderr: "Unexpected end of data\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := handleSevenZipError(sevenZipErr, tt.stderr, slog.New(slog.DiscardHandler))
			if err == nil {
				t.Fatal("handleSevenZipError() = nil, want an error")
			}
			if got := errors.Is(err, errSevenZipRecoverable); got != tt.recoverable {
				t.Errorf("recoverable = %v, want %v (err %v)", got, tt.recoverable, err)
			}
			if errors.Is(err, ErrInvalidPassword) {
				t.Errorf("err = %v: no line refuses a password", err)
			}
		})
	}
}

func cutGzip(t *testing.T, name string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Name = name
	data := make([]byte, 100000)
	for i := range data {
		data[i] = byte(i*7 + i/13)
	}
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()[:buf.Len()/2]
}

func cutWith7z(t *testing.T, plugin *SevenZipExtractPlugin, format string) []byte {
	t.Helper()
	archive := filepath.Join(t.TempDir(), "a."+format)
	if out, err := runCmd(t.Context(), plugin.sze.sevenZipPath, "a", "-t"+format, archive, randomFile(t, "data.bin", 200000)); err != nil {
		t.Fatalf("cannot build the archive: %v\n%s", err, out)
	}
	b := mustReadFile(t, archive)
	return b[:len(b)/2]
}

// A gzip, an xz or a bzip2 cut short is listed by 7-Zip, then found damaged while it
// is extracted: an anomaly (extract_error), never a plain file nor a failure retried.
// bombLimits let the extraction run: 7-Zip lists a cut gzip with the size of the
// trailer it reads in the middle of the stream, a few GB here.
func TestExtractFile_aCompressedStreamCutShortIsDamaged(t *testing.T) {
	plugin := realPlugin(t)
	tests := map[string][]byte{
		"cut.gz":  cutGzip(t, "d.txt"),
		"cut.xz":  cutWith7z(t, plugin, "xz"),
		"cut.bz2": cutWith7z(t, plugin, "bzip2"),
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
			ex, err := plugin.ExtractFile(path, t.TempDir(), bombLimits)
			if !errors.Is(err, plugins.ErrArchiveAnomaly) {
				t.Fatalf("ExtractFile() = %+v, %v, want an archive anomaly", ex, err)
			}
			if errors.Is(err, plugins.ErrUnsupportedFormat) {
				t.Errorf("error = %v: the stream was opened, it is not unopenable", err)
			}
		})
	}
}

// The member name of a gzip is the depositor's: 7-Zip 25.01 prints its newline as
// "_" on the line of the label, which is what lets the label be believed without
// sealing the output.
func TestSevenZip_aNewlineOfAGzipNameIsPrintedAsAnUnderscoreAfterUnexpectedEndOfData(t *testing.T) {
	plugin := realPlugin(t)
	path := filepath.Join(t.TempDir(), "n.gz")
	if err := os.WriteFile(path, cutGzip(t, "m\n"+forgedLine), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runCmdIn(t.Context(), t.TempDir(), plugin.sze.sevenZipPath, "x", "-y", path)
	if err == nil {
		t.Fatalf("7-Zip extracted a cut gzip without an error, output:\n%s", out)
	}
	if !strings.Contains(out, "ERROR: Unexpected end of data : m_"+forgedLine) {
		t.Fatalf("7-Zip does not print the label with the newline as an underscore, output:\n%s", out)
	}
	for line := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(line, forgedLine) {
			t.Errorf("the forged line is on a line of its own: %q", line)
		}
	}
	_, err = plugin.ExtractFile(path, t.TempDir(), bombLimits)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, plugins.ErrEncrypted) {
		t.Errorf("ExtractFile() error = %v, want an anomaly and no refused password", err)
	}
}
