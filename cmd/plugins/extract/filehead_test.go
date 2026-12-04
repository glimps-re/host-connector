//go:build linux

package main

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

func TestFileHead(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, content []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tests := []struct {
		name, path, want string
		wantErr          bool
	}{
		{name: "longer file", path: write("long", []byte("0123456789")), want: "01234567"},
		{name: "exact length", path: write("exact", []byte("01234567")), want: "01234567"},
		{name: "shorter file", path: write("short", []byte("012")), want: "012"},
		{name: "empty file", path: write("empty", nil), want: ""},
		{name: "missing file", path: filepath.Join(dir, "absent"), wantErr: true},
		{name: "a folder", path: dir, wantErr: true},
		{name: "unreadable file", path: unreadableFile(t), wantErr: true},
		{name: "FIFO with a writer", path: heldFIFO(t), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.path == "" {
				t.Skip("permissions are not enforced for this account")
			}
			got, err := headWithin(t, tt.path)
			if (err != nil) != tt.wantErr || string(got) != tt.want {
				t.Errorf("fileHead() = %q, %v, want %q, error %t", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

// refusingSevenZip is a 7z that says of every file that it is no archive.
func refusingSevenZip(t *testing.T) *sevenZipExtract {
	t.Helper()
	return fakeSevenZip(t, `for a; do last=$a; done; echo "ERROR: $last : Cannot open the file as archive" >&2; exit 2`)
}

// unreadableFile is an SZDD signature in a file of mode 0, or "" when the
// account reads it anyway (root).
func unreadableFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "unreadable")
	if err := os.WriteFile(p, szddSignature, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(filepath.Clean(p)); err == nil {
		if e := f.Close(); e != nil {
			t.Fatal(e)
		}
		return ""
	}
	return p
}

// A file that 7z refuses and whose head can no longer be read (made unreadable
// or removed by the depositor after the refusal) is a failure of the host, never
// a file that is no archive.
func TestListRun_anUnreadableHeadAfterARefusalIsNotNoArchive(t *testing.T) {
	sze := refusingSevenZip(t)
	paths := map[string]string{
		"missing":    filepath.Join(t.TempDir(), "absent.ex_"),
		"a folder":   t.TempDir(),
		"unreadable": unreadableFile(t),
		"FIFO":       heldFIFO(t),
	}
	for name, path := range paths {
		t.Run(name, func(t *testing.T) {
			if path == "" {
				t.Skip("permissions are not enforced for this account")
			}
			sink := &listSink{}
			err := sze.listRun(t.Context(), "", []string{"-spd", "--", "l", path}, path, sink)
			if err == nil || errors.Is(err, ErrUnsupportedFormat) || errors.Is(err, plugins.ErrArchiveAnomaly) {
				t.Errorf("listRun() error = %v, want a plain failure to read the file", err)
			}
			if c := classifyFailure(err); errors.Is(c, plugins.ErrUnsupportedFormat) || errors.Is(c, plugins.ErrArchiveAnomaly) {
				t.Errorf("classifyFailure() = %v, want the failure left as is", c)
			}
		})
	}
}

// The control: the same refusal of a readable file without signature is no archive.
func TestListRun_aRefusedReadableFileWithoutSignatureIsNoArchive(t *testing.T) {
	sze := refusingSevenZip(t)
	path := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(path, []byte("text"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := sze.listRun(t.Context(), "", []string{"-spd", "--", "l", path}, path, &listSink{})
	if !errors.Is(err, ErrUnsupportedFormat) {
		t.Errorf("listRun() error = %v, want ErrUnsupportedFormat", err)
	}
}

// heldFIFO is a FIFO kept open for writing until the end of the test, so that a
// blocking read of it would never end.
func heldFIFO(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenFile(filepath.Clean(p), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	w, err := os.OpenFile(filepath.Clean(p), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, f := range []*os.File{w, r} {
			if e := f.Close(); e != nil {
				t.Error(e)
			}
		}
	})
	return p
}

// headWithin is fileHead of path, failing the test if it does not return quickly.
func headWithin(t *testing.T, path string) ([]byte, error) {
	t.Helper()
	type result struct {
		head []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		head, err := fileHead(path, 8, slog.New(slog.DiscardHandler))
		done <- result{head, err}
	}()
	select {
	case r := <-done:
		return r.head, r.err
	case <-time.After(5 * time.Second):
		t.Fatalf("fileHead(%s) hangs", path)
		return nil, nil
	}
}
