package scanner

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/gabriel-vasile/mimetype"
	"golift.io/xtractr"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

type unknownFormatSample struct {
	ext  string
	size int
	sha  string
}

var unknownFormatSamples = []unknownFormatSample{
	{"xar", 9477, "d658ed262d98a51967f3dc4c5fed5c15f5a665dba40a23f2ea475fdf44aa3740"},
	{"cab", 9073, "17fcd0df41309ad92694aef72992fa147c0f31e9aa91ef1c1a3d175bfde085d5"},
	{"chm", 19664, "c328186f34eaf566878da29974a57e86da054e116401fb734fa9162f351734f2"},
	{"ova", 143360, "69d8c7272ed52bae59ebf33e309b6dd1efafc9ae58c162207832badb88aa6458"},
}

func unpackUnknownFormat(t *testing.T, sm unknownFormatSample) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "test."+sm.ext+".gz"))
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
	if _, err = io.Copy(&out, io.LimitReader(zr, int64(sm.size)+1)); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(out.Bytes())
	if got := hex.EncodeToString(sum[:]); out.Len() != sm.size || got != sm.sha {
		t.Fatalf("test.%s: %d bytes, sha256 %s, want %d bytes, %s", sm.ext, out.Len(), got, sm.size, sm.sha)
	}
	return out.Bytes()
}

// The built-in extractor, used without the extract plugin, knows neither of these
// formats: they are the files it cannot open.
func TestUnopenedArchive_withoutThePluginTheBuiltInExtractorRefusesTheseFormats(t *testing.T) {
	for _, sm := range unknownFormatSamples {
		t.Run(sm.ext, func(t *testing.T) {
			content := unpackUnknownFormat(t, sm)
			path := filepath.Join(t.TempDir(), "sample."+sm.ext)
			if err := os.WriteFile(path, content, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := ExtractFile(path, t.TempDir(), plugins.ExtractLimits{MaxFileSize: 1 << 30, MaxFiles: 100, MaxTotalSize: 1 << 30})
			if !errors.Is(err, plugins.ErrUnsupportedFormat) {
				t.Errorf("ExtractFile() error = %v, want ErrUnsupportedFormat: the format is not known by the built-in extractor", err)
			}
		})
	}
}

var testRPM = unknownFormatSample{"rpm", 8259, "06c4b29127673dc83292455be72810718b4851858367d6e9caa9de709bb0be30"}

// The package holds one link and no regular file: the built-in extractor opens
// it, lists the link as not analyzed and returns no member.
func TestUnopenedArchive_withoutThePluginTheRealRPMIsExtractedAndItsLinkListed(t *testing.T) {
	content := unpackUnknownFormat(t, testRPM)
	path := filepath.Join(t.TempDir(), "sample.rpm")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	ex, err := extractSettled(path, out, plugins.ExtractLimits{MaxFileSize: 1 << 30, MaxFiles: 100, MaxTotalSize: 1 << 30})
	if err != nil {
		t.Fatalf("ExtractFile() error = %v, want the rpm extracted", err)
	}
	if len(ex.Files) != 0 || ex.LinksCount != 1 || len(ex.Links) != 1 ||
		ex.Links[0].FileName != "usr/lib/libmousepad.so" || ex.Links[0].Reason != datamodel.NotAnalyzedSymlink {
		t.Errorf("extraction = %+v, want no file and the link usr/lib/libmousepad.so as %s", ex, datamodel.NotAnalyzedSymlink)
	}
}

func scanWithBuiltIn(t *testing.T, name string, content []byte, limit int64, policy Unanalyzable) (*anomalyRun, string) {
	t.Helper()
	builtIn := ExtractFile
	return scanSized(t, name, content, limit, policy, func(src, out string, l plugins.ExtractLimits) (plugins.Extraction, error) {
		return builtIn(src, out, l)
	})
}

func TestUnopenedArchive_withoutThePluginTheseFormatsAreAnalyzedWholeUnderTheLimit(t *testing.T) {
	for _, sm := range unknownFormatSamples {
		for _, delta := range []int64{0, 1 << 20} {
			t.Run(sm.ext, func(t *testing.T) {
				content := unpackUnknownFormat(t, sm)
				name := "sample." + sm.ext
				run, _ := scanWithBuiltIn(t, name, content, int64(len(content))+delta, Unanalyzable{})
				assertAnalyzedWhole(t, run, name)
			})
		}
	}
}

func TestUnopenedArchive_withoutThePluginTheseFormatsAboveTheLimitAreAnExtractError(t *testing.T) {
	for _, sm := range unknownFormatSamples {
		t.Run(sm.ext, func(t *testing.T) {
			content := unpackUnknownFormat(t, sm)
			name := "sample." + sm.ext
			typed := mimetype.Detect(content).String()
			run, deposited := scanWithBuiltIn(t, name, content, int64(len(content))-1, Unanalyzable{})
			reports := run.reportList()
			if len(reports) != 1 {
				t.Fatalf("reports = %+v, want one", reports)
			}
			if r := reports[0]; r.NotAnalyzedReason == datamodel.NotAnalyzedTooBig {
				t.Errorf("report = %+v, want extract_error and not too_big (typed %s)", r, typed)
			}
			if reports[0].Error != errExtractAnomaly.Error() {
				t.Errorf("report error = %q, want %q (typed %s)", reports[0].Error, errExtractAnomaly.Error(), typed)
			}
			if run.submitted.Load() != 0 {
				t.Errorf("submissions = %d, want none", run.submitted.Load())
			}
			run.assertLeftInPlace(t, deposited)
		})
	}
}

func TestIsEnvironmentError(t *testing.T) {
	const (
		archive   = "/in/a.rpm"
		outputDir = "/out"
	)
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"no space left", fmt.Errorf("write: %w", syscall.ENOSPC), true},
		{"quota exceeded", fmt.Errorf("write: %w", syscall.EDQUOT), true},
		{"i/o error", fmt.Errorf("read: %w", syscall.EIO), true},
		{"read-only file system", fmt.Errorf("create: %w", syscall.EROFS), true},
		{"too many open files", fmt.Errorf("open: %w", syscall.EMFILE), true},
		{"too many open files, system", fmt.Errorf("open: %w", syscall.ENFILE), true},
		{"out of memory", fmt.Errorf("alloc: %w", syscall.ENOMEM), true},
		{"ESTALE", fmt.Errorf("read: %w", syscall.ESTALE), true},
		{"ETIMEDOUT", fmt.Errorf("read: %w", syscall.ETIMEDOUT), true},
		{"EAGAIN", fmt.Errorf("read: %w", syscall.EAGAIN), true},
		{"EBUSY", fmt.Errorf("create: %w", syscall.EBUSY), true},
		{"ETXTBSY", fmt.Errorf("create: %w", syscall.ETXTBSY), true},
		{"ENOLCK", fmt.Errorf("lock: %w", syscall.ENOLCK), true},
		{"EINTR", fmt.Errorf("read: %w", syscall.EINTR), true},
		{"ENOTCONN", fmt.Errorf("read: %w", syscall.ENOTCONN), true},
		{"ENOBUFS", fmt.Errorf("read: %w", syscall.ENOBUFS), true},
		{"ENXIO", fmt.Errorf("read: %w", syscall.ENXIO), true},
		{"ENODEV", fmt.Errorf("read: %w", syscall.ENODEV), true},
		{"EACCES on a member under the output folder is the archive's doing", &fs.PathError{Op: "open", Path: "/out/x", Err: syscall.EACCES}, false},
		{"ErrPermission on a member deep under the output folder", &fs.PathError{Op: "open", Path: "/out/a/b/x", Err: fs.ErrPermission}, false},
		{"EACCES wrapped on a member under the output folder", fmt.Errorf("extract: %w", &fs.PathError{Op: "open", Path: "/out/x", Err: syscall.EACCES}), false},
		{"permission denied that names no path", fmt.Errorf("create: %w", fs.ErrPermission), true},
		{"EACCES on a link created under the output folder", &os.LinkError{Op: "symlink", Old: "a", New: "/out/b", Err: syscall.EACCES}, false},
		{"EACCES on a link created outside the output folder", &os.LinkError{Op: "symlink", Old: "a", New: "/elsewhere/b", Err: syscall.EACCES}, true},
		{"EACCES on the archive", &fs.PathError{Op: "open", Path: archive, Err: syscall.EACCES}, true},
		{"EACCES on the output folder itself", &fs.PathError{Op: "mkdir", Path: outputDir, Err: syscall.EACCES}, true},
		{"EACCES on a sibling that only shares the prefix of the output folder", &fs.PathError{Op: "open", Path: "/out2/x", Err: syscall.EACCES}, true},
		{"cancelled", fmt.Errorf("extract: %w", context.Canceled), true},
		{"deadline", fmt.Errorf("extract: %w", context.DeadlineExceeded), true},
		{"the archive itself is gone", &fs.PathError{Op: "open", Path: archive, Err: syscall.ENOENT}, true},
		{"the archive itself, wrapped", fmt.Errorf("extraction failed: %w", &fs.PathError{Op: "read", Path: archive, Err: io.ErrUnexpectedEOF}), true},
		{"a member path that does not exist", &fs.PathError{Op: "symlink", Path: "/out/usr/lib/x", Err: syscall.ENOENT}, false},
		{"a member that exists", &fs.PathError{Op: "symlink", Path: "/out/x", Err: syscall.EEXIST}, false},
		{"a link error", &os.LinkError{Op: "symlink", Old: "a", New: "/out/b", Err: syscall.ENOENT}, false},
		{"a path outside the output folder", fmt.Errorf("a.txt: %w: ../x (from: ../x)", xtractr.ErrInvalidPath), false},
		{"an rpm that cannot be read", fmt.Errorf("extraction failed: rpm: reading the header: %w", io.ErrUnexpectedEOF), false},
		{"truncated content", io.ErrUnexpectedEOF, false},
		{"invalid header", errors.New("zip: not a valid zip file"), false},
		{"nil", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isEnvironmentError(tt.err, archive, outputDir); got != tt.want {
				t.Errorf("isEnvironmentError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestDefaultExtractor_aContentFailureIsUnsupportedAndAHostFailureIsNot(t *testing.T) {
	limits := plugins.ExtractLimits{MaxFileSize: 1 << 30, MaxFiles: 100, MaxTotalSize: 1 << 30}
	t.Run("a cut zip", func(t *testing.T) {
		full, _ := createArchive(t, []string{"some content that makes the archive longer than a few bytes"})
		raw, err := os.ReadFile(filepath.Clean(full))
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if e := root.Close(); e != nil {
				t.Error(e)
			}
		}()
		if err = root.WriteFile("cut.zip", raw[:len(raw)/2], 0o600); err != nil {
			t.Fatal(err)
		}
		cut := filepath.Join(dir, "cut.zip")
		if _, err = ExtractFile(cut, t.TempDir(), limits); !errors.Is(err, plugins.ErrUnsupportedFormat) {
			t.Errorf("ExtractFile() error = %v, want ErrUnsupportedFormat", err)
		}
	})
	t.Run("an archive that is gone", func(t *testing.T) {
		gone := filepath.Join(t.TempDir(), "gone.zip")
		_, err := ExtractFile(gone, t.TempDir(), limits)
		if err == nil || errors.Is(err, plugins.ErrUnsupportedFormat) {
			t.Errorf("ExtractFile() error = %v, want a failure that is not ErrUnsupportedFormat", err)
		}
	})
	t.Run("an archive that cannot be read", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads any file")
		}
		path := filepath.Join(t.TempDir(), "locked.zip")
		if err := os.WriteFile(path, realZip(t), 0o000); err != nil {
			t.Fatal(err)
		}
		_, err := ExtractFile(path, t.TempDir(), limits)
		if err == nil || errors.Is(err, plugins.ErrUnsupportedFormat) {
			t.Errorf("ExtractFile() error = %v, want a failure that is not ErrUnsupportedFormat", err)
		}
	})
}

func twoMembersNamedA(t *testing.T, mode int64) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, body := range []string{"first", "second"} {
		if err := tw.WriteHeader(&tar.Header{Name: "a", Mode: mode, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "dup.tar")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The second member "a" cannot be written over the first, which is read-only: the
// archive causes it, a retry would fail for ever.
func TestDefaultExtractor_aReadOnlyMemberWrittenTwiceIsTheArchivesDoing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes over a read-only file")
	}
	limits := plugins.ExtractLimits{MaxFileSize: 1 << 30, MaxFiles: 100, MaxTotalSize: 1 << 30}
	_, err := extractSettled(twoMembersNamedA(t, 0o400), t.TempDir(), limits)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Errorf("ExtractFile() error = %v, want ErrArchiveAnomaly", err)
	}
}

// extractSettled runs the default extractor on archive and settles its result
// as runExtractor does.
func extractSettled(archive, out string, limits plugins.ExtractLimits) (plugins.Extraction, error) {
	ex, err := ExtractFile(archive, out, limits)
	if err == nil {
		ex, err = finishExtraction(out, limits, ex)
	}
	return ex, err
}

// maxMemberFolders is the depth rule of the extract plugin, written down
// independently of extractrule so that a change of the rule fails the tests.
const maxMemberFolders = 64
