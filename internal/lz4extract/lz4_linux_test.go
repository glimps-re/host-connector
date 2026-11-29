//go:build linux

package lz4extract

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/internal/extractrule"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

func freeBytes(t *testing.T, dir string) uint64 {
	t.Helper()
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		t.Fatal(err)
	}
	blockSize, err := strconv.ParseUint(strconv.FormatInt(st.Bsize, 10), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return st.Bavail * blockSize
}

func TestExtractLZ4Bomb(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a 3.1 GB stream of zeros")
	}
	const total = 3_100_000_000
	dir := t.TempDir()
	archive := filepath.Join(dir, "bomb.lz4")
	packed := buildBomb(t, archive, total)
	if total/packed <= extractrule.ZipBombRatio {
		t.Fatalf("the sample is not a bomb: ratio %d", total/packed)
	}
	// Above the bomb threshold, so that the budget does not stop it first.
	big := plugins.ExtractLimits{MaxFileSize: 1 << 40, MaxFiles: 10, MaxTotalSize: 1 << 40}

	t.Run("check only", func(t *testing.T) {
		limits := big
		limits.CheckOnly = true
		got, err := Extract(context.Background(), archive, t.TempDir(), limits)
		assertBomb(t, got, err)
	})
	t.Run("extraction", func(t *testing.T) {
		outputDir := filepath.Join(dir, "out")
		if err := os.Mkdir(outputDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if freeBytes(t, outputDir) < 4<<30 {
			t.Skip("needs 4 GB of free disk for the bytes written before the bomb is seen")
		}
		got, err := Extract(context.Background(), archive, outputDir, big)
		assertBomb(t, got, err)
		if left := outputEntries(t, outputDir); len(left) != 0 {
			t.Fatalf("partial member left: %v", left)
		}
	})
	t.Run("budget below the threshold stops first", func(t *testing.T) {
		limits := big
		limits.MaxTotalSize = 1 << 30
		got, err := Extract(context.Background(), archive, t.TempDir(), plugins.ExtractLimits{MaxFiles: 10, MaxTotalSize: limits.MaxTotalSize, CheckOnly: true})
		if err != nil || got.SkippedCount != 1 || got.Skipped[0].Reason != datamodel.NotAnalyzedExtractLimit {
			t.Fatalf("%+v, %v; want extract-limit without error", got, err)
		}
	})
}

func TestExtractLZ4MemberIsPrivate(t *testing.T) {
	archive, outputDir := writeArchive(t, "test.lz4", readTestdata(t, "test.lz4"))
	got, err := Extract(context.Background(), archive, outputDir, lz4TestLimits)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(got.Files[0])
	if err != nil || fi.Mode() != 0o600 {
		t.Fatalf("member mode = %v, %v; want 0600", fi, err)
	}
}

// lockingReaderAt makes the output folder read-only on its first read, which
// is after the member is created, and then fails like a host would.
type lockingReaderAt struct {
	dir string
	err error
}

func (l lockingReaderAt) ReadAt([]byte, int64) (int, error) {
	if err := syscall.Chmod(l.dir, 0o500); err != nil {
		return 0, err
	}
	return 0, l.err
}

func TestExtractLZ4PartialMemberNotRemovableIsPlain(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can always remove the file")
	}
	data := lz4Frame(t, []byte("hello"))
	_, outputDir := writeArchive(t, "x.lz4", data)
	t.Cleanup(func() {
		if err := syscall.Chmod(outputDir, 0o700); err != nil {
			t.Error(err)
		}
	})
	src := &extractrule.HostSource{Ctx: t.Context(), R: lockingReaderAt{dir: outputDir, err: os.ErrPermission}}
	got, err := writeMember(t.Context(), src, int64(len(data)), "/in/x.lz4", outputDir, "x", lz4TestLimits)
	if err == nil || !strings.Contains(err.Error(), "cannot remove the partial LZ4 member") || errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Fatalf("%+v, %v; want a plain 'cannot remove' error", got, err)
	}
	if len(got.Files) != 0 || got.SkippedCount != 0 {
		t.Fatalf("extraction = %+v, want nothing listed", got)
	}
}

func TestExtractFifoIsAPlainErrorWithoutBlocking(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "pipe.lz4")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("no fifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := Extract(t.Context(), fifo, t.TempDir(), lz4TestLimits)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || errors.Is(err, plugins.ErrArchiveAnomaly) {
			t.Fatalf("error = %v, want a plain error", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Extract blocks on a fifo")
	}
}
