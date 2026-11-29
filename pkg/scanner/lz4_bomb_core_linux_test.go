//go:build linux

package scanner

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/pierrec/lz4/v4"

	"github.com/glimps-re/host-connector/internal/extractrule"
	"github.com/glimps-re/host-connector/pkg/datamodel"
)

// writeLZ4Bomb writes at path a valid LZ4 file of zeros that decompress to total
// bytes, streamed: nothing close to total is held in memory.
func writeLZ4Bomb(t *testing.T, path string, total int64) int64 {
	t.Helper()
	out, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	w := lz4.NewWriter(out)
	if err = w.Apply(lz4.BlockSizeOption(lz4.Block4Mb), lz4.ConcurrencyOption(-1)); err != nil {
		t.Fatal(err)
	}
	zeros := make([]byte, 4<<20)
	for written := int64(0); written < total; {
		n := min(int64(len(zeros)), total-written)
		if _, err = w.Write(zeros[:n]); err != nil {
			t.Fatal(err)
		}
		written += n
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	size, err := out.Seek(0, io.SeekCurrent)
	if err != nil {
		t.Fatal(err)
	}
	if err = out.Close(); err != nil {
		t.Fatal(err)
	}
	return size
}

// The LZ4 bomb goes through the real path of the core, as the 7z bomb does in
// extract_bomb_test.go: a definitive anomaly, one attempt, no encryption.
func TestLZ4Core_bombIsADefinitiveAnomalyWithoutEncryption(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("decompresses a 3.1 GB stream of zeros")
	}
	const total = extractrule.ZipBombThreshold + 100_000_000
	// The bytes written before the bomb is seen go to the work dir: a disk, not a tmpfs.
	disk, err := filepath.Abs(filepath.Join("..", "..", "tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(disk, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", disk)
	if free := freeBytes(t, disk); free < 8<<30 {
		t.Skipf("needs 8 GB of free disk in %s, has %d", disk, free)
	}
	bomb := filepath.Join(t.TempDir(), "bomb.lz4")
	packed := writeLZ4Bomb(t, bomb, total)
	if total/packed <= extractrule.ZipBombRatio {
		t.Fatalf("the sample is not a bomb: ratio %d", total/packed)
	}
	content, err := os.ReadFile(filepath.Clean(bomb))
	if err != nil {
		t.Fatal(err)
	}
	huge := func(c *Config) {
		c.MaxFileSize = 1 << 30
		c.RecursiveExtractMaxSize = 1 << 40
	}
	t.Run("default policy: definitive, left in INPUT", func(t *testing.T) {
		var calls atomic.Int32
		r, path := scanDeposit(t, "bomb.lz4", content, noLZ4(t, &calls, pluginRefusing), huge)
		reports := r.reportList()
		if len(reports) != 1 || reports[0].Error != errExtractAnomaly.Error() {
			t.Fatalf("reports = %+v, want one with the error %q", reports, errExtractAnomaly)
		}
		if got := r.sent.get(); len(got) != 0 {
			t.Errorf("submitted %v: a bomb is not a plain file", got)
		}
		r.assertLeftInPlace(t, path)
	})
	t.Run("as_file with encrypted pass: extract-error, not encrypted", func(t *testing.T) {
		var calls atomic.Int32
		r, _ := scanDeposit(t, "bomb.lz4", content, noLZ4(t, &calls, pluginRefusing), huge, func(c *Config) {
			c.Unanalyzable = Unanalyzable{Encrypted: PolicyPass, ExtractError: PolicyAsFile}
		})
		reports := r.reportList()
		if len(reports) != 1 || reports[0].NotAnalyzedReason != datamodel.NotAnalyzedExtractError || reports[0].Error != "" {
			t.Fatalf("reports = %+v, want one marked extract-error without error", reports)
		}
	})
}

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
