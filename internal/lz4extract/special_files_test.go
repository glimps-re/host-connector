package lz4extract

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

// A path that is not a regular file is a failure of the host, retried, never damage of an LZ4.
func TestExtractNotARegularFileIsAPlainError(t *testing.T) {
	limits := plugins.ExtractLimits{MaxFileSize: 1 << 20, MaxFiles: 10, MaxTotalSize: 1 << 20}
	for name, modes := range map[string]plugins.ExtractLimits{
		"extract":    limits,
		"check only": {MaxFileSize: 1 << 20, MaxFiles: 10, MaxTotalSize: 1 << 20, CheckOnly: true},
		"names only": {MaxFileSize: 1 << 20, MaxFiles: 10, MaxTotalSize: 1 << 20, NamesOnly: true},
	} {
		t.Run("directory/"+name, func(t *testing.T) {
			assertPlainError(t, t.TempDir(), t.TempDir(), modes)
		})
	}
	t.Run("missing", func(t *testing.T) {
		assertPlainError(t, filepath.Join(t.TempDir(), "gone.lz4"), t.TempDir(), limits)
	})
	t.Run("directory named like an LZ4 file", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "x.lz4")
		if err := os.Mkdir(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		assertPlainError(t, dir, t.TempDir(), limits)
	})
}

func assertPlainError(t *testing.T, archive, outputDir string, limits plugins.ExtractLimits) {
	t.Helper()
	got, err := Extract(t.Context(), archive, outputDir, limits)
	if err == nil {
		t.Fatalf("Extract() = %+v, nil; want an error", got)
	}
	if errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, plugins.ErrEncryptionPossible) || errors.Is(err, plugins.ErrUnsupportedFormat) {
		t.Fatalf("error = %v, want a plain error (not an anomaly, not an unsupported format)", err)
	}
	if len(got.Files) != 0 || got.SkippedCount != 0 {
		t.Fatalf("extraction = %+v, want nothing", got)
	}
	if entries, readErr := os.ReadDir(outputDir); readErr != nil || len(entries) != 0 {
		t.Fatalf("output holds %v (err %v), want it empty", entries, readErr)
	}
}
