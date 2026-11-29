package scanner

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/glimps-re/go-gdetect/pkg/gdetect"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

// An LZ4 file stays octet-stream for the core: it reaches the extractor only
// above the default extract_min_size (8 000 bytes), below it is analysed whole.
func TestLZ4RoutingAroundDefaultExtractMinSize(t *testing.T) {
	for _, tc := range []struct {
		size        int
		wantExtract bool
	}{
		{7999, false},
		{8000, false},
		{8001, true},
	} {
		t.Run(strconv.Itoa(tc.size), func(t *testing.T) {
			data := make([]byte, tc.size)
			copy(data, []byte{0x04, 0x22, 0x4D, 0x18})
			for i := 4; i < len(data); i++ {
				data[i] = byte(i * 31 >> 3)
			}
			path := filepath.Join(t.TempDir(), "sample.lz4")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}

			var extracted, analysed atomic.Int32
			var mu sync.Mutex
			prev := ExtractFile
			t.Cleanup(func() { ExtractFile = prev })
			ExtractFile = func(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
				mu.Lock()
				defer mu.Unlock()
				extracted.Add(1)
				return plugins.Extraction{}, plugins.ErrUnsupportedFormat
			}
			submitter := archiveCleanSubmitter()
			wait := submitter.WaitForFileMock
			submitter.WaitForFileMock = func(ctx context.Context, p string, o gdetect.WaitForOptions) (gdetect.Result, error) {
				analysed.Add(1)
				return wait(ctx, p, o)
			}
			reader := submitter.WaitForReaderMock
			submitter.WaitForReaderMock = func(ctx context.Context, r io.Reader, o gdetect.WaitForOptions) (gdetect.Result, error) {
				analysed.Add(1)
				return reader(ctx, r, o)
			}
			c, err := NewConnector(Config{Extract: true, MaxFileSize: 1 << 20, WorkDir: t.TempDir(), RecursiveExtractMaxDepth: 2}, nil, submitter)
			if err != nil {
				t.Fatal(err)
			}
			if err = c.Start(); err != nil {
				t.Fatal(err)
			}
			if err = c.ScanFile(t.Context(), path); err != nil {
				t.Fatal(err)
			}
			c.Close(t.Context())

			if got := extracted.Load() > 0; got != tc.wantExtract {
				t.Fatalf("%d bytes: extractor called = %v, want %v", tc.size, got, tc.wantExtract)
			}
			if analysed.Load() != 1 {
				t.Fatalf("%d bytes: analysed %d times, want 1", tc.size, analysed.Load())
			}
		})
	}
}
