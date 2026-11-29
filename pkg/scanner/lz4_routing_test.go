package scanner

import (
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

// An LZ4 file is not a known archive type for the size rule: at or below the
// default extract_min_size (8 000 bytes) it is analysed whole, above it the core
// extracts it. The extractor never sees it.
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
			file, content := lz4OfSize(t, tc.size)
			wantSHA := sha256Hex(file)
			if tc.wantExtract {
				wantSHA = sha256Hex(content)
			}
			extractorModes(t, pluginRefusing, func(t *testing.T, wrap func(*atomic.Int32) plugins.ExtractFile) {
				var calls atomic.Int32
				r, _ := scanDeposit(t, "sample.lz4", file, wrap(&calls), func(c *Config) {
					c.ExtractMinThreshold = 0
					c.MaxFileSize = 1 << 20
					c.RecursiveExtractMaxDepth = 2
				})
				if got := r.sent.get(); len(got) != 1 || got[0] != wantSHA {
					t.Fatalf("%d bytes: submitted %v, want once %s (extracted: %v)", tc.size, got, wantSHA, tc.wantExtract)
				}
			})
		})
	}
}
