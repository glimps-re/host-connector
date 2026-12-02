//go:build linux && (e2e || e2e_plugins)

package plugins

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

// forgedSizeGzip is a gzip of 1 KiB whose ISIZE announces 3.75 GiB.
func forgedSizeGzip(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(strings.Repeat("not that big ", 80))); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	binary.LittleEndian.PutUint32(raw[len(raw)-4:], 0xF0000000)
	return raw
}

// With too_big and encrypted both at pass, a gzip whose header announces more
// than the budget left was delivered unanalyzed. Its size is now measured: a
// forged one is damaged and stays in INPUT, alone or inside a zip.
func TestE2E_aGzipWithAForgedSizeIsNeverDeliveredUnanalyzed(t *testing.T) {
	t.Parallel()
	forged := forgedSizeGzip(t)
	outer := archive(t, "outer.zip", zipOf,
		harness.File{Path: "ok.txt", Content: []byte(strings.Repeat("a plain member beside a forged gzip ", 10))},
		harness.File{Path: "forged.gz", Content: forged},
	)
	damaged := harness.Outcome{In: harness.Input, Error: errDamagedText}
	t.Run("alone and in a zip, budget 1GB", func(t *testing.T) {
		harness.Run(t, harness.Scenario{
			Plugins: map[string]map[string]any{"extract": nil},
			Config: map[string]any{
				"recursive_extract_max_size": "1GB",
				"unanalyzable_policy":        map[string]any{"too_big": "pass", "encrypted": "pass"},
			},
			Files: []harness.File{{Path: "forged.gz", Content: forged}, outer},
			Want:  map[string]harness.Outcome{"forged.gz": damaged, "outer.zip": damaged},
		})
	})
}

// A gzip really over the budget is still left out by the limits, now after its
// real size was measured, and follows too_big.
func TestE2E_aGzipReallyOverTheBudgetStillFollowsTooBig(t *testing.T) {
	t.Parallel()
	t.Run("24 MiB of zeros, budget 4MiB", func(t *testing.T) {
		harness.Run(t, harness.Scenario{
			Plugins: map[string]map[string]any{"extract": nil},
			Config: map[string]any{
				"recursive_extract_max_size": "4MiB",
				"unanalyzable_policy":        map[string]any{"too_big": "pass", "encrypted": "pass"},
			},
			Files: []harness.File{{Path: "zeros.gz", Content: bombGzip(t, 24<<20)}},
			Want: map[string]harness.Outcome{"zeros.gz": {
				In:                 harness.Output,
				NotAnalyzedMembers: &harness.MemberList{Reason: datamodel.NotAnalyzedExtractLimit, Count: 1},
			}},
		})
	})
}
