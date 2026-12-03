//go:build linux && (e2e || e2e_plugins)

package plugins

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

// forgedMemberZip is a zip of one stored member of about 1 KiB whose directory
// declares size bytes.
func forgedMemberZip(t *testing.T, size uint64) []byte {
	t.Helper()
	data := []byte(strings.Repeat("not that big ", 80))
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateRaw(&zip.FileHeader{
		Name:               "forged.bin",
		Method:             zip.Store,
		CRC32:              crc32.ChecksumIEEE(data),
		CompressedSize64:   uint64(len(data)),
		UncompressedSize64: size,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A member that declares 8 GiB for 1 KiB, over the default budget of 5GB, is a
// bomb at the listing: damaged, it stays in INPUT, never delivered, even with
// too_big and encrypted at pass (E-7).
func TestE2E_aMemberForgingAHugeSizeIsNeverDelivered(t *testing.T) {
	t.Parallel()
	damaged := harness.Outcome{In: harness.Input, Error: errDamagedText}
	forged := forgedMemberZip(t, 8<<30)
	for _, tt := range []struct {
		name   string
		config map[string]any
	}{
		{name: "defaults", config: nil},
		{name: "too_big and encrypted pass", config: map[string]any{"unanalyzable_policy": map[string]any{"too_big": "pass", "encrypted": "pass"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			harness.Run(t, harness.Scenario{
				Plugins: map[string]map[string]any{"extract": nil},
				Config:  tt.config,
				Files:   []harness.File{{Path: "forged.zip", Content: forged}},
				Want:    map[string]harness.Outcome{"forged.zip": damaged},
			})
		})
	}
}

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

// bombJudgmentBound bounds the time to judge a bomb.
const bombJudgmentBound = 30 * time.Second

// A ZIP that forges a bomb is refused, under the default limits, within a
// bounded time and without being written out: 40 members of 90 MB, each declared
// with no packed byte, stay under the per-member and total limits but cannot be
// real.
func TestE2E_aForgedZipOfEmptyPackedMembersIsABomb(t *testing.T) {
	tests := []struct {
		name     string
		members  int
		declared uint32
	}{
		{name: "40 members declaring 90 MB each", members: 40, declared: 90_000_000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gm := gmalware.New(t)
			in := harness.Start(t, gm, harness.Options{Plugins: map[string]map[string]any{"extract": nil}})
			work := watchSize(t, in)
			entries := make([]rawEntry, 0, tt.members)
			for i := range tt.members {
				entries = append(entries, rawEntry{name: fmt.Sprintf("zeros%02d.bin", i), declared: tt.declared})
			}
			archive := rawZip{entries: entries}.bytes()
			start := time.Now()
			path := in.Drop(t, "bomb.zip", archive)
			// The report says the archive is in error; that it is a bomb is only
			// logged, which TestExtract_zipBombIsAnAnomalyNotAnError covers.
			in.WaitFor(t, "the report of the archive in error", func() bool {
				return slices.ContainsFunc(harness.ReadReports(in)[gmalware.SHA256Hex(archive)], func(e datamodel.Report) bool { return e.Error != "" })
			})
			if judged := time.Since(start); judged > bombJudgmentBound {
				t.Errorf("the bomb was judged in %s, want at most %s", judged, bombJudgmentBound)
			}
			if n := gm.Submitted.Load(); n != 0 {
				t.Errorf("%d submission(s) of the bomb, want none", n)
			}
			in.StaysInInput(t, path, archive, 0)
			assertNoBigWrite(t, work)
		})
	}
}
