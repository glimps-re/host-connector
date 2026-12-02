//go:build linux && (e2e || e2e_plugins)

package plugins

import (
	"archive/zip"
	"bytes"
	"hash/crc32"
	"strings"
	"testing"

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
