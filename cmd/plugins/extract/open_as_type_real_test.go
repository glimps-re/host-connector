//go:build linux

package main

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

var (
	monolithicVMDK        = sample{"test.vmdk", 196608, "8ee3da99062f6d4e74d4dcaddb981fc617be1d7b86c0d009424f4f4d69ac2047"}
	streamOptimizedSample = sample{"streamOptimized.vmdk", 132096, "340cbd5a793fb4b6f5b0efff0296dfe1ceec1407d15aa23fb79c98df80e5b7ce"}
)

func realModes() map[string]plugins.ExtractLimits {
	check := openLimits
	check.CheckOnly = true
	return map[string]plugins.ExtractLimits{"extract": openLimits, "check": check, "names": namesOnly}
}

func randomFile(t *testing.T, name string, size int) string {
	t.Helper()
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRealSevenZip_randomDataNamedLikeADiskImageIsUnsupported(t *testing.T) {
	for _, name := range []string{"sample.exe", "sample.vhd", "sample.dmg", "sample.vmdk"} {
		for mode, limits := range realModes() {
			t.Run(name+"/"+mode, func(t *testing.T) {
				out := t.TempDir()
				ex, err := realPlugin(t).ExtractFile(randomFile(t, name, 20*1024), out, limits)
				if !errors.Is(err, plugins.ErrUnsupportedFormat) {
					t.Fatalf("ExtractFile() = %+v, error %v, want ErrUnsupportedFormat", ex, err)
				}
				if errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, plugins.ErrEncryptionPossible) {
					t.Errorf("error %v must not be an anomaly: nothing was opened", err)
				}
				if entries, e := os.ReadDir(out); e != nil || len(entries) != 0 {
					t.Errorf("output holds %v (err %v), want it empty", entries, e)
				}
			})
		}
	}
}

func TestRealSevenZip_aMonolithicSparseVMDKIsStillExtracted(t *testing.T) {
	path := unpack(t, monolithicVMDK)
	out := t.TempDir()
	ex, err := realPlugin(t).ExtractFile(path, out, openLimits)
	if err != nil {
		t.Fatalf("ExtractFile() error = %v", err)
	}
	for _, want := range []string{"test1", "test2", "test3"} {
		if !slices.Contains(baseNames(ex.Files), want) {
			t.Errorf("Files = %v, want the member %s", baseNames(ex.Files), want)
		}
	}
	if len(ex.Files) != 3 {
		t.Errorf("Files = %v, want 3 members", baseNames(ex.Files))
	}
}

func TestRealSevenZip_aStreamOptimizedVMDKIsRefusedAsUnsupported(t *testing.T) {
	for mode, limits := range realModes() {
		t.Run(mode, func(t *testing.T) {
			path := unpack(t, streamOptimizedSample)
			ex, err := realPlugin(t).ExtractFile(path, t.TempDir(), limits)
			if !errors.Is(err, plugins.ErrUnsupportedFormat) {
				t.Fatalf("ExtractFile() = %+v, error %v, want ErrUnsupportedFormat", ex, err)
			}
			if errors.Is(err, plugins.ErrArchiveAnomaly) {
				t.Errorf("error %v must not be an anomaly", err)
			}
		})
	}
}

func TestRealSevenZip_whatWasOpenedStaysAnAnomalyOrEncrypted(t *testing.T) {
	t.Run("data after the end of a 7z", func(t *testing.T) {
		_, err := realPlugin(t).ExtractFile(filepath.Join("testdata", "trailing.7z"), t.TempDir(), openLimits)
		if !errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, plugins.ErrUnsupportedFormat) {
			t.Errorf("error = %v, want an anomaly that is not ErrUnsupportedFormat", err)
		}
	})
	t.Run("the T88 tail of a disk image", func(t *testing.T) {
		for _, sm := range vhdPlusPayload {
			for mode, limits := range realModes() {
				if mode == "names" {
					continue
				}
				t.Run(sm.name+"/"+mode, func(t *testing.T) {
					_, err := realPlugin(t).ExtractFile(unpack(t, sm), t.TempDir(), limits)
					if err == nil || errors.Is(err, plugins.ErrUnsupportedFormat) {
						t.Errorf("error = %v, want an anomaly that is not ErrUnsupportedFormat", err)
					}
				})
			}
		}
	})
	t.Run("headers encrypted", func(t *testing.T) {
		path := headerEncrypted7z(t, realPlugin(t), map[string]string{"a.txt": "plain"})
		for mode, limits := range realModes() {
			t.Run(mode, func(t *testing.T) {
				_, err := realPlugin(t).ExtractFile(path, t.TempDir(), limits)
				if mode == "names" {
					if err == nil || errors.Is(err, plugins.ErrUnsupportedFormat) {
						t.Errorf("error = %v, want a failure that is not ErrUnsupportedFormat", err)
					}
					return
				}
				if !errors.Is(err, plugins.ErrEncrypted) {
					t.Errorf("error = %v, want ErrEncrypted", err)
				}
			})
		}
	})
}
