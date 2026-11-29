//go:build linux

package main

import (
	"bytes"
	"context"
	byteorder "encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

// Offsets in the qemu sample (test_streamOptimized.vmdk): rGT at sector 22, GT
// at sector 27, grains at sectors 128 (LBA 0) and 130 (LBA 128), EOS at 132.
const (
	soRGTSector   = 22
	soGTSector    = 27
	soGrain0      = 128 * vmdkSector
	soGrain1      = 130 * vmdkSector
	soEOS         = 132 * vmdkSector
	soCapacity    = 2048
	soVHDFileSize = soCapacity*vmdkSector + vhdFooterSize
)

func streamOptimizedBytes(t *testing.T) []byte {
	t.Helper()
	path := unpack(t, streamOptimizedSample)
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func convert(t *testing.T, ctx context.Context, data []byte, maxWritten int64) (string, error) {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "disk.vhd")
	return dst, streamVMDKToVHD(ctx, bytes.NewReader(data), int64(len(data)), dst, maxWritten)
}

func TestStreamVMDK_theQemuSampleIsExtractedAndTheFolderRemoved(t *testing.T) {
	for mode, limits := range realModes() {
		t.Run(mode, func(t *testing.T) {
			p := realPlugin(t)
			p.sze.workDir = t.TempDir()
			out := t.TempDir()
			ex, err := p.ExtractFile(unpack(t, streamOptimizedSample), out, limits)
			switch mode {
			case "names":
				if !errors.Is(err, plugins.ErrListingUnsupported) {
					t.Errorf("ExtractFile() = %+v, error %v, want ErrListingUnsupported", ex, err)
				}
			case "check":
				if err != nil || len(ex.Skipped) != 0 || len(ex.Files) != 0 {
					t.Errorf("ExtractFile() = %+v, error %v, want a clean check", ex, err)
				}
			default:
				if err != nil {
					t.Fatalf("ExtractFile() error = %v", err)
				}
				var rel []string
				for _, f := range ex.Files {
					r, e := filepath.Rel(out, f)
					if e != nil {
						t.Fatal(e)
					}
					rel = append(rel, filepath.ToSlash(r))
				}
				slices.Sort(rel)
				if want := []string{"folder/test2", "folder/test3", "test1"}; !slices.Equal(rel, want) {
					t.Errorf("Files = %v, want %v", rel, want)
				}
				if len(ex.Skipped) != 0 {
					t.Errorf("Skipped = %v, want none", ex.Skipped)
				}
			}
			if entries, e := os.ReadDir(p.sze.workDir); e != nil || len(entries) != 0 {
				t.Errorf("work dir holds %v (err %v), want it empty", entries, e)
			}
		})
	}
}

func TestStreamVMDK_aDamagedFileIsAnAnomalyWithEncryptionPossible(t *testing.T) {
	data := streamOptimizedBytes(t)
	data[soEOS+vmdkSector+7] = 1
	path := filepath.Join(t.TempDir(), "damaged.vmdk")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	p := realPlugin(t)
	p.sze.workDir = t.TempDir()
	out := t.TempDir()
	ex, err := p.ExtractFile(path, out, openLimits)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || !errors.Is(err, plugins.ErrEncryptionPossible) {
		t.Errorf("error = %v, want an anomaly with ErrEncryptionPossible", err)
	}
	if want := []datamodel.NotAnalyzedFile{{FileName: "damaged.vmdk", Reason: datamodel.NotAnalyzedExtractError}}; !slices.Equal(ex.Skipped, want) || ex.SkippedCount != 1 {
		t.Errorf("Skipped = %v (%d), want %v", ex.Skipped, ex.SkippedCount, want)
	}
	for _, dir := range []string{out, p.sze.workDir} {
		if entries, e := os.ReadDir(dir); e != nil || len(entries) != 0 {
			t.Errorf("%s holds %v (err %v), want it empty", dir, entries, e)
		}
	}
}

func TestStreamVMDK_overTheBudgetIsAnExtractLimitWithoutError(t *testing.T) {
	path := unpack(t, streamOptimizedSample)
	p := realPlugin(t)
	p.sze.workDir = t.TempDir()
	limits := openLimits
	limits.MaxTotalSize = 1000
	ex, err := p.ExtractFile(path, t.TempDir(), limits)
	if err != nil {
		t.Fatalf("ExtractFile() error = %v, want none", err)
	}
	if want := []datamodel.NotAnalyzedFile{{FileName: filepath.Base(path), Reason: datamodel.NotAnalyzedExtractLimit}}; !slices.Equal(ex.Skipped, want) || ex.SkippedCount != 1 {
		t.Errorf("Skipped = %v (%d), want %v", ex.Skipped, ex.SkippedCount, want)
	}
	if entries, e := os.ReadDir(p.sze.workDir); e != nil || len(entries) != 0 {
		t.Errorf("work dir holds %v (err %v), want it empty", entries, e)
	}
}

func TestStreamVMDKToVHD_writesASparseFixedVHD(t *testing.T) {
	data := streamOptimizedBytes(t)
	dst, err := convert(t, t.Context(), data, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != soVHDFileSize || fi.Mode().Perm() != 0o600 {
		t.Errorf("disk.vhd: %d bytes, mode %v, want %d bytes, 0600", fi.Size(), fi.Mode().Perm(), soVHDFileSize)
	}
	f, err := os.Open(filepath.Clean(dst))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if e := f.Close(); e != nil {
			t.Error(e)
		}
	}()
	var footer [vhdFooterSize]byte
	if _, err := f.ReadAt(footer[:], soCapacity*vmdkSector); err != nil {
		t.Fatal(err)
	}
	if footer != vhdFixedFooter(soCapacity*vmdkSector) {
		t.Error("the VHD does not end with its fixed footer")
	}
}

func TestStreamVMDKToVHD_breakingARuleIsAnAnomalyAndLeavesNothing(t *testing.T) {
	le := byteorder.LittleEndian
	cases := map[string]func(b []byte) []byte{
		"data after the EOS":     func(b []byte) []byte { b[len(b)-1] = 1; return b },
		"grain padding not zero": func(b []byte) []byte { b[soGrain0+vmdkMarkerSize+895] = 1; return b },
		"GTE elsewhere": func(b []byte) []byte {
			le.PutUint32(b[soGTSector*vmdkSector:], 129)
			le.PutUint32(b[soRGTSector*vmdkSector:], 129)
			return b
		},
		"rGD at the GD":        func(b []byte) []byte { copy(b[48:56], b[56:64]); return b },
		"redundant GT differs": func(b []byte) []byte { le.PutUint32(b[soRGTSector*vmdkSector+8:], 5); return b },
		"grain hidden from the GD": func(b []byte) []byte {
			le.PutUint32(b[soGTSector*vmdkSector+4:], 0)
			le.PutUint32(b[soRGTSector*vmdkSector+4:], 0)
			return b
		},
		"grain hidden in the GD": func(b []byte) []byte {
			le.PutUint32(b[soGTSector*vmdkSector+8:], 140)
			le.PutUint32(b[soRGTSector*vmdkSector+8:], 140)
			return b
		},
		"LBA not after the last":   func(b []byte) []byte { le.PutUint64(b[soGrain1:], 0); return b },
		"LBA not grain aligned":    func(b []byte) []byte { le.PutUint64(b[soGrain1:], 129); return b },
		"LBA past the capacity":    func(b []byte) []byte { le.PutUint64(b[soGrain1:], soCapacity); return b },
		"zlib checksum":            func(b []byte) []byte { b[soGrain0+vmdkMarkerSize+894] ^= 0xFF; return b },
		"marker shorter than zlib": func(b []byte) []byte { le.PutUint32(b[soGrain0+8:], 600); return b },
		"bytes after the zlib end": func(b []byte) []byte { le.PutUint32(b[soGrain0+8:], 896); return b },
		"unknown marker":           func(b []byte) []byte { le.PutUint32(b[soEOS+vmdkMarkerSize:], 4); return b },
		"metadata out of the file": func(b []byte) []byte {
			le.PutUint32(b[soEOS+vmdkMarkerSize:], vmdkMarkerGT)
			le.PutUint64(b[soEOS:], 1<<40)
			return b
		},
		"EOS with a value":          func(b []byte) []byte { le.PutUint64(b[soEOS:], 1); return b },
		"capacity zero":             func(b []byte) []byte { le.PutUint64(b[12:], 0); return b },
		"capacity over 2 TiB":       func(b []byte) []byte { le.PutUint64(b[12:], uint64(vmdkMaxCapacity/vmdkSector)+1); return b },
		"capacity 2^63":             func(b []byte) []byte { le.PutUint64(b[12:], 1<<63); return b },
		"grain of 7 sectors":        func(b []byte) []byte { le.PutUint64(b[20:], 7); return b },
		"grain of 4096 sectors":     func(b []byte) []byte { le.PutUint64(b[20:], 4096); return b },
		"511 GTEs per GT":           func(b []byte) []byte { le.PutUint32(b[44:], 511); return b },
		"overhead zero":             func(b []byte) []byte { le.PutUint64(b[64:], 0); return b },
		"overhead past the file":    func(b []byte) []byte { le.PutUint64(b[64:], 1<<20); return b },
		"GD out of the file":        func(b []byte) []byte { le.PutUint64(b[56:], 1<<20); return b },
		"GD at end without footer":  func(b []byte) []byte { le.PutUint64(b[56:], vmdkGDAtEnd); return b },
		"GD and rGD disagree":       func(b []byte) []byte { le.PutUint32(b[26*vmdkSector:], 0); return b },
		"marker size 2^32-1":        func(b []byte) []byte { le.PutUint32(b[soGrain0+8:], ^uint32(0)); return b },
		"512 bytes":                 func(b []byte) []byte { return b[:vmdkHeaderSize] },
		"cut in the middle":         func(b []byte) []byte { return b[:soGrain0+700] },
		"cut after a grain, no EOS": func(b []byte) []byte { return b[:soGrain1] },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			data := mutate(streamOptimizedBytes(t))
			dst, err := convert(t, t.Context(), data, 1<<30)
			if !errors.Is(err, plugins.ErrArchiveAnomaly) {
				t.Errorf("error = %v, want an anomaly", err)
			}
			if _, e := os.Stat(dst); !errors.Is(e, os.ErrNotExist) {
				t.Errorf("disk.vhd left behind (stat: %v)", e)
			}
		})
	}
}

func TestStreamVMDKToVHD_overTheBudgetLeavesNothing(t *testing.T) {
	for _, budget := range []int64{-1, 0, 65535} {
		dst, err := convert(t, t.Context(), streamOptimizedBytes(t), budget)
		if !errors.Is(err, errVMDKOverBudget) {
			t.Errorf("budget %d: error = %v, want errVMDKOverBudget", budget, err)
		}
		if _, e := os.Stat(dst); !errors.Is(e, os.ErrNotExist) {
			t.Errorf("budget %d: disk.vhd left behind (stat: %v)", budget, e)
		}
	}
	if _, err := convert(t, t.Context(), streamOptimizedBytes(t), 2*64*1024); err != nil {
		t.Errorf("budget of the two grains: error = %v", err)
	}
}

func TestStreamVMDKToVHD_anEndedContextIsReturned(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dst, err := convert(t, ctx, streamOptimizedBytes(t), 1<<30)
	if !errors.Is(err, context.Canceled) || errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Errorf("error = %v, want context.Canceled only", err)
	}
	if _, e := os.Stat(dst); !errors.Is(e, os.ErrNotExist) {
		t.Errorf("disk.vhd left behind (stat: %v)", e)
	}
}

// failAfter reads r until off reaches at, then fails as the host would.
type failAfter struct {
	r  io.ReaderAt
	at int64
}

func (f failAfter) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > f.at {
		return 0, os.ErrPermission
	}
	return f.r.ReadAt(p, off)
}

func TestStreamVMDKToVHD_aReadFailureIsTheHosts(t *testing.T) {
	data := streamOptimizedBytes(t)
	for _, at := range []int64{0, soGTSector * vmdkSector, soGrain0 + 100, soEOS + 10} {
		dst := filepath.Join(t.TempDir(), "disk.vhd")
		err := streamVMDKToVHD(t.Context(), failAfter{r: bytes.NewReader(data), at: at}, int64(len(data)), dst, 1<<30)
		if !errors.Is(err, os.ErrPermission) || errors.Is(err, plugins.ErrArchiveAnomaly) {
			t.Errorf("failing at %d: error = %v, want ErrPermission, no anomaly", at, err)
		}
	}
}

func TestIsStreamVMDK(t *testing.T) {
	le := byteorder.LittleEndian
	head := func(flags uint32, compress uint16, version uint32) []byte {
		b := make([]byte, vmdkHeaderSize)
		copy(b, "KDMV")
		le.PutUint32(b[4:], version)
		le.PutUint32(b[8:], flags)
		le.PutUint16(b[77:], compress)
		return b
	}
	cases := []struct {
		name string
		head []byte
		want bool
	}{
		{"qemu", head(0x30003, 1, 3), true},
		{"VMware", head(0x30001, 1, 3), true},
		{"version 1", head(0x30000, 1, 1), true},
		{"no compressed grains", head(0x20003, 1, 3), false},
		{"no markers", head(0x10003, 1, 3), false},
		{"monolithicSparse", head(0x3, 0, 1), false},
		{"compression 0", head(0x30003, 0, 3), false},
		{"compression 2", head(0x30003, 2, 3), false},
		{"version 0", head(0x30003, 1, 0), false},
		{"version 4", head(0x30003, 1, 4), false},
		{"78 bytes", head(0x30003, 1, 3)[:78], false},
		{"79 bytes", head(0x30003, 1, 3)[:79], true},
		{"COWD", append([]byte("COWD"), head(0x30003, 1, 3)[4:]...), false},
	}
	for _, c := range cases {
		if got := isStreamVMDK(c.head); got != c.want {
			t.Errorf("%s: isStreamVMDK() = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestVHDFixedFooter(t *testing.T) {
	cases := []struct {
		size                 uint64
		cylinders            uint16
		heads, sectorsPerTrk uint8
	}{
		{1 << 20, 30, 4, 17},
		{127 << 30, 65278, 16, 255},
		{2 << 40, 65535, 16, 255},
	}
	for _, c := range cases {
		f := vhdFixedFooter(c.size)
		be := byteorder.BigEndian
		if string(f[:8]) != "conectix" || be.Uint32(f[60:]) != 2 || be.Uint64(f[48:]) != c.size || be.Uint64(f[16:]) != ^uint64(0) {
			t.Errorf("%d: footer % x", c.size, f[:68])
		}
		if cyl, h, s := be.Uint16(f[56:]), f[58], f[59]; cyl != c.cylinders || h != c.heads || s != c.sectorsPerTrk {
			t.Errorf("%d: CHS %d/%d/%d, want %d/%d/%d", c.size, cyl, h, s, c.cylinders, c.heads, c.sectorsPerTrk)
		}
		var sum uint32
		for i, v := range f {
			if i < 64 || i >= 68 {
				sum += uint32(v)
			}
		}
		if be.Uint32(f[64:]) != ^sum {
			t.Errorf("%d: checksum %#x, want %#x", c.size, be.Uint32(f[64:]), ^sum)
		}
	}
}

// vmwareLayout rewrites the qemu sample the way VMware writes a
// stream-optimized disk: GD_AT_END in the header, no redundant tables, after
// the grains a GT marker and its GT, a GD marker and its GD, a footer marker,
// the footer header and the EOS.
func vmwareLayout(t *testing.T) []byte {
	t.Helper()
	le := byteorder.LittleEndian
	src := streamOptimizedBytes(t)
	const gt, gd, footer = 133, 138, 140
	b := make([]byte, (footer+2)*vmdkSector)
	copy(b, src[:soEOS])
	copy(b[vmdkSector:], src[vmdkSector:21*vmdkSector])
	meta := func(sector int, val uint64, typ uint32) {
		le.PutUint64(b[sector*vmdkSector:], val)
		le.PutUint32(b[sector*vmdkSector+vmdkMarkerSize:], typ)
	}
	meta(gt-1, vmdkGTSectors, vmdkMarkerGT)
	le.PutUint32(b[gt*vmdkSector:], 128)
	le.PutUint32(b[gt*vmdkSector+4:], 130)
	meta(gd-1, 1, vmdkMarkerGD)
	le.PutUint32(b[gd*vmdkSector:], gt)
	meta(footer-1, 1, vmdkMarkerFooter)
	le.PutUint32(b[8:], 0x30001)
	copy(b[footer*vmdkSector:], b[:vmdkSector])
	le.PutUint64(b[56:], vmdkGDAtEnd)
	le.PutUint64(b[48:], 0)
	le.PutUint64(b[footer*vmdkSector+56:], gd)
	le.PutUint64(b[footer*vmdkSector+48:], 0)
	return b
}

func TestStreamVMDK_theVMwareLayoutIsExtracted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vmware.vmdk")
	if err := os.WriteFile(path, vmwareLayout(t), 0o600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	ex, err := realPlugin(t).ExtractFile(path, out, openLimits)
	if err != nil {
		t.Fatalf("ExtractFile() error = %v", err)
	}
	if got := baseNames(ex.Files); len(got) != 3 {
		t.Errorf("Files = %v, want test1, test2, test3", got)
	}
}

func TestStreamVMDKToVHD_aBadFooterIsAnAnomaly(t *testing.T) {
	le := byteorder.LittleEndian
	end := func(b []byte) int { return len(b) - 3*vmdkSector }
	cases := map[string]func(b []byte) []byte{
		"no footer marker":     func(b []byte) []byte { le.PutUint32(b[end(b)+vmdkMarkerSize:], vmdkMarkerGD); return b },
		"footer capacity":      func(b []byte) []byte { le.PutUint64(b[end(b)+vmdkSector+12:], 4096); return b },
		"footer GD at end":     func(b []byte) []byte { le.PutUint64(b[end(b)+vmdkSector+56:], vmdkGDAtEnd); return b },
		"footer magic":         func(b []byte) []byte { b[end(b)+vmdkSector] = 'X'; return b },
		"no EOS after footer":  func(b []byte) []byte { b[len(b)-vmdkSector] = 1; return b },
		"footer GD elsewhere":  func(b []byte) []byte { le.PutUint64(b[end(b)+vmdkSector+56:], 137); return b },
		"too short for footer": func(b []byte) []byte { return b[:3*vmdkSector] },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := convert(t, t.Context(), mutate(vmwareLayout(t)), 1<<30); !errors.Is(err, plugins.ErrArchiveAnomaly) {
				t.Errorf("error = %v, want an anomaly", err)
			}
		})
	}
	if _, err := convert(t, t.Context(), vmwareLayout(t), 1<<30); err != nil {
		t.Errorf("unchanged: error = %v", err)
	}
}

func TestStreamVMDK_overlappingGrainDirectoriesAreAnAnomaly(t *testing.T) {
	const grain = 128
	const gdes = 130 // a grain directory of more than one sector
	capacity := int64(gdes * grain * vmdkGTEsPerGT)
	l := twImage{capacity: capacity, grain: grain}.build()
	if l.numGDEs*4 <= vmdkSector {
		t.Fatalf("grain directory of %d bytes: want more than a sector", l.numGDEs*4)
	}
	if _, err := convert(t, t.Context(), l.data, 1<<30); err != nil {
		t.Fatalf("intact image: %v", err)
	}
	l.put64(48, toU64(l.gd+1))
	if _, err := convert(t, t.Context(), l.data, 1<<30); !errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Errorf("rGD one sector after the GD: error %v, want an anomaly", err)
	}
}
