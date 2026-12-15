//go:build linux

package main

import (
	"bytes"
	"compress/zlib"
	"context"
	byteorder "encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

const (
	tcGrain      = 128
	tcGrainBytes = tcGrain * vmdkSector
	tcCapacity   = 2048
	tcPerGT      = 8 * vmdkGTEsPerGT // sectors per GT with grains of 8 sectors
)

func multiGrains(n int) []twGrain {
	out := make([]twGrain, n)
	for i := range out {
		out[i] = twGrain{lba: int64(i) * tcGrain, data: patterned(tcGrainBytes, byte(i+1))}
	}
	return out
}

// multi4 is a qemu-form disk of 2048 sectors with 4 whole grains at LBA 0,
// 128, 256 and 384.
func multi4(eosPad int) twLayout {
	return twImage{capacity: tcCapacity, grain: tcGrain, grains: multiGrains(4), eosPad: eosPad}.build()
}

func vhdOf(t *testing.T, data []byte) []byte {
	t.Helper()
	dst, err := convert(t, t.Context(), data, 1<<30)
	if err != nil {
		t.Fatalf("convert: %v", err)
	}
	b, err := os.ReadFile(filepath.Clean(dst))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// diskOf is the raw disk of capacity sectors holding the grains, followed by
// the VHD footer.
func diskOf(capacity int64, grains ...twGrain) []byte {
	f := vhdFixedFooter(toU64(capacity * vmdkSector))
	d := make([]byte, capacity*vmdkSector, capacity*vmdkSector+vhdFooterSize)
	for _, g := range grains {
		copy(d[g.lba*vmdkSector:], g.data)
	}
	return append(d, f[:]...)
}

type rejector struct {
	p         *SevenZipExtractPlugin
	out, work string
	file      string
}

func newRejector(t *testing.T) rejector {
	t.Helper()
	p := realPlugin(t)
	p.sze.workDir = t.TempDir()
	return rejector{p: p, out: t.TempDir(), work: p.sze.workDir, file: filepath.Join(t.TempDir(), "hostile.vmdk")}
}

// reject checks that data is refused as an anomaly by the converter, with
// nothing left behind, and by the plugin with an extract-error entry and
// ErrEncryptionPossible when it is routed to the reader.
func (r rejector) reject(t *testing.T, data []byte) {
	t.Helper()
	dst, err := convert(t, t.Context(), data, 1<<30)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, errVMDKOverBudget) {
		t.Errorf("convert: error = %v, want an anomaly", err)
	}
	if _, e := os.Stat(dst); !errors.Is(e, os.ErrNotExist) {
		t.Errorf("disk.vhd left behind (stat: %v)", e)
	}
	if !isStreamVMDK(data[:min(len(data), vmdkHeaderSize)]) {
		return
	}
	if e := os.WriteFile(r.file, data, 0o600); e != nil {
		t.Fatal(e)
	}
	ex, err := r.p.ExtractFile(r.file, r.out, openLimits)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || !errors.Is(err, plugins.ErrEncryptionPossible) {
		t.Errorf("ExtractFile: error = %v, want an anomaly with ErrEncryptionPossible", err)
	}
	if want := []datamodel.NotAnalyzedFile{{FileName: "hostile.vmdk", Reason: datamodel.NotAnalyzedExtractError}}; !slices.Equal(ex.Skipped, want) || len(ex.Files) != 0 {
		t.Errorf("ExtractFile: %+v, want one extract-error entry", ex)
	}
	for _, dir := range []string{r.out, r.work} {
		if left := entriesOf(t, dir); len(left) != 0 {
			t.Errorf("%s holds %v", dir, left)
		}
	}
}

func (r rejector) table(t *testing.T, cases map[string]func() []byte) {
	t.Helper()
	for name, build := range cases {
		t.Run(name, func(t *testing.T) { r.reject(t, build()) })
	}
}

func membersOf(t *testing.T, root string, files []string) []string {
	t.Helper()
	rel := make([]string, 0, len(files))
	for _, f := range files {
		r, err := filepath.Rel(root, f)
		if err != nil {
			t.Fatal(err)
		}
		rel = append(rel, filepath.ToSlash(r))
	}
	slices.Sort(rel)
	return rel
}

// Case 1 and 2: the same disk written by the test writer in both layouts is
// converted to the bytes the real qemu sample gives, and extracted whole.
func TestStreamVMDK_bothLayoutsGiveTheSampleDisk(t *testing.T) {
	sample := streamOptimizedBytes(t)
	want := vhdOf(t, sample)
	layouts := map[string]twImage{
		"qemu":   {capacity: soCapacity, grain: tcGrain, gen: sampleGrains(t, sample)},
		"vmware": {capacity: soCapacity, grain: tcGrain, gen: sampleGrains(t, sample), vmware: true},
	}
	for name, im := range layouts {
		t.Run(name, func(t *testing.T) {
			lay := im.build()
			if got := vhdOf(t, lay.data); !bytes.Equal(got, want) {
				t.Fatal("the VHD differs from the one of the real sample")
			}
			p := realPlugin(t)
			p.sze.workDir = t.TempDir()
			path := filepath.Join(t.TempDir(), name+".vmdk")
			if err := os.WriteFile(path, lay.data, 0o600); err != nil {
				t.Fatal(err)
			}
			for mode, limits := range realModes() {
				out := t.TempDir()
				ex, err := p.ExtractFile(path, out, limits)
				switch mode {
				case "names":
					if !errors.Is(err, plugins.ErrListingUnsupported) {
						t.Errorf("%s: error = %v, want ErrListingUnsupported", mode, err)
					}
				case "check":
					if err != nil || len(ex.Skipped) != 0 || ex.SkippedCount != 0 {
						t.Errorf("%s: %+v, error %v, want a clean check", mode, ex, err)
					}
				default:
					got := membersOf(t, out, ex.Files)
					if want := []string{"folder/test2", "folder/test3", "test1"}; err != nil || !slices.Equal(got, want) || len(ex.Skipped) != 0 {
						t.Errorf("%s: %v, skipped %v, error %v, want %v", mode, got, ex.Skipped, err, want)
					}
				}
			}
			if left := entriesOf(t, p.sze.workDir); len(left) != 0 {
				t.Errorf("work dir holds %v", left)
			}
		})
	}
}

// Case 3: a capacity that is not a multiple of the grain.
func TestStreamVMDK_aLastPartialGrain(t *testing.T) {
	const capacity = 300
	full, tail := patterned(tcGrainBytes, 1), patterned(44*vmdkSector, 3)
	padded := append(bytes.Clone(tail), make([]byte, tcGrainBytes-len(tail))...)
	grains := func(last []byte) []twGrain {
		return []twGrain{{lba: 0, data: full}, {lba: 128, data: full}, {lba: 256, data: last}}
	}
	want := diskOf(capacity, twGrain{lba: 0, data: full}, twGrain{lba: 128, data: full}, twGrain{lba: 256, data: tail})
	for _, vmware := range []bool{false, true} {
		for name, last := range map[string][]byte{"the sectors left": tail, "a whole grain, zero past the capacity": padded} {
			t.Run(fmt.Sprintf("vmware=%v/%s", vmware, name), func(t *testing.T) {
				lay := twImage{capacity: capacity, grain: tcGrain, grains: grains(last), vmware: vmware}.build()
				if got := vhdOf(t, lay.data); !bytes.Equal(got, want) {
					t.Errorf("VHD of %d bytes differs from the disk of %d", len(got), len(want))
				}
			})
		}
	}
	r := newRejector(t)
	nonZeroPast := append(bytes.Clone(tail), patterned(tcGrainBytes-len(tail), 5)...)
	r.table(t, map[string]func() []byte{
		"data past the capacity": func() []byte {
			return twImage{capacity: capacity, grain: tcGrain, grains: grains(nonZeroPast)}.build().data
		},
		"one byte past the capacity": func() []byte {
			return twImage{capacity: capacity, grain: tcGrain, grains: grains(append(bytes.Clone(tail), 1))}.build().data
		},
		"a sector short": func() []byte {
			return twImage{capacity: capacity, grain: tcGrain, grains: grains(tail[:len(tail)-vmdkSector])}.build().data
		},
		"a byte short": func() []byte {
			return twImage{capacity: capacity, grain: tcGrain, grains: grains(tail[:len(tail)-1])}.build().data
		},
	})
}

func TestStreamVMDK_theSmallestAndTheMultiTableDisks(t *testing.T) {
	one := patterned(vmdkSector, 9)
	cases := map[string]struct {
		im   twImage
		want []byte
	}{
		"one sector": {
			twImage{capacity: 1, grain: 8, grains: []twGrain{{lba: 0, data: one}}},
			diskOf(1, twGrain{lba: 0, data: one}),
		},
		"a grain table used in the last partial table": func() struct {
			im   twImage
			want []byte
		} {
			a, b := patterned(8*vmdkSector, 1), patterned(4*vmdkSector, 2)
			gs := []twGrain{{lba: 0, data: a}, {lba: tcPerGT, data: b}}
			return struct {
				im   twImage
				want []byte
			}{twImage{capacity: tcPerGT + 4, grain: 8, grains: gs}, diskOf(tcPerGT+4, gs...)}
		}(),
	}
	for name, c := range cases {
		for _, vmware := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/vmware=%v", name, vmware), func(t *testing.T) {
				c.im.vmware = vmware
				if got := vhdOf(t, c.im.build().data); !bytes.Equal(got, c.want) {
					t.Errorf("VHD of %d bytes differs from the disk of %d", len(got), len(c.want))
				}
			})
		}
	}
}

// Contiguous GTs (qemu) and GTs each behind their marker (VMware) are accepted.
func TestStreamVMDK_adjacentTablesAreAccepted(t *testing.T) {
	gs := []twGrain{
		{lba: 0, data: patterned(8*vmdkSector, 1)},
		{lba: tcPerGT, data: patterned(8*vmdkSector, 2)},
		{lba: 2 * tcPerGT, data: patterned(8*vmdkSector, 3)},
	}
	for _, vmware := range []bool{false, true} {
		lay := twImage{capacity: 3 * tcPerGT, grain: 8, grains: gs, vmware: vmware}.build()
		gap := int64(vmdkGTSectors)
		if vmware {
			gap++
		}
		if lay.gt[1] != lay.gt[0]+gap || lay.gt[2] != lay.gt[1]+gap {
			t.Fatalf("writer: GTs at %v, want %d sectors apart", lay.gt, gap)
		}
		if got := vhdOf(t, lay.data); !bytes.Equal(got, diskOf(3*tcPerGT, gs...)) {
			t.Errorf("vmware=%v: VHD differs from the disk", vmware)
		}
	}
}

// A GD of several sectors behind its marker.
func TestStreamVMDK_aDirectoryOfTwoSectors(t *testing.T) {
	const capacity = 129 * tcPerGT
	gs := []twGrain{{lba: 0, data: patterned(8*vmdkSector, 1)}, {lba: capacity - 8, data: patterned(8*vmdkSector, 2)}}
	for _, vmware := range []bool{false, true} {
		lay := twImage{capacity: capacity, grain: 8, grains: gs, vmware: vmware}.build()
		dst := filepath.Join(t.TempDir(), "disk.vhd")
		if err := streamVMDKToVHD(t.Context(), bytes.NewReader(lay.data), int64(len(lay.data)), dst, 1<<30); err != nil {
			t.Errorf("vmware=%v: %v", vmware, err)
		}
	}
}

// Case 4: a disk with no grain at all gives an empty VHD, and the plugin has
// 7z decide what it is.
func TestStreamVMDK_anAllZeroDisk(t *testing.T) {
	for _, vmware := range []bool{false, true} {
		t.Run(fmt.Sprintf("vmware=%v", vmware), func(t *testing.T) {
			data := twImage{capacity: tcCapacity, grain: tcGrain, vmware: vmware}.build().data
			got := vhdOf(t, data)
			if !bytes.Equal(got, diskOf(tcCapacity)) {
				t.Fatalf("VHD of %d bytes, want %d zero bytes and the footer", len(got), tcCapacity*vmdkSector)
			}
			p := realPlugin(t)
			p.sze.workDir = t.TempDir()
			path := filepath.Join(t.TempDir(), "zero.vmdk")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			ex, err := p.ExtractFile(path, t.TempDir(), openLimits)
			if err != nil || len(ex.Files) > 1 {
				t.Fatalf("ExtractFile() = %+v, error %v, want the raw disk at most", ex, err)
			}
			for _, f := range ex.Files {
				if b, e := os.ReadFile(filepath.Clean(f)); e != nil || !bytes.Equal(b, make([]byte, tcCapacity*vmdkSector)) {
					t.Errorf("member %s: %d bytes (%v), want zeros", f, len(b), e)
				}
			}
			if left := entriesOf(t, p.sze.workDir); len(left) != 0 {
				t.Errorf("work dir holds %v", left)
			}
		})
	}
}

// Case 5: zero grains (stored, or GTE 1) are holes of the VHD and cost nothing.
func TestStreamVMDK_zeroGrainsAreNotWritten(t *testing.T) {
	const capacity = 32768
	zero := make([]byte, tcGrainBytes)
	live := []twGrain{{lba: 0, data: patterned(tcGrainBytes, 1)}, {lba: capacity - tcGrain, data: patterned(tcGrainBytes, 2)}}
	stream := []twGrain{live[0], {lba: 128, data: zero}, {lba: 256, data: zero}, live[1]}
	for _, vmware := range []bool{false, true} {
		t.Run(fmt.Sprintf("vmware=%v", vmware), func(t *testing.T) {
			data := twImage{capacity: capacity, grain: tcGrain, grains: stream, gteOne: []int64{384, 512}, vmware: vmware}.build().data
			dst := filepath.Join(t.TempDir(), "disk.vhd")
			if err := streamVMDKToVHD(t.Context(), bytes.NewReader(data), int64(len(data)), dst, 4*tcGrainBytes); err != nil {
				t.Fatalf("a budget of the four grains of the stream: %v", err)
			}
			fi, err := os.Stat(dst)
			if err != nil {
				t.Fatal(err)
			}
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok {
				t.Fatal("no stat_t")
			}
			if fi.Size() != capacity*vmdkSector+vhdFooterSize {
				t.Errorf("size %d", fi.Size())
			}
			if used := st.Blocks * 512; used > 2*tcGrainBytes+16<<10 {
				t.Errorf("%d bytes allocated for 2 live grains: zero grains were written", used)
			}
			b, err := os.ReadFile(filepath.Clean(dst))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(b, diskOf(capacity, live...)) {
				t.Error("content differs")
			}
		})
	}
}

// Cases 6 to 8, 10: grains and tables that do not agree.
func TestStreamVMDK_grainsAndTablesThatDisagree(t *testing.T) {
	r := newRejector(t)
	g := multiGrains(4)
	reorder := func(order ...int) func() []byte {
		return func() []byte {
			gs := make([]twGrain, 0, len(order))
			for _, i := range order {
				gs = append(gs, g[i])
			}
			return twImage{capacity: tcCapacity, grain: tcGrain, grains: gs}.build().data
		}
	}
	withLBA := func(i int, lba int64) func() []byte {
		return func() []byte {
			gs := slices.Clone(g)
			gs[i].lba = lba
			return twImage{capacity: tcCapacity, grain: tcGrain, grains: gs}.build().data
		}
	}
	patch := func(f func(l twLayout)) func() []byte {
		return func() []byte { l := multi4(0); f(l); return l.data }
	}
	sectorOf := func(l twLayout, i int) uint32 { return toU32(l.markers[i] / vmdkSector) }
	zero := make([]byte, tcGrainBytes)
	plus := func(extra ...twGrain) func() []byte {
		return func() []byte {
			return twImage{capacity: tcCapacity, grain: tcGrain, grains: append(slices.Clone(g), extra...)}.build().data
		}
	}
	r.table(t, map[string]func() []byte{
		"a zero grain at the capacity":   plus(twGrain{lba: tcCapacity, data: zero}),
		"a zero grain past the capacity": plus(twGrain{lba: tcCapacity + tcGrain, data: zero}),
		"LBA going down":                 reorder(0, 2, 1, 3),
		"LBA back to the start":          reorder(1, 0, 2, 3),
		"last grain first":               reorder(3, 0, 1, 2),
		"LBA not a multiple":             withLBA(1, 129),
		"LBA 1":                          withLBA(1, 1),
		"LBA at the capacity":            withLBA(3, tcCapacity),
		"LBA past the capacity":          withLBA(3, tcCapacity+tcGrain*3),
		"LBA of 2^63":                    patch(func(l twLayout) { l.put64(l.markers[1], 1<<63) }),
		"LBA of 2^64-1":                  patch(func(l twLayout) { l.put64(l.markers[1], ^uint64(0)) }),
		"LBA of the grain before":        patch(func(l twLayout) { l.put64(l.markers[2], tcGrain) }),
		"GTE of the next grain":          patch(func(l twLayout) { l.setGTE(1, sectorOf(l, 2)) }),
		"GTE one sector late":            patch(func(l twLayout) { l.setGTE(2, sectorOf(l, 2)+1) }),
		"GTE one sector early":           patch(func(l twLayout) { l.setGTE(2, sectorOf(l, 2)-1) }),
		"GTE zero for a stream grain":    patch(func(l twLayout) { l.setGTE(2, 0) }),
		"GTE one for a stream grain":     patch(func(l twLayout) { l.setGTE(2, 1) }),
		"GTE twice the same grain":       patch(func(l twLayout) { l.setGTE(7, sectorOf(l, 0)) }),
		"GTE twice, the grain before":    patch(func(l twLayout) { l.setGTE(7, sectorOf(l, 3)) }),
		"GTE to nowhere":                 patch(func(l twLayout) { l.setGTE(9, 3) }),
		"GTE to a huge sector":           patch(func(l twLayout) { l.setGTE(9, ^uint32(0)) }),
		"a GT full of grains": patch(func(l twLayout) {
			for i := range int64(16) {
				l.setGTE(i, uint32(i+100))
			}
		}),
	})
}

// Case 10: a stream grain whose GT is absent from the GD.
func TestStreamVMDK_aGrainOfAnAbsentTable(t *testing.T) {
	r := newRejector(t)
	gs := []twGrain{{lba: 0, data: patterned(8*vmdkSector, 1)}, {lba: tcPerGT, data: patterned(8*vmdkSector, 2)}}
	build := func(vmware bool) twLayout {
		return twImage{capacity: 2 * tcPerGT, grain: 8, grains: gs, vmware: vmware}.build()
	}
	r.table(t, map[string]func() []byte{
		"GD entry zero": func() []byte {
			l := build(false)
			l.put32(l.gd*vmdkSector+4, 0)
			l.put32(l.rgd*vmdkSector+4, 0)
			return l.data
		},
		"GD entry zero, VMware": func() []byte {
			l := build(true)
			l.put32(l.gd*vmdkSector+4, 0)
			return l.data
		},
		"GD entry to the first GT": func() []byte {
			l := build(false)
			l.put32(l.gd*vmdkSector+4, toU32(l.gt[0]))
			l.put32(l.rgd*vmdkSector+4, toU32(l.rgt[0]))
			return l.data
		},
	})
}

// Case 9: a grain referenced by the GD but hidden in skipped metadata.
func TestStreamVMDK_aGrainHiddenInMetadata(t *testing.T) {
	g := multiGrains(4)
	hidden := twGrain{lba: 4 * tcGrain, data: patterned(tcGrainBytes, 7)}
	build := func(ref bool, vmware bool) twLayout {
		return twImage{capacity: tcCapacity, grain: tcGrain, grains: g, vmware: vmware, hidden: []twHidden{{after: 1, g: hidden, ref: ref}}}.build()
	}
	r := newRejector(t)
	for _, vmware := range []bool{false, true} {
		t.Run(fmt.Sprintf("vmware=%v", vmware), func(t *testing.T) {
			l := build(true, vmware)
			if len(l.hiddenAt) != 1 || le32(l.data, l.gt[0]*vmdkSector+4*4) != toU32(l.hiddenAt[0]) {
				t.Fatalf("writer: hidden grain at %v, GTE %d", l.hiddenAt, le32(l.data, l.gt[0]*vmdkSector+16))
			}
			r.reject(t, l.data)
		})
	}
}

func le32(b []byte, off int64) uint32 { return byteorder.LittleEndian.Uint32(b[off:]) }

// Case 11: a redundant GT that differs by one entry, used or not.
func TestStreamVMDK_aRedundantTableThatDiffers(t *testing.T) {
	r := newRejector(t)
	patch := func(f func(l twLayout)) func() []byte {
		return func() []byte { l := multi4(0); f(l); return l.data }
	}
	r.table(t, map[string]func() []byte{
		"unused entry 0 to 1":     patch(func(l twLayout) { l.put32(l.gteOff(8, true), 1) }),
		"unused entry 0 to 5":     patch(func(l twLayout) { l.put32(l.gteOff(300, true), 5) }),
		"last entry of the table": patch(func(l twLayout) { l.put32(l.gteOff(511, true), 1) }),
		"used entry":              patch(func(l twLayout) { l.put32(l.gteOff(2, true), le32(l.data, l.gteOff(2, true))+1) }),
		"last byte of the table":  patch(func(l twLayout) { l.data[l.rgt[0]*vmdkSector+vmdkGTBytes-1] = 1 }),
		"a byte of the first":     patch(func(l twLayout) { l.data[l.rgt[0]*vmdkSector] ^= 1 }),
	})
	accepted := multi4(0)
	accepted.put32(accepted.gteOff(8, false), 1)
	accepted.put32(accepted.gteOff(8, true), 1)
	if _, err := convert(t, t.Context(), accepted.data, 1<<30); err != nil {
		t.Errorf("both tables with the same zero entry: %v", err)
	}
}

// GD and rGD entries are zero together.
func TestStreamVMDK_theTwoDirectoriesAreZeroTogether(t *testing.T) {
	r := newRejector(t)
	gs := []twGrain{{lba: 0, data: patterned(8*vmdkSector, 1)}}
	im := twImage{capacity: 2 * tcPerGT, grain: 8, grains: gs, gteOne: []int64{tcPerGT}}
	r.table(t, map[string]func() []byte{
		"rGD entry set, GD entry zero": func() []byte {
			l := im.build()
			l.put32(l.gd*vmdkSector+4, 0)
			return l.data
		},
		"GD entry set, rGD entry zero": func() []byte {
			l := im.build()
			l.put32(l.rgd*vmdkSector+4, 0)
			return l.data
		},
		"first GD entry zero": func() []byte {
			l := im.build()
			l.put32(l.gd*vmdkSector, 0)
			return l.data
		},
		"first rGD entry zero": func() []byte {
			l := im.build()
			l.put32(l.rgd*vmdkSector, 0)
			return l.data
		},
	})
	im.gteOne = nil
	l := im.build()
	if _, err := convert(t, t.Context(), l.data, 1<<30); err != nil {
		t.Errorf("both directories zero for the unused table: %v", err)
	}
}

// Case 12: tables that go back, overlap or are shared.
func TestStreamVMDK_tablesThatDoNotIncrease(t *testing.T) {
	r := newRejector(t)
	// Three empty GTs: any place of the file holds a GT that reads the same,
	// so only the order of the tables is left to refuse.
	three := func() twLayout {
		l := twImage{capacity: 3 * tcPerGT, grain: 8, gteOne: []int64{0, tcPerGT, 2 * tcPerGT}}.build()
		for _, tables := range []map[int64]int64{l.gt, l.rgt} {
			for _, sector := range tables {
				clear(l.data[sector*vmdkSector : sector*vmdkSector+vmdkGTBytes])
			}
		}
		return l
	}
	setGD := func(l twLayout, redundant bool, entries ...int64) {
		gd := l.gd
		if redundant {
			gd = l.rgd
		}
		for i, e := range entries {
			l.put32(gd*vmdkSector+int64(i)*4, toU32(e))
		}
	}
	r.table(t, map[string]func() []byte{
		"GD: the same GT twice": func() []byte {
			l := three()
			setGD(l, false, l.gt[0], l.gt[0], l.gt[2])
			return l.data
		},
		"GD: the same GT for all": func() []byte {
			l := three()
			setGD(l, false, l.gt[0], l.gt[0], l.gt[0])
			return l.data
		},
		"GD: two GTs swapped": func() []byte {
			l := three()
			setGD(l, false, l.gt[1], l.gt[0], l.gt[2])
			return l.data
		},
		"GD: the last GT first": func() []byte {
			l := three()
			setGD(l, false, l.gt[2], l.gt[1], l.gt[0])
			return l.data
		},
		"GD: overlap by 1 sector": func() []byte {
			l := three()
			setGD(l, false, l.gt[0], l.gt[0]+vmdkGTSectors-1, l.gt[2])
			return l.data
		},
		"GD: overlap by 3 sectors": func() []byte {
			l := three()
			setGD(l, false, l.gt[0], l.gt[0]+1, l.gt[2])
			return l.data
		},
		"GD: the third GT overlaps the second": func() []byte {
			l := three()
			setGD(l, false, l.gt[0], l.gt[1], l.gt[1]+2)
			return l.data
		},
		"rGD: the same GT twice": func() []byte {
			l := three()
			setGD(l, true, l.rgt[0], l.rgt[0], l.rgt[2])
			return l.data
		},
		"rGD: two GTs swapped": func() []byte {
			l := three()
			setGD(l, true, l.rgt[1], l.rgt[0], l.rgt[2])
			return l.data
		},
		"rGD: overlap by 1 sector": func() []byte {
			l := three()
			setGD(l, true, l.rgt[0], l.rgt[0]+vmdkGTSectors-1, l.rgt[2])
			return l.data
		},
		"rGD: the third overlaps the second": func() []byte {
			l := three()
			setGD(l, true, l.rgt[0], l.rgt[1], l.rgt[1]+3)
			return l.data
		},
	})
	if _, err := convert(t, t.Context(), three().data, 1<<30); err != nil {
		t.Errorf("adjacent empty GTs: %v", err)
	}
}

// The bytes read for a GD whose 4096 entries all point to the same GT are
// bounded by the size of the file.
func TestStreamVMDK_aSharedTableIsReadOnce(t *testing.T) {
	const perGT = 2048 * vmdkGTEsPerGT
	const entries = vmdkMaxCapacity / vmdkSector / perGT
	l := twImage{capacity: entries * perGT, grain: 2048, gteOne: []int64{0}}.build()
	for i := range entries {
		l.put32(l.gd*vmdkSector+i*4, toU32(l.gt[0]))
		l.put32(l.rgd*vmdkSector+i*4, toU32(l.rgt[0]))
	}
	spy := &spySource{r: bytes.NewReader(l.data)}
	dst := filepath.Join(t.TempDir(), "disk.vhd")
	err := streamVMDKToVHD(t.Context(), spy, int64(len(l.data)), dst, 1<<30)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Fatalf("error = %v, want an anomaly", err)
	}
	if spy.total > int64(len(l.data)) {
		t.Errorf("%d bytes read from a file of %d", spy.total, len(l.data))
	}
}

// The count of the allocated grains is bounded by the file size, and the
// conversion stops at the table that breaks it.
func TestStreamVMDK_tooManyAllocatedGrainsStopTheRead(t *testing.T) {
	l := twImage{capacity: 2 * tcPerGT, grain: 8, gteOne: []int64{0, tcPerGT}}.build()
	small := int64(len(l.data) / vmdkSector)
	if small > vmdkGTEsPerGT {
		t.Fatalf("file of %d sectors too big for the scenario", small)
	}
	for _, i := range []int64{0, 1, 2} {
		for g := range int64(vmdkGTEsPerGT) {
			l.put32(l.gt[i%2]*vmdkSector+g*4, toU32(small+g))
			l.put32(l.rgt[i%2]*vmdkSector+g*4, toU32(small+g))
		}
	}
	spy := &spySource{r: bytes.NewReader(l.data)}
	secondGT := l.gt[1] * vmdkSector
	var readSecond bool
	spy.hook = func(off int64, _ int) { readSecond = readSecond || off == secondGT }
	err := streamVMDKToVHD(t.Context(), spy, int64(len(l.data)), filepath.Join(t.TempDir(), "d.vhd"), 1<<30)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Fatalf("error = %v, want an anomaly", err)
	}
	if readSecond {
		t.Error("the second GT was read after the allocated grains went over the size of the file")
	}
}

// A GTE of 1 never matches a grain, even one at sector 1.
func TestStreamVMDK_aGTEOfOneMatchesNoGrain(t *testing.T) {
	le := byteorder.LittleEndian
	// Sector 0 header (overhead 1), 1 the grain of LBA 0, 2 a GT marker over
	// the GT of sectors 3-6, 7 a GD marker over the GD of sector 8, 9 the EOS.
	data := make([]byte, 10*vmdkSector)
	hdr := data[:vmdkSector]
	copy(hdr, "KDMV")
	le.PutUint32(hdr[4:], 3)
	le.PutUint32(hdr[8:], twFlagsVMw)
	le.PutUint64(hdr[12:], 16)
	le.PutUint64(hdr[20:], 8)
	le.PutUint32(hdr[44:], vmdkGTEsPerGT)
	le.PutUint64(hdr[56:], 8)
	le.PutUint64(hdr[64:], 1)
	le.PutUint16(hdr[77:], vmdkDeflate)
	zl := deflateGrain(bytes.Repeat([]byte{'A'}, 8*vmdkSector))
	le.PutUint32(data[vmdkSector+8:], toU32(len(zl)))
	copy(data[vmdkSector+vmdkMarkerSize:], zl)
	le.PutUint64(data[2*vmdkSector:], vmdkGTSectors)
	le.PutUint32(data[2*vmdkSector+vmdkMarkerSize:], vmdkMarkerGT)
	le.PutUint64(data[7*vmdkSector:], 1)
	le.PutUint32(data[7*vmdkSector+vmdkMarkerSize:], vmdkMarkerGD)
	le.PutUint32(data[8*vmdkSector:], 3)
	le.PutUint32(data[3*vmdkSector:], 1)
	le.PutUint32(data[3*vmdkSector+4:], 5)
	_, err := convert(t, t.Context(), data, 1<<30)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || !strings.Contains(err.Error(), "its grain table entry says 1") {
		t.Fatalf("error = %v, want the refusal of GTE 1 for the grain at sector 1 (GTE 5 hides a grain)", err)
	}
	le.PutUint32(data[3*vmdkSector+4:], 0)
	le.PutUint32(data[3*vmdkSector:], 0)
	if _, err = convert(t, t.Context(), data, 1<<30); !errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Errorf("a grain of the stream with no GTE: error = %v, want an anomaly", err)
	}
}

// Case 13: the zlib stream of a grain.
func TestStreamVMDK_theZlibStreamOfAGrain(t *testing.T) {
	r := newRejector(t)
	g := multiGrains(4)
	full := g[1].data
	with := func(raw []byte) func() []byte {
		return func() []byte {
			gs := slices.Clone(g)
			gs[1].raw = raw
			return twImage{capacity: tcCapacity, grain: tcGrain, grains: gs}.build().data
		}
	}
	good := deflateGrain(full)
	syncOnly := func() []byte {
		var b bytes.Buffer
		zw := zlib.NewWriter(&b)
		if _, err := zw.Write(full); err != nil {
			t.Fatal(err)
		}
		if err := zw.Flush(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}()
	badSum := bytes.Clone(good)
	badSum[len(badSum)-1] ^= 0xFF
	badHeader := bytes.Clone(good)
	badHeader[0], badHeader[1] = 0, 0
	dict := bytes.Clone(good)
	dict[1] = dict[1]&^0x1F | 0x20
	for len(dict) > 1 && (uint16(dict[0])<<8|uint16(dict[1]))%31 != 0 {
		dict[1]++
	}
	r.table(t, map[string]func() []byte{
		"cut ten bytes before the end":        with(good[:len(good)-10]),
		"cut in the checksum":                 with(good[:len(good)-2]),
		"cut right after the data":            with(good[:len(good)-4]),
		"no final block":                      with(syncOnly),
		"wrong checksum":                      with(badSum),
		"wrong header":                        with(badHeader),
		"preset dictionary":                   with(dict),
		"a zero byte after the end":           with(append(bytes.Clone(good), 0)),
		"a byte after the end":                with(append(bytes.Clone(good), 'x')),
		"seven bytes after the end":           with(append(bytes.Clone(good), make([]byte, 7)...)),
		"a second stream after the first":     with(append(bytes.Clone(good), good...)),
		"one byte too short":                  with(deflateGrain(full[:len(full)-1])),
		"one sector too short":                with(deflateGrain(full[:len(full)-vmdkSector])),
		"one byte too long":                   with(deflateGrain(append(bytes.Clone(full), 1))),
		"twice as long":                       with(deflateGrain(append(bytes.Clone(full), full...))),
		"empty output":                        with(deflateGrain(nil)),
		"a stream of one byte":                with([]byte{0x78}),
		"a stream of random bytes":            with(patterned(300, 3)),
		"stored blocks over the size limit":   with(storedZlib(full, (vmdkDeflateSlack-6)/5+1)),
		"a stored stream of the wrong length": with(storedZlib(full[:1000], 1)),
	})
	edge := storedZlib(full, (vmdkDeflateSlack-6)/5)
	if len(edge) != tcGrainBytes+vmdkDeflateSlack {
		t.Fatalf("test data: stream of %d bytes, want the limit", len(edge))
	}
	if _, err := convert(t, t.Context(), with(edge)(), 1<<30); err != nil {
		t.Errorf("a stream of exactly the size limit: %v", err)
	}
	plusOne := storedZlibPlusOne(full, (vmdkDeflateSlack-6)/5)
	zr, err := zlib.NewReader(bytes.NewReader(plusOne))
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(full)+1)
	n, err := io.ReadFull(zr, got)
	if !errors.Is(err, io.ErrUnexpectedEOF) || n != len(full) || !bytes.Equal(got[:n], full) || len(plusOne) != tcGrainBytes+vmdkDeflateSlack+1 {
		t.Fatalf("test data: a stream of %d bytes that inflates to %d bytes (%v)", len(plusOne), n, err)
	}
	r.reject(t, with(plusOne)())
	if _, err := convert(t, t.Context(), with(storedZlib(full, 2))(), 1<<30); err != nil {
		t.Errorf("a stored stream: %v", err)
	}
}

// Case 14: the padding after a grain.
func TestStreamVMDK_theGrainPaddingIsZero(t *testing.T) {
	r := newRejector(t)
	l := multi4(0)
	end := func(i int) int64 { return l.markers[i] + vmdkMarkerSize + int64(le32(l.data, l.markers[i]+8)) }
	if end(1)%vmdkSector == 0 || end(1)%vmdkSector > vmdkSector-2 {
		t.Fatalf("test data: grain 1 ends at %d, want padding of 2 bytes or more", end(1))
	}
	flip := func(off int64) func() []byte {
		return func() []byte { c := multi4(0); c.data[off] = 1; return c.data }
	}
	r.table(t, map[string]func() []byte{
		"first padding byte":      flip(end(1)),
		"last byte of the sector": flip((end(1)+vmdkSector-1)/vmdkSector*vmdkSector - 1),
		"padding of the last":     flip(end(3)),
	})
}

// Case 15: after the EOS only zeros, in the first window and beyond.
func TestStreamVMDK_onlyZerosAfterTheEOS(t *testing.T) {
	r := newRejector(t)
	const pad = 300
	flip := func(off func(l twLayout) int64) func() []byte {
		return func() []byte { l := multi4(pad); l.data[off(l)] = 1; return l.data }
	}
	r.table(t, map[string]func() []byte{
		"the sector after the EOS":     flip(func(l twLayout) int64 { return l.eos + vmdkSector }),
		"the last byte of that sector": flip(func(l twLayout) int64 { return l.eos + 2*vmdkSector - 1 }),
		"the end of the first window":  flip(func(l twLayout) int64 { return l.eos + vmdkSector + vmdkReadBuffer - 1 }),
		"the start of the second":      flip(func(l twLayout) int64 { return l.eos + vmdkSector + vmdkReadBuffer }),
		"the last byte of the file":    flip(func(l twLayout) int64 { return int64(len(l.data)) - 1 }),
	})
	if got := vhdOf(t, multi4(pad).data); len(got) != tcCapacity*vmdkSector+vhdFooterSize {
		t.Errorf("a long zero tail: VHD of %d bytes", len(got))
	}
}

// Case 16: markers.
func TestStreamVMDK_markers(t *testing.T) {
	r := newRejector(t)
	patch := func(pad int, f func(l twLayout)) func() []byte {
		return func() []byte { l := multi4(pad); f(l); return l.data }
	}
	meta := func(off int64, val uint64, typ uint32) func(l twLayout) {
		return func(l twLayout) { l.put64(off, val); l.put32(off+vmdkMarkerSize, typ) }
	}
	atEOS := func(val uint64, typ uint32) func(l twLayout) {
		return func(l twLayout) { meta(l.eos, val, typ)(l) }
	}
	r.table(t, map[string]func() []byte{
		"type 4":                        patch(0, atEOS(0, 4)),
		"type 0xFFFFFFFF":               patch(0, atEOS(0, ^uint32(0))),
		"EOS with a value":              patch(0, atEOS(1, 0)),
		"EOS with a huge value":         patch(0, atEOS(1<<63, 0)),
		"GT skipping past the end":      patch(0, atEOS(1, vmdkMarkerGT)),
		"GT of 3 sectors, 2 left":       patch(2, atEOS(3, vmdkMarkerGT)),
		"GT of 5 sectors, room for it":  patch(5, atEOS(5, vmdkMarkerGT)),
		"GT of 5 sectors, a long room":  patch(9, atEOS(5, vmdkMarkerGT)),
		"GD of 2 sectors, room for it":  patch(2, atEOS(2, vmdkMarkerGD)),
		"GD of 2 sectors, a long room":  patch(9, atEOS(2, vmdkMarkerGD)),
		"footer of 2 sectors, room":     patch(2, atEOS(2, vmdkMarkerFooter)),
		"footer of 2 sectors, long":     patch(9, atEOS(2, vmdkMarkerFooter)),
		"GT with a huge room":           patch(9, atEOS(1<<62, vmdkMarkerGT)),
		"GD skipping past the end":      patch(0, atEOS(1, vmdkMarkerGD)),
		"GT skipping 2^63":              patch(0, atEOS(1<<63, vmdkMarkerGT)),
		"GT skipping 2^64-1":            patch(0, atEOS(^uint64(0), vmdkMarkerGT)),
		"metadata marker cut":           func() []byte { l := multi4(0); return l.data[:l.eos+100] },
		"marker cut to 11 bytes":        func() []byte { l := multi4(0); return l.data[:l.eos+11] },
		"grain marker cut":              func() []byte { l := multi4(0); return l.data[:l.markers[3]+11] },
		"grain cut after its marker":    func() []byte { l := multi4(0); return l.data[:l.markers[3]+vmdkMarkerSize+10] },
		"grain cut in its padding":      func() []byte { l := multi4(0); return l.data[:l.eos-1] },
		"truncated at the 3rd grain":    func() []byte { l := multi4(0); return l.data[:l.markers[2]] },
		"marker size 2^32-1":            patch(0, func(l twLayout) { l.put32(l.markers[1]+8, ^uint32(0)) }),
		"marker size past the file":     patch(0, func(l twLayout) { l.put32(l.markers[3]+8, toU32(len(l.data))) }),
		"marker size just past the end": patch(0, func(l twLayout) { l.put32(l.markers[3]+8, toU32(int64(len(l.data))-l.markers[3]-vmdkMarkerSize+1)) }),
		"EOS in the middle of grains":   patch(0, func(l twLayout) { l.put64(l.markers[1], 0); l.put32(l.markers[1]+8, 0) }),
	})
	for name, build := range map[string]func() []byte{
		"GT of 3 sectors to the end":    patch(3, atEOS(3, vmdkMarkerGT)),
		"GT of 4 sectors to the end":    patch(4, atEOS(4, vmdkMarkerGT)),
		"GD of 1 sector to the end":     patch(1, atEOS(1, vmdkMarkerGD)),
		"footer of 1 sector to the end": patch(1, atEOS(1, vmdkMarkerFooter)),
		"GT of no sector":               patch(0, atEOS(0, vmdkMarkerGT)),
		"GD of no sector":               patch(0, atEOS(0, vmdkMarkerGD)),
		"footer of no sector":           patch(0, atEOS(0, vmdkMarkerFooter)),
		"no EOS, a grain at the end":    func() []byte { l := multi4(0); return l.data[:l.eos] },
		"metadata between grains": patch(2, func(l twLayout) {
			l.put64(l.eos, 1)
			l.put32(l.eos+vmdkMarkerSize, vmdkMarkerGT)
			l.put64(l.eos+2*vmdkSector, 0)
		}),
	} {
		t.Run("accepted/"+name, func(t *testing.T) {
			if _, err := convert(t, t.Context(), build(), 1<<30); err != nil {
				t.Errorf("error = %v, want none", err)
			}
		})
	}
}

// Case 17: hostile values of the header.
func TestStreamVMDK_hostileHeaderValues(t *testing.T) {
	r := newRejector(t)
	le := byteorder.LittleEndian
	size := int64(len(multi4(0).data))
	u64 := func(off int, vals ...uint64) map[string]func() []byte {
		out := map[string]func() []byte{}
		for _, v := range vals {
			out[fmt.Sprintf("@%d=%#x", off, v)] = func() []byte { l := multi4(0); le.PutUint64(l.data[off:], v); return l.data }
		}
		return out
	}
	u32 := func(off int, vals ...uint32) map[string]func() []byte {
		out := map[string]func() []byte{}
		for _, v := range vals {
			out[fmt.Sprintf("@%d=%#x", off, v)] = func() []byte { l := multi4(0); le.PutUint32(l.data[off:], v); return l.data }
		}
		return out
	}
	u16 := func(off int, vals ...uint16) map[string]func() []byte {
		out := map[string]func() []byte{}
		for _, v := range vals {
			out[fmt.Sprintf("@%d=%#x", off, v)] = func() []byte { l := multi4(0); le.PutUint16(l.data[off:], v); return l.data }
		}
		return out
	}
	cases := map[string]func() []byte{}
	for _, m := range []map[string]func() []byte{
		u64(12, 0, 1<<63, ^uint64(0), 1<<31, uint64(vmdkMaxCapacity/vmdkSector)+1, 1<<40, 128),
		u64(20, 0, 1, 2, 4, 7, 3, 12, 24, 1000, 2047, 4096, 1<<31, 1<<63, ^uint64(0)),
		u32(44, 0, 1, 511, 513, 1024, 1<<31, ^uint32(0)),
		u64(64, 0, uint64(size/vmdkSector)+1, uint64(size/vmdkSector), 1<<40, 1<<63, ^uint64(0)),
		u64(56, 0, 1, uint64(size/vmdkSector), uint64(size/vmdkSector)+1, 1<<40, 1<<54, 1<<63, ^uint64(0)-1),
		u64(48, 0, uint64(size/vmdkSector), uint64(size/vmdkSector)+1, 1<<54, 1<<63, ^uint64(0)),
		u32(4, 0, 4, 0xFFFFFFFF),
		u32(8, 0x20003, 0x10003, 0x3, 0),
		u16(77, 0, 2, 0xFFFF),
	} {
		maps.Copy(cases, m)
	}
	cases["empty"] = func() []byte { return []byte{} }
	cases["one byte"] = func() []byte { return []byte{'K'} }
	cases["78 bytes"] = func() []byte { return multi4(0).data[:78] }
	cases["79 bytes"] = func() []byte { return multi4(0).data[:79] }
	cases["511 bytes"] = func() []byte { return multi4(0).data[:vmdkHeaderSize-1] }
	cases["512 bytes"] = func() []byte { return multi4(0).data[:vmdkHeaderSize] }
	cases["513 bytes"] = func() []byte { return multi4(0).data[:vmdkHeaderSize+1] }
	cases["header and descriptor"] = func() []byte { return multi4(0).data[:21*vmdkSector] }
	for _, n := range []int{vmdkHeaderSize, 2 * vmdkSector, 3*vmdkSector - 1} {
		cases[fmt.Sprintf("GD_AT_END in a file of %d bytes", n)] = func() []byte {
			l := multi4(0)
			l.put64(56, vmdkGDAtEnd)
			return l.data[:n]
		}
	}
	cases["GD_AT_END without footer"] = func() []byte { l := multi4(0); l.put64(56, vmdkGDAtEnd); return l.data }
	cases["GD_AT_END, footer of a qemu file"] = func() []byte {
		l := multi4(3)
		l.put64(56, vmdkGDAtEnd)
		return l.data
	}
	r.table(t, cases)
	noRedundantFlag := multi4(0)
	le.PutUint32(noRedundantFlag.data[8:], 0x30000)
	if _, err := convert(t, t.Context(), noRedundantFlag.data, 1<<30); err != nil {
		t.Errorf("flags 0x30000 (no redundant tables, GD still there): %v", err)
	}
	flagsWithoutRedundant := multi4(0)
	le.PutUint32(flagsWithoutRedundant.data[8:], twFlagsVMw)
	le.PutUint64(flagsWithoutRedundant.data[48:], ^uint64(0)-1)
	if _, err := convert(t, t.Context(), flagsWithoutRedundant.data, 1<<30); err != nil {
		t.Errorf("an rGD offset ignored without the redundant flag: %v", err)
	}
}

// Capacity at the limit is accepted as far as the header goes.
func TestStreamVMDK_theLargestCapacity(t *testing.T) {
	const capacity = vmdkMaxCapacity / vmdkSector
	l := twImage{capacity: capacity, grain: 2048, grains: []twGrain{{lba: capacity - 2048, data: patterned(2048*vmdkSector, 4)}}}.build()
	dst := filepath.Join(t.TempDir(), "disk.vhd")
	if err := streamVMDKToVHD(t.Context(), bytes.NewReader(l.data), int64(len(l.data)), dst, 1<<30); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dst)
	if err != nil || fi.Size() != vmdkMaxCapacity+vhdFooterSize {
		t.Errorf("VHD %v, error %v, want %d bytes", fi, err, vmdkMaxCapacity+vhdFooterSize)
	}
}

// Case 18: the budget.
func TestStreamVMDK_theBudget(t *testing.T) {
	l := multi4(0)
	total := int64(4 * tcGrainBytes)
	for _, budget := range []int64{-1, 0, 1, tcGrainBytes - 1, tcGrainBytes, 3 * tcGrainBytes, total - 1} {
		dst, err := convert(t, t.Context(), l.data, budget)
		if !errors.Is(err, errVMDKOverBudget) || errors.Is(err, plugins.ErrArchiveAnomaly) {
			t.Errorf("budget %d: error = %v, want errVMDKOverBudget only", budget, err)
		}
		if _, e := os.Stat(dst); !errors.Is(e, os.ErrNotExist) {
			t.Errorf("budget %d: the partial disk was left (stat: %v)", budget, e)
		}
	}
	for _, budget := range []int64{total, total + 1, 1 << 62} {
		if _, err := convert(t, t.Context(), l.data, budget); err != nil {
			t.Errorf("budget %d: %v", budget, err)
		}
	}
	tail := twImage{capacity: 300, grain: tcGrain, grains: []twGrain{{lba: 256, data: patterned(44*vmdkSector, 1)}}}.build()
	if _, err := convert(t, t.Context(), tail.data, 44*vmdkSector); err != nil {
		t.Errorf("the budget of a partial grain: %v", err)
	}
	if _, err := convert(t, t.Context(), tail.data, 44*vmdkSector-1); !errors.Is(err, errVMDKOverBudget) {
		t.Errorf("a byte under a partial grain: %v", err)
	}
}

func TestStreamVMDK_theBudgetOfThePlugin(t *testing.T) {
	l := multi4(0)
	path := filepath.Join(t.TempDir(), "budget.vmdk")
	if err := os.WriteFile(path, l.data, 0o600); err != nil {
		t.Fatal(err)
	}
	p := realPlugin(t)
	p.sze.workDir = t.TempDir()
	for _, budget := range []int64{0, 4*tcGrainBytes - 1} {
		limits := openLimits
		limits.MaxTotalSize = budget
		out := t.TempDir()
		ex, err := p.ExtractFile(path, out, limits)
		want := []datamodel.NotAnalyzedFile{{FileName: "budget.vmdk", Reason: datamodel.NotAnalyzedExtractLimit}}
		if err != nil || !slices.Equal(ex.Skipped, want) || ex.SkippedCount != 1 || len(ex.Files) != 0 {
			t.Errorf("budget %d: %+v, error %v, want one extract-limit entry", budget, ex, err)
		}
		for _, dir := range []string{out, p.sze.workDir} {
			if left := entriesOf(t, dir); len(left) != 0 {
				t.Errorf("budget %d: %s holds %v", budget, dir, left)
			}
		}
	}
}

// Case 19: the context ends from inside the source.
func TestStreamVMDK_theContextEndsInTheMiddle(t *testing.T) {
	l := multi4(300)
	points := map[string]int64{
		"the header":        0,
		"the GD":            l.gd * vmdkSector,
		"the GT":            l.gt[0] * vmdkSector,
		"the second marker": l.markers[1],
		"the second grain":  l.markers[1] + vmdkMarkerSize,
		"the last marker":   l.markers[3],
		"the EOS":           l.eos,
		"the zeros":         l.eos + vmdkSector,
		"the second window": l.eos + vmdkSector + vmdkReadBuffer,
	}
	for name, at := range points {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			spy := &spySource{r: bytes.NewReader(l.data)}
			spy.hook = func(off int64, n int) {
				if off <= at && at < off+int64(n) {
					cancel()
				}
			}
			dst := filepath.Join(t.TempDir(), "disk.vhd")
			err := streamVMDKToVHD(ctx, spy, int64(len(l.data)), dst, 1<<30)
			if fmt.Sprint(err) != context.Canceled.Error() || !errors.Is(err, context.Canceled) {
				t.Errorf("error = %v, want context.Canceled itself", err)
			}
			if _, e := os.Stat(dst); !errors.Is(e, os.ErrNotExist) {
				t.Errorf("disk.vhd left behind (stat: %v)", e)
			}
		})
	}
}

func TestStreamVMDK_anEndedContextLeavesNoFolder(t *testing.T) {
	l := multi4(0)
	path := filepath.Join(t.TempDir(), "ctx.vmdk")
	if err := os.WriteFile(path, l.data, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if e := f.Close(); e != nil {
			t.Error(e)
		}
	}()
	p := realPlugin(t)
	p.sze.workDir = t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	out := t.TempDir()
	ex, err := p.extractStreamVMDK(ctx, f, int64(len(l.data)), path, out, openLimits)
	if !errors.Is(err, context.Canceled) || errors.Is(err, plugins.ErrArchiveAnomaly) || len(ex.Skipped) != 0 {
		t.Errorf("%+v, error %v, want context.Canceled only", ex, err)
	}
	for _, dir := range []string{out, p.sze.workDir} {
		if left := entriesOf(t, dir); len(left) != 0 {
			t.Errorf("%s holds %v", dir, left)
		}
	}
}

// The host's failures: no destination to create, a partial disk that cannot be
// removed, and the folder of the plugin gone.
func TestStreamVMDK_hostFailures(t *testing.T) {
	data := multi4(0).data
	t.Run("destination in a missing folder", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), "missing", "disk.vhd")
		err := streamVMDKToVHD(t.Context(), bytes.NewReader(data), int64(len(data)), dst, 1<<30)
		if err == nil || errors.Is(err, plugins.ErrArchiveAnomaly) || !errors.Is(err, os.ErrNotExist) {
			t.Errorf("error = %v, want a plain not-exist error", err)
		}
	})
	t.Run("destination that exists", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), "disk.vhd")
		if err := os.WriteFile(dst, []byte("mine"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := streamVMDKToVHD(t.Context(), bytes.NewReader(data), int64(len(data)), dst, 1<<30)
		if !errors.Is(err, os.ErrExist) || errors.Is(err, plugins.ErrArchiveAnomaly) {
			t.Errorf("error = %v, want a plain exist error", err)
		}
		if b, e := os.ReadFile(filepath.Clean(dst)); e != nil || string(b) != "mine" {
			t.Errorf("the existing file became %q (%v)", b, e)
		}
	})
	t.Run("partial disk that cannot be removed", func(t *testing.T) {
		bad := bytes.Clone(data)
		l := multi4(0)
		twPut().PutUint32(bad[l.markers[3]+8:], 5)
		dst := filepath.Join(t.TempDir(), "disk.vhd")
		spy := &spySource{r: bytes.NewReader(bad)}
		spy.hook = func(off int64, _ int) {
			if off != l.markers[3] {
				return
			}
			// The open file goes away and a folder with a file takes its name:
			// the removal after the failure then fails too.
			if e := os.Remove(dst); e != nil {
				t.Error(e)
			}
			if e := os.Mkdir(dst, 0o700); e != nil {
				t.Error(e)
			}
			if e := os.WriteFile(filepath.Join(dst, "keep"), nil, 0o600); e != nil {
				t.Error(e)
			}
		}
		err := streamVMDKToVHD(t.Context(), spy, int64(len(bad)), dst, 1<<30)
		if !errors.Is(err, plugins.ErrArchiveAnomaly) || !strings.Contains(err.Error(), "cannot remove the partial virtual disk") {
			t.Errorf("error = %v, want the anomaly joined with the failure to remove", err)
		}
	})
	t.Run("work directory missing", func(t *testing.T) {
		p := realPlugin(t)
		p.sze.workDir = filepath.Join(t.TempDir(), "gone")
		path := filepath.Join(t.TempDir(), "wd.vmdk")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := p.ExtractFile(path, t.TempDir(), openLimits)
		if err == nil || errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, plugins.ErrUnsupportedFormat) {
			t.Errorf("error = %v, want the plain failure of the host", err)
		}
	})
}

// Case 20: what isStreamVMDK recognises.
func TestIsStreamVMDK_everyField(t *testing.T) {
	le := byteorder.LittleEndian
	base := func() []byte { return multi4(0).data[:vmdkHeaderSize] }
	cases := map[string]struct {
		patch func(b []byte)
		want  bool
	}{
		"valid":               {func([]byte) {}, true},
		"flags 0x30001":       {func(b []byte) { le.PutUint32(b[8:], 0x30001) }, true},
		"flags 0x30000":       {func(b []byte) { le.PutUint32(b[8:], 0x30000) }, true},
		"flags 0xFFFFFFFF":    {func(b []byte) { le.PutUint32(b[8:], ^uint32(0)) }, true},
		"no bit 16":           {func(b []byte) { le.PutUint32(b[8:], 0x20003) }, false},
		"no bit 17":           {func(b []byte) { le.PutUint32(b[8:], 0x10003) }, false},
		"neither":             {func(b []byte) { le.PutUint32(b[8:], 0x3) }, false},
		"compression 0":       {func(b []byte) { le.PutUint16(b[77:], 0) }, false},
		"compression 2":       {func(b []byte) { le.PutUint16(b[77:], 2) }, false},
		"compression 257":     {func(b []byte) { le.PutUint16(b[77:], 257) }, false},
		"version 0":           {func(b []byte) { le.PutUint32(b[4:], 0) }, false},
		"version 1":           {func(b []byte) { le.PutUint32(b[4:], 1) }, true},
		"version 2":           {func(b []byte) { le.PutUint32(b[4:], 2) }, true},
		"version 4":           {func(b []byte) { le.PutUint32(b[4:], 4) }, false},
		"version 2^32-1":      {func(b []byte) { le.PutUint32(b[4:], ^uint32(0)) }, false},
		"magic lower case":    {func(b []byte) { copy(b, "kdmv") }, false},
		"magic VMDK":          {func(b []byte) { copy(b, "VMDK") }, false},
		"magic COWD":          {func(b []byte) { copy(b, "COWD") }, false},
		"last magic byte":     {func(b []byte) { b[3] = 'W' }, false},
		"first magic byte":    {func(b []byte) { b[0] = 'L' }, false},
		"flags past the 79th": {func(b []byte) { le.PutUint16(b[79:], 0xFFFF) }, true},
	}
	for name, c := range cases {
		b := base()
		c.patch(b)
		if got := isStreamVMDK(b); got != c.want {
			t.Errorf("%s: isStreamVMDK() = %v, want %v", name, got, c.want)
		}
	}
	for _, n := range []int{0, 1, 4, 77, 78} {
		if isStreamVMDK(base()[:n]) {
			t.Errorf("%d bytes: recognised", n)
		}
	}
	if !isStreamVMDK(append(base(), make([]byte, 4096)...)) || isStreamVMDK(nil) {
		t.Error("longer head or nil head")
	}
}

// Footers of a GD_AT_END file: every field compared, each alone.
func TestStreamVMDK_everyFooterField(t *testing.T) {
	r := newRejector(t)
	le := byteorder.LittleEndian
	build := func() twLayout {
		return twImage{capacity: tcCapacity, grain: tcGrain, grains: multiGrains(4), vmware: true}.build()
	}
	field := func(off int, v uint64, width int) func() []byte {
		return func() []byte {
			l := build()
			at := int(l.footer) + off
			switch width {
			case 2:
				le.PutUint16(l.data[at:], uint16(min(v, math.MaxUint16)))
			case 4:
				le.PutUint32(l.data[at:], uint32(min(v, math.MaxUint32)))
			default:
				le.PutUint64(l.data[at:], v)
			}
			return l.data
		}
	}
	marker := func(off int, v uint64, width int) func() []byte {
		return func() []byte {
			l := build()
			at := int(l.footer) - vmdkSector + off
			if width == 4 {
				le.PutUint32(l.data[at:], uint32(min(v, math.MaxUint32)))
			} else {
				le.PutUint64(l.data[at:], v)
			}
			return l.data
		}
	}
	r.table(t, map[string]func() []byte{
		"footer version":          field(4, 2, 4),
		"footer flags":            field(8, twFlagsQemu, 4),
		"footer flags, one bit":   field(8, twFlagsVMw|1<<20, 4),
		"footer capacity":         field(12, tcCapacity+tcGrain, 8),
		"footer capacity less":    field(12, tcCapacity-1, 8),
		"footer grain":            field(20, 64, 8),
		"footer GTEs":             field(44, 256, 4),
		"footer compression":      field(77, 0, 2),
		"footer magic":            field(0, 0, 4),
		"footer GD at end":        field(56, vmdkGDAtEnd, 8),
		"footer GD zero":          field(56, 0, 8),
		"footer GD out of file":   field(56, 1<<40, 8),
		"footer GD in the header": field(56, 0, 8),
		"marker value 2":          marker(0, 2, 8),
		"marker value 0":          marker(0, 0, 8),
		"marker size 1":           marker(8, 1, 4),
		"marker type 2":           marker(12, vmdkMarkerGD, 4),
		"marker type 0":           marker(12, 0, 4),
		"no room for a footer": func() []byte {
			return build().data[:3*vmdkSector]
		},
		"one sector too short for the footer": func() []byte { return build().data[:vmdkHeaderSize+3*vmdkSector-1] },
		"EOS value":                           func() []byte { l := build(); l.put64(l.eos, 1); return l.data },
		"EOS type":                            func() []byte { l := build(); l.put32(l.eos+vmdkMarkerSize, 1); return l.data },
		"EOS size":                            func() []byte { l := build(); l.put32(l.eos+8, 1); return l.data },
		"EOS marker 15th byte":                func() []byte { l := build(); l.data[l.eos+15] = 1; return l.data },
		"data after the EOS":                  func() []byte { return append(build().data, 0) },
	})
	if _, err := convert(t, t.Context(), build().data, 1<<30); err != nil {
		t.Errorf("unchanged: %v", err)
	}
}

// Case 21: the footer against a real VHD, and opened by 7z.
func TestVHDFixedFooter_againstARealVHDAndOpenedBy7z(t *testing.T) {
	theirsFile, err := os.ReadFile(unpackVHD(t))
	if err != nil {
		t.Fatal(err)
	}
	theirs := theirsFile[len(theirsFile)-vhdFooterSize:]
	be := byteorder.BigEndian
	diskSize := be.Uint64(theirs[48:])
	ours := vhdFixedFooter(diskSize)
	for _, f := range []struct {
		name     string
		from, to int
	}{{"cookie", 0, 8}, {"features", 8, 12}, {"version", 12, 16}, {"original size", 40, 48}, {"current size", 48, 56}, {"geometry", 56, 60}} {
		if !bytes.Equal(ours[f.from:f.to], theirs[f.from:f.to]) {
			t.Errorf("%s: % x, the real footer has % x", f.name, ours[f.from:f.to], theirs[f.from:f.to])
		}
	}
	disk := make([]byte, 1<<20, 1<<20+vhdFooterSize)
	l := twImage{capacity: soCapacity, grain: tcGrain, gen: sampleGrains(t, streamOptimizedBytes(t))}.build()
	copy(disk, vhdOf(t, l.data)[:soCapacity*vmdkSector])
	f := vhdFixedFooter(uint64(len(disk)))
	path := filepath.Join(t.TempDir(), "made.vhd")
	if err := os.WriteFile(path, append(disk, f[:]...), 0o600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	ex, err := realPlugin(t).ExtractFile(path, out, openLimits)
	if got := membersOf(t, out, ex.Files); err != nil || !slices.Equal(got, []string{"folder/test2", "folder/test3", "test1"}) {
		t.Errorf("7z on a VHD made by vhdFixedFooter: %v, error %v", got, err)
	}
}

func TestVHDFixedFooter_checksumOfThreeSizes(t *testing.T) {
	be := byteorder.BigEndian
	for _, size := range []uint64{1 << 20, 127 << 30, 2 << 40, 512, 3 << 29} {
		f := vhdFixedFooter(size)
		var sum uint32
		for i, v := range f {
			if i < 64 || i >= 68 {
				sum += uint32(v)
			}
		}
		if be.Uint32(f[64:]) != ^sum || be.Uint64(f[40:]) != size || be.Uint64(f[48:]) != size {
			t.Errorf("%d: checksum %#x (want %#x), sizes %d/%d", size, be.Uint32(f[64:]), ^sum, be.Uint64(f[40:]), be.Uint64(f[48:]))
		}
		if !bytes.Equal(f[68:], make([]byte, vhdFooterSize-68)) {
			t.Errorf("%d: non-zero bytes after the checksum", size)
		}
	}
}

// The budget counts every inflated byte, the zero grains too: a file of many of
// them stops early, and a budget of nothing does not even make the folder.
func TestStreamVMDK_zeroGrainsCountForTheBudget(t *testing.T) {
	const grains = 200
	zero := make([]byte, tcGrainBytes)
	gs := make([]twGrain, grains)
	for i := range gs {
		gs[i] = twGrain{lba: int64(i) * tcGrain, data: zero}
	}
	l := twImage{capacity: grains * tcGrain, grain: tcGrain, grains: gs}.build()
	path := filepath.Join(t.TempDir(), "zeros.vmdk")
	if err := os.WriteFile(path, l.data, 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "all.vhd")
	if err := streamVMDKToVHD(t.Context(), bytes.NewReader(l.data), int64(len(l.data)), dst, grains*tcGrainBytes); err != nil {
		t.Fatalf("a budget of every grain of the stream: %v", err)
	}
	spy := &spySource{r: bytes.NewReader(l.data)}
	var furthest int64
	spy.hook = func(off int64, _ int) { furthest = max(furthest, off) }
	dst = filepath.Join(t.TempDir(), "disk.vhd")
	if err := streamVMDKToVHD(t.Context(), spy, int64(len(l.data)), dst, 16*tcGrainBytes); !errors.Is(err, errVMDKOverBudget) {
		t.Fatalf("error = %v, want errVMDKOverBudget", err)
	}
	if furthest > l.markers[17] {
		t.Errorf("read up to offset %d, the 18th grain is at %d: the budget did not stop the stream", furthest, l.markers[17])
	}
	p := realPlugin(t)
	p.sze.workDir = t.TempDir()
	limits := openLimits
	limits.MaxTotalSize = tcGrainBytes
	out := t.TempDir()
	ex, err := p.ExtractFile(path, out, limits)
	want := []datamodel.NotAnalyzedFile{{FileName: "zeros.vmdk", Reason: datamodel.NotAnalyzedExtractLimit}}
	if err != nil || !slices.Equal(ex.Skipped, want) || ex.SkippedCount != 1 {
		t.Errorf("%+v, error %v, want one extract-limit entry", ex, err)
	}
	for _, dir := range []string{out, p.sze.workDir} {
		if left := entriesOf(t, dir); len(left) != 0 {
			t.Errorf("%s holds %v", dir, left)
		}
	}
}

func TestStreamVMDK_noBudgetMakesNoFolder(t *testing.T) {
	l := multi4(0)
	path := filepath.Join(t.TempDir(), "nobudget.vmdk")
	if err := os.WriteFile(path, l.data, 0o600); err != nil {
		t.Fatal(err)
	}
	p := realPlugin(t)
	p.sze.workDir = filepath.Join(t.TempDir(), "never-created")
	for name, tt := range map[string]struct {
		edit    func(*plugins.ExtractLimits)
		reached plugins.LimitsReached
	}{
		"no total":  {func(l *plugins.ExtractLimits) { l.MaxTotalSize = 0 }, plugins.LimitsReached{Size: true}},
		"no files":  {func(l *plugins.ExtractLimits) { l.MaxFiles = 0 }, plugins.LimitsReached{Files: true}},
		"negative":  {func(l *plugins.ExtractLimits) { l.MaxTotalSize = -1 }, plugins.LimitsReached{Size: true}},
		"both zero": {func(l *plugins.ExtractLimits) { l.MaxTotalSize, l.MaxFiles = 0, 0 }, plugins.LimitsReached{Files: true, Size: true}},
	} {
		t.Run(name, func(t *testing.T) {
			limits := openLimits
			tt.edit(&limits)
			ex, err := p.ExtractFile(path, t.TempDir(), limits)
			want := []datamodel.NotAnalyzedFile{{FileName: "nobudget.vmdk", Reason: datamodel.NotAnalyzedExtractLimit}}
			if err != nil || !slices.Equal(ex.Skipped, want) || ex.SkippedCount != 1 || ex.LimitsReached != tt.reached {
				t.Errorf("%+v, error %v, want one extract-limit entry with %+v and no staging failure", ex, err, tt.reached)
			}
		})
	}
}

// Header rules alone: an empty disk has no grain to fail for another reason,
// so a value out of bounds is the only thing to refuse.
func TestStreamVMDK_headerValuesAloneOnAnEmptyDisk(t *testing.T) {
	r := newRejector(t)
	le := byteorder.LittleEndian
	empty := func() twLayout { return twImage{capacity: tcCapacity, grain: tcGrain}.build() }
	maxCap := uint64(vmdkMaxCapacity / vmdkSector)
	big := func() twLayout {
		return twImage{capacity: vmdkMaxCapacity / vmdkSector, grain: vmdkMaxGrainSectors}.build()
	}
	put := func(base func() twLayout, off int, v uint64) func() []byte {
		return func() []byte { l := base(); le.PutUint64(l.data[off:], v); return l.data }
	}
	r.table(t, map[string]func() []byte{
		"capacity 0":               put(empty, 12, 0),
		"capacity 2^63":            put(empty, 12, 1<<63),
		"capacity just over 2 TiB": put(big, 12, maxCap+1),
		"capacity 2^40":            put(big, 12, 1<<40),
		"grain 0":                  put(empty, 20, 0),
		"grain 1":                  put(empty, 20, 1),
		"grain 2":                  put(empty, 20, 2),
		"grain 4":                  put(empty, 20, 4),
		"grain 7":                  put(empty, 20, 7),
		"grain 12":                 put(empty, 20, 12),
		"grain 24":                 put(empty, 20, 24),
		"grain 2047":               put(empty, 20, 2047),
		"grain 4096":               put(empty, 20, 4096),
		"grain 2^63":               put(empty, 20, 1<<63),
		"overhead 0":               put(empty, 64, 0),
		"overhead past the file": func() []byte {
			l := empty()
			le.PutUint64(l.data[64:], uint64(len(l.data)/vmdkSector)+1)
			return l.data
		},
		"overhead 2^63":  put(empty, 64, 1<<63),
		"GD at sector 0": put(empty, 56, 0),
		"GD past the file": func() []byte {
			l := empty()
			le.PutUint64(l.data[56:], uint64(len(l.data)/vmdkSector)+1)
			return l.data
		},
		"rGD at sector 0": put(empty, 48, 0),
		"rGD past the file": func() []byte {
			l := empty()
			le.PutUint64(l.data[48:], uint64(len(l.data)/vmdkSector)+1)
			return l.data
		},
		"numGTEsPerGT 0":    func() []byte { l := empty(); le.PutUint32(l.data[44:], 0); return l.data },
		"numGTEsPerGT 1024": func() []byte { l := empty(); le.PutUint32(l.data[44:], 1024); return l.data },
		"the GD one entry short": func() []byte {
			l := twImage{capacity: 129 * tcPerGT, grain: 8}.build()
			return l.data[:(l.gd+1)*vmdkSector+0]
		},
		"a header of 511 bytes":     func() []byte { return empty().data[:511] },
		"a header of 78 bytes":      func() []byte { return empty().data[:78] },
		"a file of a single sector": func() []byte { return empty().data[:vmdkSector] },
	})
	for name, build := range map[string]func() []byte{
		"capacity 2 TiB": func() []byte { return big().data },
		"grain 8":        func() []byte { return twImage{capacity: 64, grain: 8}.build().data },
		"grain 2048":     func() []byte { return twImage{capacity: 4096, grain: 2048}.build().data },
		"capacity 1":     func() []byte { return twImage{capacity: 1, grain: 8}.build().data },
		"overhead at the very end": func() []byte {
			l := twImage{capacity: tcCapacity, grain: tcGrain}.build()
			le.PutUint64(l.data[64:], uint64(len(l.data)/vmdkSector))
			return l.data
		},
		"GD in the last sector": func() []byte {
			l := twImage{capacity: tcCapacity, grain: tcGrain}.build()
			le.PutUint64(l.data[56:], uint64(len(l.data)/vmdkSector)-1)
			return l.data
		},
	} {
		t.Run("accepted/"+name, func(t *testing.T) {
			if _, err := convert(t, t.Context(), build(), 1<<30); err != nil {
				t.Errorf("error = %v, want none", err)
			}
		})
	}
}

// failAt fails the reads that start at off, as the host would.
type failAt struct {
	r   *bytes.Reader
	off int64
}

func (f failAt) ReadAt(p []byte, off int64) (int, error) {
	if off == f.off {
		return 0, os.ErrPermission
	}
	return f.r.ReadAt(p, off)
}

// A failure met only by the zlib reader is the host's, not damage of the grain.
func TestStreamVMDK_aHostFailureInsideAGrainIsTheHosts(t *testing.T) {
	l := multi4(0)
	dst := filepath.Join(t.TempDir(), "disk.vhd")
	src := failAt{r: bytes.NewReader(l.data), off: l.markers[1] + vmdkMarkerSize}
	err := streamVMDKToVHD(t.Context(), src, int64(len(l.data)), dst, 1<<30)
	if !errors.Is(err, os.ErrPermission) || errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Errorf("error = %v, want ErrPermission, no anomaly", err)
	}
	if _, e := os.Stat(dst); !errors.Is(e, os.ErrNotExist) {
		t.Errorf("disk.vhd left behind (stat: %v)", e)
	}
}

// A file that shrank after the core measured it: reads come back short. With
// zero grains only, the buffers a short read leaves are zero too, so only the
// short read itself tells.
func TestStreamVMDK_aFileThatShrankIsDamaged(t *testing.T) {
	zero := make([]byte, tcGrainBytes)
	files := map[string]twLayout{
		"data":       multi4(2),
		"zero grain": twImage{capacity: tcCapacity, grain: tcGrain, grains: []twGrain{{lba: 0, data: zero}}, eosPad: 2}.build(),
		"empty":      twImage{capacity: tcCapacity, grain: tcGrain, eosPad: 2}.build(),
	}
	for name, l := range files {
		for _, extra := range []int{1, vmdkSector, 3 * vmdkSector, 1 << 20} {
			dst := filepath.Join(t.TempDir(), "disk.vhd")
			err := streamVMDKToVHD(t.Context(), bytes.NewReader(l.data), int64(len(l.data)+extra), dst, 1<<30)
			if !errors.Is(err, plugins.ErrArchiveAnomaly) {
				t.Errorf("%s, %d bytes missing: error = %v, want an anomaly", name, extra, err)
			}
		}
	}
}
