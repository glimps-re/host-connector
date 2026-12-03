//go:build linux

package main

import (
	"bytes"
	"compress/zlib"
	byteorder "encoding/binary"
	"io"
	"maps"
	"math"
	"slices"
	"testing"
)

// The test writer of stream-optimized VMDK files, in the two layouts met in
// the field: qemu (redundant tables before the grains, a zero sector for EOS)
// and VMware (GD_AT_END: tables, directory and footer after the grains).

const (
	twSector    = vmdkSector
	twRGDSector = 21
	twFlagsQemu = 0x30003
	twFlagsVMw  = 0x30001
)

type twGrain struct {
	lba  int64  // sectors
	data []byte // deflated as given: a whole grain, or the bytes left to capacity
	raw  []byte // stored as is when set (a hand-made zlib stream)
}

// twHidden is a grain written inside the skipped content of a metadata marker,
// after the grain number after of the stream; the GD points to it when ref.
type twHidden struct {
	after int
	g     twGrain
	ref   bool
}

type twImage struct {
	capacity, grain int64 // sectors
	vmware          bool
	grains          []twGrain
	gen             func(lba int64) []byte // grains when grains is nil; nil = a hole
	gteOne          []int64                // LBAs whose GTE is 1 (zero grain, no marker)
	eosPad          int                    // zero sectors after the EOS (qemu form)
	hidden          []twHidden
}

type twLayout struct {
	data      []byte
	gd, rgd   int64           // sectors
	gt, rgt   map[int64]int64 // GDE index -> sector
	markers   []int64         // byte offset of each grain marker, in stream order
	eos       int64           // byte offset of the EOS marker
	footer    int64           // byte offset of the footer header (VMware)
	overHead  int64           // sectors
	numGDEs   int64
	grainSecs int64
	hiddenAt  []int64 // sector of the marker of each hidden grain
}

// toU32, toU64 and toByte convert a size or an offset of the test data, which
// is never negative nor out of range.
func toU32[T int | int64](v T) uint32 { return uint32(min(max(int64(v), 0), math.MaxUint32)) }
func toU64(v int64) uint64            { return uint64(max(v, 0)) }
func toU16(v int) uint16              { return uint16(min(max(v, 0), math.MaxUint16)) }
func toByte(v int) byte               { return byte(min(max(v, 0), math.MaxUint8)) }

func twPut() byteorder.ByteOrder { return byteorder.LittleEndian }

func deflateGrain(data []byte) []byte {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		panic(err)
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// storedZlib is a zlib stream of data in blocks stored raw, the last one
// final, with checksum: its length is 6 + 5×blocks + len(data).
func storedZlib(data []byte, blocks int) []byte {
	out := []byte{0x78, 0x01}
	per := len(data) / blocks
	for i := range blocks {
		part := data[i*per : (i+1)*per]
		if i == blocks-1 {
			part = data[i*per:]
		}
		final := byte(0)
		if i == blocks-1 {
			final = 1
		}
		if len(part) > math.MaxUint16 {
			panic("a stored block holds 65535 bytes at most")
		}
		out = append(out, final)
		out = byteorder.LittleEndian.AppendUint16(out, toU16(len(part)))
		out = byteorder.LittleEndian.AppendUint16(out, ^toU16(len(part)))
		out = append(out, part...)
	}
	var sum [4]byte
	byteorder.BigEndian.PutUint32(sum[:], adler32Of(data))
	return append(out, sum[:]...)
}

// storedZlibPlusOne is storedZlib with an empty static block before the first
// stored one: the block header then costs a byte more, 7 + 5×blocks + len(data).
func storedZlibPlusOne(data []byte, blocks int) []byte {
	plain := storedZlib(data, blocks)
	out := append([]byte{0x78, 0x01, 0x02, 0x00}, plain[3:]...)
	if blocks == 1 {
		out[3] = 0x04
	}
	return out
}

func adler32Of(data []byte) uint32 {
	a, b := uint32(1), uint32(0)
	for _, v := range data {
		a = (a + uint32(v)) % 65521
		b = (b + a) % 65521
	}
	return b<<16 | a
}

func patterned(n int, seed byte) []byte {
	b := make([]byte, n)
	x := uint32(seed)*2654435761 + 1
	for i := range b {
		x = x*1664525 + 1013904223
		b[i] = byte(x>>24) | 1
		if i%97 < 40 {
			b[i] = seed | 1
		}
	}
	return b
}

func sectorsFor(n int64) int64 { return (n + twSector - 1) / twSector }

func alignUp(v, to int64) int64 { return (v + to - 1) / to * to }

func (im twImage) stored() []twGrain {
	if im.grains != nil || im.gen == nil {
		return im.grains
	}
	var out []twGrain
	for lba := int64(0); lba < im.capacity; lba += im.grain {
		if d := im.gen(lba); d != nil {
			out = append(out, twGrain{lba: lba, data: d})
		}
	}
	return out
}

func (im twImage) build() twLayout {
	le := twPut()
	grains := im.stored()
	perGT := im.grain * vmdkGTEsPerGT
	lay := twLayout{
		gt: map[int64]int64{}, rgt: map[int64]int64{},
		numGDEs: (im.capacity + perGT - 1) / perGT, grainSecs: im.grain,
	}
	usedSet := map[int64]bool{}
	for _, g := range grains {
		usedSet[g.lba/perGT] = true
	}
	for _, lba := range im.gteOne {
		usedSet[lba/perGT] = true
	}
	for _, h := range im.hidden {
		if h.ref {
			usedSet[h.g.lba/perGT] = true
		}
	}
	used := slices.Sorted(maps.Keys(usedSet))
	gdSectors := sectorsFor(lay.numGDEs * 4)
	var head int64
	if im.vmware {
		head = 21
	} else {
		lay.rgd = twRGDSector
		next := lay.rgd + gdSectors
		for _, g := range used {
			lay.rgt[g] = next
			next += vmdkGTSectors
		}
		lay.gd = next
		next += gdSectors
		for _, g := range used {
			lay.gt[g] = next
			next += vmdkGTSectors
		}
		head = next
	}
	lay.overHead = alignUp(head, im.grain)
	var body bytes.Buffer
	pos := lay.overHead
	gte := map[int64][]uint32{}
	entries := func(g int64) []uint32 {
		if gte[g] == nil {
			gte[g] = make([]uint32, vmdkGTEsPerGT)
		}
		return gte[g]
	}
	encode := func(g twGrain) []byte {
		data := g.raw
		if data == nil {
			data = deflateGrain(g.data)
		}
		m := make([]byte, vmdkMarkerSize, vmdkMarkerSize+len(data))
		le.PutUint64(m, toU64(g.lba))
		le.PutUint32(m[8:], toU32(len(data)))
		m = append(m, data...)
		return append(m, make([]byte, alignUp(int64(len(m)), twSector)-int64(len(m)))...)
	}
	meta := func(val uint64, typ uint32) {
		var m [twSector]byte
		le.PutUint64(m[:], val)
		le.PutUint32(m[12:], typ)
		body.Write(m[:])
		pos++
	}
	for i, g := range grains {
		enc := encode(g)
		lay.markers = append(lay.markers, pos*twSector)
		body.Write(enc)
		entries(g.lba / perGT)[g.lba/im.grain%vmdkGTEsPerGT] = toU32(pos)
		pos += int64(len(enc)) / twSector
		for _, h := range im.hidden {
			if h.after != i {
				continue
			}
			henc := encode(h.g)
			meta(uint64(len(henc)/twSector), vmdkMarkerGT)
			lay.hiddenAt = append(lay.hiddenAt, pos)
			if h.ref {
				entries(h.g.lba / perGT)[h.g.lba/im.grain%vmdkGTEsPerGT] = toU32(pos)
			}
			body.Write(henc)
			pos += int64(len(henc)) / twSector
		}
	}
	for _, lba := range im.gteOne {
		entries(lba / perGT)[lba/im.grain%vmdkGTEsPerGT] = 1
	}
	gtBytes := func(g int64) []byte {
		b := make([]byte, vmdkGTBytes)
		for i, v := range entries(g) {
			le.PutUint32(b[i*4:], v)
		}
		return b
	}
	gdBytes := func(tables map[int64]int64) []byte {
		b := make([]byte, gdSectors*twSector)
		for g, s := range tables {
			le.PutUint32(b[g*4:], toU32(s))
		}
		return b
	}
	if im.vmware {
		for _, g := range used {
			meta(vmdkGTSectors, vmdkMarkerGT)
			lay.gt[g] = pos
			body.Write(gtBytes(g))
			pos += vmdkGTSectors
		}
		meta(toU64(gdSectors), vmdkMarkerGD)
		lay.gd = pos
		body.Write(gdBytes(lay.gt))
		pos += gdSectors
		meta(1, vmdkMarkerFooter)
		lay.footer = pos * twSector
		body.Write(make([]byte, twSector))
		pos++
	}
	lay.eos = pos * twSector
	body.Write(make([]byte, (1+int64(im.eosPad))*twSector))
	total := pos + 1 + int64(im.eosPad)
	data := make([]byte, total*twSector)
	copy(data[lay.overHead*twSector:], body.Bytes())
	copy(data[twSector:], "# Disk DescriptorFile\nversion=1\ncreateType=\"streamOptimized\"\n")
	hdr := data[:twSector]
	copy(hdr, "KDMV")
	le.PutUint32(hdr[4:], 3)
	flags := uint32(twFlagsQemu)
	if im.vmware {
		flags = twFlagsVMw
	}
	le.PutUint32(hdr[8:], flags)
	le.PutUint64(hdr[12:], toU64(im.capacity))
	le.PutUint64(hdr[20:], toU64(im.grain))
	le.PutUint64(hdr[28:], 1)
	le.PutUint64(hdr[36:], 20)
	le.PutUint32(hdr[44:], vmdkGTEsPerGT)
	le.PutUint64(hdr[64:], toU64(lay.overHead))
	hdr[73], hdr[74], hdr[75], hdr[76] = '\n', ' ', '\r', '\n'
	le.PutUint16(hdr[77:], vmdkDeflate)
	if im.vmware {
		copy(data[lay.footer:], hdr)
		le.PutUint64(data[lay.footer+56:], toU64(lay.gd))
		le.PutUint64(hdr[56:], vmdkGDAtEnd)
	} else {
		le.PutUint64(hdr[48:], toU64(lay.rgd))
		le.PutUint64(hdr[56:], toU64(lay.gd))
		for _, g := range used {
			copy(data[lay.rgt[g]*twSector:], gtBytes(g))
			copy(data[lay.gt[g]*twSector:], gtBytes(g))
		}
		copy(data[lay.rgd*twSector:], gdBytes(lay.rgt))
		copy(data[lay.gd*twSector:], gdBytes(lay.gt))
	}
	lay.data = data
	return lay
}

// gteOff is the offset of the entry of the grain number g (lba / grain) in its
// GT, and in its redundant copy when redundant.
func (l twLayout) gteOff(g int64, redundant bool) int64 {
	tables := l.gt
	if redundant {
		tables = l.rgt
	}
	return tables[g/vmdkGTEsPerGT]*twSector + g%vmdkGTEsPerGT*4
}

// setGTE sets the entry of grain number g in the GT and in the rGT.
func (l twLayout) setGTE(g int64, v uint32) {
	twPut().PutUint32(l.data[l.gteOff(g, false):], v)
	if len(l.rgt) != 0 {
		twPut().PutUint32(l.data[l.gteOff(g, true):], v)
	}
}

func (l twLayout) put64(off int64, v uint64) { twPut().PutUint64(l.data[off:], v) }
func (l twLayout) put32(off int64, v uint32) { twPut().PutUint32(l.data[off:], v) }

// spySource counts what is read and runs hook before each read.
type spySource struct {
	r     io.ReaderAt
	total int64
	reads int
	hook  func(off int64, n int)
}

func (s *spySource) ReadAt(p []byte, off int64) (int, error) {
	s.reads++
	if s.hook != nil {
		s.hook(off, len(p))
	}
	n, err := s.r.ReadAt(p, off)
	s.total += int64(n)
	return n, err
}

// sampleGrains returns the two grains of the qemu sample, deflated apart from
// the sample's own bytes, as a generator for twImage.
func sampleGrains(t testing.TB, sample []byte) func(lba int64) []byte {
	t.Helper()
	read := func(sector int64) []byte {
		off := sector * twSector
		size := int64(twPut().Uint32(sample[off+8:]))
		zr, err := zlib.NewReader(bytes.NewReader(sample[off+vmdkMarkerSize : off+vmdkMarkerSize+size]))
		if err != nil {
			t.Fatal(err)
		}
		out := make([]byte, 128*twSector)
		if _, err = io.ReadFull(zr, out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	g0, g1 := read(128), read(130)
	return func(lba int64) []byte {
		switch lba {
		case 0:
			return g0
		case 128:
			return g1
		}
		return nil
	}
}
