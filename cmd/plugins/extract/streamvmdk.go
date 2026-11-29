//go:build linux

package main

import (
	"bufio"
	"compress/zlib"
	"context"
	byteorder "encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"

	"github.com/glimps-re/host-connector/internal/extractrule"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

const (
	vmdkHeaderSize      = 512
	vmdkMaxGrainSectors = 2048
	vmdkGTEsPerGT       = 512
	vmdkMaxCapacity     = int64(2) << 40 // bytes
	vmdkDeflateSlack    = 4096
	vmdkGDAtEnd         = ^uint64(0)
	vhdFooterSize       = 512

	vmdkSector        = 512
	vmdkMagic         = 0x564D444B // "KDMV"
	vmdkMinGrain      = 8
	vmdkGTBytes       = vmdkGTEsPerGT * 4
	vmdkGTSectors     = vmdkGTBytes / vmdkSector
	vmdkMarkerSize    = 12
	vmdkMetaSize      = 16
	vmdkFlagRedundant = 1 << 1
	vmdkFlagCompress  = 1 << 16
	vmdkFlagMarkers   = 1 << 17
	vmdkDeflate       = 1
	// vmdkSniffSize is how many bytes of the header isStreamVMDK reads: up to
	// compressAlgorithm.
	vmdkSniffSize = 79

	vmdkMarkerEOS    = 0
	vmdkMarkerGT     = 1
	vmdkMarkerGD     = 2
	vmdkMarkerFooter = 3

	// vmdkReadBuffer is the window of the reads of the GD, of the compressed
	// grains and of the zero checks.
	vmdkReadBuffer = 64 << 10
)

// errVMDKOverBudget says that the grains of a stream-optimized VMDK need more
// bytes than the budget left.
var errVMDKOverBudget = errors.New("the grains of the virtual disk exceed the extraction budget")

// errVMDKLayout is the anomaly of a stream-optimized VMDK that breaks a rule of
// its reading: its grain directory and its stream of markers must describe the
// same grains.
var errVMDKLayout = fmt.Errorf("%w: the stream-optimized VMDK is not consistent", plugins.ErrArchiveAnomaly)

// isStreamVMDK tells whether head, the first vmdkHeaderSize bytes of a file, is
// the header of a VMDK sparse extent with compressed grains and markers. It is
// false for a head shorter than vmdkSniffSize bytes.
func isStreamVMDK(head []byte) bool {
	return len(head) >= vmdkSniffSize && isStreamHeader(parseVMDKHeader(head))
}

// isStreamHeader tells whether h is the header of a VMDK sparse extent with
// compressed grains and markers.
func isStreamHeader(h vmdkHeader) bool {
	return h.magic == vmdkMagic && h.version >= 1 && h.version <= 3 &&
		h.flags&(vmdkFlagCompress|vmdkFlagMarkers) == vmdkFlagCompress|vmdkFlagMarkers &&
		h.compress == vmdkDeflate
}

// vmdkHeader is the sparse extent header of a VMDK, little endian, packed.
// Its 64-bit fields are -1 when over math.MaxInt64: out of every bound.
type vmdkHeader struct {
	magic, version, flags uint32
	capacity, grainSize   int64 // sectors
	numGTEsPerGT          uint32
	rgdOffset, gdOffset   int64 // sectors
	gdAtEnd               bool
	overHead              int64 // sectors
	compress              uint16
}

// parseVMDKHeader reads the fields of b, at least vmdkSniffSize bytes.
func parseVMDKHeader(b []byte) vmdkHeader {
	le := byteorder.LittleEndian
	return vmdkHeader{
		magic:        le.Uint32(b[0:]),
		version:      le.Uint32(b[4:]),
		flags:        le.Uint32(b[8:]),
		capacity:     toInt64(le.Uint64(b[12:])),
		grainSize:    toInt64(le.Uint64(b[20:])),
		numGTEsPerGT: le.Uint32(b[44:]),
		rgdOffset:    toInt64(le.Uint64(b[48:])),
		gdOffset:     toInt64(le.Uint64(b[56:])),
		gdAtEnd:      le.Uint64(b[56:]) == vmdkGDAtEnd,
		overHead:     toInt64(le.Uint64(b[64:])),
		compress:     le.Uint16(b[77:]),
	}
}

// toInt64 is v, or -1 when v is over math.MaxInt64.
func toInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return -1
	}
	return int64(v)
}

func vmdkAnomaly(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errVMDKLayout, fmt.Sprintf(format, args...))
}

// streamVMDKToVHD writes the virtual disk held by the stream-optimized VMDK src
// (size bytes) as a sparse fixed VHD at dst, created with 0o600, writing at most
// maxWritten bytes of grains: every inflated byte counts, zero grains included,
// so a file of zero grains costs no more CPU than the budget allows. Errors:
// errVMDKOverBudget; an error wrapping plugins.ErrArchiveAnomaly for a file that breaks a rule of t89 §5.2; a plain
// error for a failure of the host; ctx.Err() when ctx ends. dst is removed on
// any error.
func streamVMDKToVHD(ctx context.Context, src io.ReaderAt, size int64, dst string, maxWritten int64) (err error) {
	s := &streamVMDK{src: &extractrule.HostSource{Ctx: ctx, R: src}, size: size, gtIndex: -1, lastLBA: -1}
	if err = s.readHeader(); err != nil {
		return s.final(err)
	}
	allocated, err := s.tables()
	if err != nil {
		return s.final(err)
	}
	out, err := os.OpenFile(filepath.Clean(dst), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("cannot create the virtual disk: %w", err)
	}
	err = s.stream(out, maxWritten, allocated)
	if err == nil {
		diskSize := s.h.capacity * vmdkSector
		footer := vhdFixedFooter(uint64(max(diskSize, 0)))
		if _, werr := out.WriteAt(footer[:], diskSize); werr != nil {
			err = fmt.Errorf("cannot write the virtual disk: %w", werr)
		}
	}
	if closeErr := out.Close(); closeErr != nil {
		err = errors.Join(err, fmt.Errorf("cannot write the virtual disk: %w", closeErr))
	}
	if err == nil {
		return nil
	}
	err = s.final(err)
	if rmErr := os.Remove(dst); rmErr != nil {
		err = errors.Join(err, fmt.Errorf("cannot remove the partial virtual disk: %w", rmErr))
	}
	return err
}

// streamVMDK is the state of a conversion: the header in force (the footer's
// for a GD_AT_END file), the GT in cache and the buffers, all bounded by the
// constants of the format.
type streamVMDK struct {
	src     *extractrule.HostSource
	size    int64
	h       vmdkHeader
	numGDEs int64
	grain   int64 // bytes

	gtIndex int64
	gt      [vmdkGTBytes]byte

	// Pass B: the LBA of the last grain walked, the grains walked and the
	// bytes they inflate to, zero grains included (they cost CPU all the same).
	lastLBA  int64
	grains   int64
	inflated int64
	rgt      [vmdkGTBytes]byte
	marker   [vmdkMetaSize]byte

	out []byte // one decompressed grain
	lr  io.LimitedReader
	br  *bufio.Reader
	zr  io.ReadCloser
}

// final is err as streamVMDKToVHD returns it: the end of ctx wins, then a
// failure of the host met by a read wins over the anomaly a cut read looks
// like (the zlib decoder reports both the same way).
func (s *streamVMDK) final(err error) error {
	if ctxErr := s.src.Ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if s.src.Err != nil && errors.Is(err, plugins.ErrArchiveAnomaly) {
		return fmt.Errorf("cannot read the virtual disk: %w", s.src.Err)
	}
	return err
}

// readAt reads len(b) bytes at off, which the caller checked are in the file.
func (s *streamVMDK) readAt(b []byte, off int64) error {
	if n, err := s.src.ReadAt(b, off); n < len(b) {
		if err == nil || errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		if s.src.Err != nil {
			return fmt.Errorf("cannot read the virtual disk: %w", s.src.Err)
		}
		// The file shrank under us: the core's identity check makes this damage.
		return vmdkAnomaly("cannot read %d bytes at offset %d: %v", len(b), off, err)
	}
	return nil
}

// inFile tells whether n bytes from sector fit in the file, without overflow.
func (s *streamVMDK) inFile(sector, n int64) bool {
	return sector >= 0 && sector <= s.size/vmdkSector && sector*vmdkSector <= s.size-n
}

func (s *streamVMDK) readHeader() error {
	if s.size < vmdkHeaderSize {
		return vmdkAnomaly("%d bytes, shorter than a header", s.size)
	}
	var b [vmdkHeaderSize]byte
	if err := s.readAt(b[:], 0); err != nil {
		return err
	}
	h := parseVMDKHeader(b[:])
	if !isStreamHeader(h) {
		return vmdkAnomaly("not a stream-optimized header")
	}
	if h.gdAtEnd {
		footer, err := s.readFooter(h)
		if err != nil {
			return err
		}
		h.gdOffset, h.rgdOffset = footer.gdOffset, footer.rgdOffset
	}
	if err := s.checkHeader(h); err != nil {
		return err
	}
	s.h = h
	s.grain = h.grainSize * vmdkSector
	s.out = make([]byte, s.grain)
	return nil
}

func (s *streamVMDK) checkHeader(h vmdkHeader) error {
	switch {
	case h.capacity < 1 || h.capacity > vmdkMaxCapacity/vmdkSector:
		return vmdkAnomaly("capacity of %d sectors", h.capacity)
	case h.grainSize < vmdkMinGrain || h.grainSize > vmdkMaxGrainSectors || h.grainSize&(h.grainSize-1) != 0:
		return vmdkAnomaly("grain of %d sectors", h.grainSize)
	case h.numGTEsPerGT != vmdkGTEsPerGT:
		return vmdkAnomaly("%d entries per grain table", h.numGTEsPerGT)
	case h.overHead < 1 || !s.inFile(h.overHead, 0):
		return vmdkAnomaly("overhead of %d sectors", h.overHead)
	}
	perGT := h.grainSize * vmdkGTEsPerGT
	s.numGDEs = (h.capacity + perGT - 1) / perGT
	if h.gdOffset < 1 || !s.inFile(h.gdOffset, s.numGDEs*4) {
		return vmdkAnomaly("grain directory at sector %d out of the file", h.gdOffset)
	}
	if h.flags&vmdkFlagRedundant != 0 && (h.rgdOffset < 1 || !s.inFile(h.rgdOffset, s.numGDEs*4)) {
		return vmdkAnomaly("redundant grain directory at sector %d out of the file", h.rgdOffset)
	}
	return nil
}

// readFooter checks the end of a GD_AT_END file: a footer marker, a footer
// header that agrees with h and gives the real grain directory, then the
// end-of-stream marker.
func (s *streamVMDK) readFooter(h vmdkHeader) (vmdkHeader, error) {
	const tail = 3 * vmdkSector
	if s.size < vmdkHeaderSize+tail {
		return h, vmdkAnomaly("no room for a footer")
	}
	var b [tail]byte
	if err := s.readAt(b[:], s.size-tail); err != nil {
		return h, err
	}
	if val, size, typ := parseMarker(b[:vmdkMetaSize]); val != 1 || size != 0 || typ != vmdkMarkerFooter {
		return h, vmdkAnomaly("no footer marker at offset %d", s.size-tail)
	}
	f := parseVMDKHeader(b[vmdkSector:])
	if f.magic != vmdkMagic || f.version != h.version || f.flags != h.flags || f.capacity != h.capacity ||
		f.grainSize != h.grainSize || f.numGTEsPerGT != h.numGTEsPerGT || f.compress != h.compress ||
		f.gdAtEnd {
		return h, vmdkAnomaly("the footer does not match the header")
	}
	if !allZero(b[2*vmdkSector : 2*vmdkSector+vmdkMetaSize]) {
		return h, vmdkAnomaly("no end-of-stream marker after the footer")
	}
	return f, nil
}

// gdReader reads the entries of a grain directory forward, through a window.
type gdReader struct {
	s    *streamVMDK
	off  int64
	left int64
	buf  []byte
	pos  int
}

func (s *streamVMDK) newGDReader(sector int64, buf []byte) *gdReader {
	return &gdReader{s: s, off: sector * vmdkSector, left: s.numGDEs * 4, buf: buf[:0]}
}

func (g *gdReader) next() (uint32, error) {
	if g.pos == len(g.buf) {
		n := min(int64(cap(g.buf)), g.left)
		g.buf = g.buf[:n]
		if err := g.s.readAt(g.buf, g.off); err != nil {
			return 0, err
		}
		g.off += n
		g.left -= n
		g.pos = 0
	}
	v := byteorder.LittleEndian.Uint32(g.buf[g.pos:])
	g.pos += 4
	return v, nil
}

// tables is pass A of t89 §5.2: the grain tables the directory points to, in
// strictly increasing, non-overlapping order (so they are read once at most:
// at most the size of the file), their redundant copies identical, and the
// count of the grains they allocate.
func (s *streamVMDK) tables() (allocated int64, err error) {
	redundant := s.h.flags&vmdkFlagRedundant != 0
	gdBuf := make([]byte, vmdkReadBuffer)
	const half = vmdkReadBuffer / 2
	gd := s.newGDReader(s.h.gdOffset, gdBuf[:half:half])
	rgd := s.newGDReader(s.h.rgdOffset, gdBuf[half:])
	var nextGT, nextRGT int64
	maxGrains := s.size / vmdkSector
	for i := range s.numGDEs {
		if err = s.src.Ctx.Err(); err != nil {
			return 0, err
		}
		var e, re uint32
		if e, err = gd.next(); err != nil {
			return 0, err
		}
		if redundant {
			if re, err = rgd.next(); err != nil {
				return 0, err
			}
			if (e == 0) != (re == 0) {
				return 0, vmdkAnomaly("grain directory entry %d and its redundant copy disagree", i)
			}
		}
		if e == 0 {
			continue
		}
		if err = s.readGT(s.gt[:], e, &nextGT); err != nil {
			return 0, err
		}
		if redundant {
			if err = s.readGT(s.rgt[:], re, &nextRGT); err != nil {
				return 0, err
			}
			if s.gt != s.rgt {
				return 0, vmdkAnomaly("grain table %d and its redundant copy differ", i)
			}
		}
		for j := 0; j < vmdkGTBytes; j += 4 {
			if byteorder.LittleEndian.Uint32(s.gt[j:]) > 1 {
				allocated++
			}
		}
		if allocated > maxGrains {
			return 0, vmdkAnomaly("%d grains allocated in %d bytes", allocated, s.size)
		}
	}
	return allocated, nil
}

// readGT reads the grain table at sector into b, after the one before it
// (*next is the first sector it may start at).
func (s *streamVMDK) readGT(b []byte, sector uint32, next *int64) error {
	if int64(sector) < *next || !s.inFile(int64(sector), vmdkGTBytes) {
		return vmdkAnomaly("grain table at sector %d out of order or out of the file", sector)
	}
	*next = int64(sector) + vmdkGTSectors
	return s.readAt(b, int64(sector)*vmdkSector)
}

// gte is the grain table entry of the grain at lba (< capacity): the sector
// of its marker, 0 or 1 for a grain not allocated.
func (s *streamVMDK) gte(lba int64) (uint32, error) {
	grain := lba / s.h.grainSize
	index := grain / vmdkGTEsPerGT
	if index != s.gtIndex {
		var e [4]byte
		if err := s.readAt(e[:], s.h.gdOffset*vmdkSector+index*4); err != nil {
			return 0, err
		}
		sector := byteorder.LittleEndian.Uint32(e[:])
		s.gtIndex = index
		if sector == 0 {
			clear(s.gt[:])
			return 0, nil
		}
		if !s.inFile(int64(sector), vmdkGTBytes) {
			return 0, vmdkAnomaly("grain table at sector %d out of the file", sector)
		}
		if err := s.readAt(s.gt[:], int64(sector)*vmdkSector); err != nil {
			return 0, err
		}
	}
	return byteorder.LittleEndian.Uint32(s.gt[grain%vmdkGTEsPerGT*4:]), nil
}

// parseMarker reads the marker at the start of b: its value, its size and,
// when b holds the vmdkMetaSize bytes of a metadata marker, its type (0
// otherwise).
func parseMarker(b []byte) (val uint64, size, typ uint32) {
	le := byteorder.LittleEndian
	val, size = le.Uint64(b), le.Uint32(b[8:])
	if len(b) >= vmdkMetaSize {
		typ = le.Uint32(b[vmdkMarkerSize:])
	}
	return val, size, typ
}

// metadataSectors is the most sectors a metadata marker of type typ may
// announce, -1 for a type that is not one: a GT, the GD or the footer, never
// more: the file must not choose how many unchecked bytes a marker skips.
func (s *streamVMDK) metadataSectors(typ uint32) int64 {
	switch typ {
	case vmdkMarkerGT:
		return vmdkGTSectors
	case vmdkMarkerGD:
		return (s.numGDEs*4 + vmdkSector - 1) / vmdkSector
	case vmdkMarkerFooter:
		return 1
	}
	return -1
}

// stream is pass B of t89 §5.2: the markers from the overhead on, each grain
// the one its grain table points to, written to out at its LBA unless zero.
func (s *streamVMDK) stream(out *os.File, maxWritten, allocated int64) error {
	off := s.h.overHead * vmdkSector
	for off != s.size {
		if err := s.src.Ctx.Err(); err != nil {
			return err
		}
		if s.size-off < vmdkMarkerSize {
			return vmdkAnomaly("marker cut at offset %d", off)
		}
		m := s.marker[:min(vmdkMetaSize, s.size-off)]
		if err := s.readAt(m, off); err != nil {
			return err
		}
		raw, size, typ := parseMarker(m)
		val := toInt64(raw)
		if size != 0 {
			if err := s.grainAt(out, off, val, size, maxWritten); err != nil {
				return err
			}
			off = alignSector(off + vmdkMarkerSize + int64(size))
			continue
		}
		if s.size-off < vmdkSector {
			return vmdkAnomaly("metadata marker cut at offset %d", off)
		}
		switch limit := s.metadataSectors(typ); {
		case typ == vmdkMarkerEOS && raw == 0:
			if err := s.zeros(off+vmdkSector, s.size); err != nil {
				return err
			}
			off = s.size
		case limit < 0:
			return vmdkAnomaly("marker of type %d (value %d) at offset %d", typ, raw, off)
		case val < 0 || val > limit || val >= (s.size-off)/vmdkSector:
			return vmdkAnomaly("metadata of type %d and %d sectors at offset %d", typ, raw, off)
		default:
			off += (val + 1) * vmdkSector
		}
	}
	if s.grains != allocated {
		return vmdkAnomaly("%d grains in the stream, %d in the grain tables", s.grains, allocated)
	}
	return nil
}

func alignSector(off int64) int64 {
	return (off + vmdkSector - 1) &^ (vmdkSector - 1)
}

// checkGrain checks the grain marker at off (LBA lba, size compressed bytes)
// against the header, the grain walked before it and its grain table entry.
func (s *streamVMDK) checkGrain(off, lba int64, size uint32) error {
	switch {
	case lba < 0 || lba%s.h.grainSize != 0 || lba >= s.h.capacity:
		return vmdkAnomaly("grain at offset %d has LBA %d", off, lba)
	case lba <= s.lastLBA:
		return vmdkAnomaly("grain at offset %d has LBA %d, not after %d", off, lba, s.lastLBA)
	case int64(size) > s.grain+vmdkDeflateSlack:
		return vmdkAnomaly("grain of %d compressed bytes at offset %d", size, off)
	case alignSector(off+vmdkMarkerSize+int64(size)) > s.size:
		return vmdkAnomaly("grain at offset %d cut by the end of the file", off)
	}
	gte, err := s.gte(lba)
	if err != nil {
		return err
	}
	if gte <= 1 || int64(gte) != off/vmdkSector {
		return vmdkAnomaly("grain at sector %d, its grain table entry says %d", off/vmdkSector, gte)
	}
	return nil
}

// grainAt checks the grain whose marker is at off and writes it to out unless
// it is zero. Every byte it inflates to, a zero grain's included, counts
// against maxWritten: a file of zero grains costs the same CPU as one of data.
func (s *streamVMDK) grainAt(out *os.File, off, lba int64, size uint32, maxWritten int64) error {
	if err := s.checkGrain(off, lba, size); err != nil {
		return err
	}
	end := off + vmdkMarkerSize + int64(size)
	// The padding first: zeros reuses the buffer inflate fills.
	if err := s.zeros(end, alignSector(end)); err != nil {
		return err
	}
	data, err := s.inflate(off+vmdkMarkerSize, int64(size), lba)
	if err != nil {
		return err
	}
	n := int64(len(data))
	if n > maxWritten-s.inflated {
		return errVMDKOverBudget
	}
	s.inflated += n
	s.grains++
	s.lastLBA = lba
	if allZero(data) {
		return nil
	}
	if _, err = out.WriteAt(data, lba*vmdkSector); err != nil {
		return fmt.Errorf("cannot write the virtual disk: %w", err)
	}
	return nil
}

// inflate decompresses the zlib stream of size bytes at off, which must end
// exactly there and give a whole grain, or the sectors left up to the
// capacity for the last one (a whole grain is accepted when its bytes past
// the capacity are zero). It returns the bytes within the capacity.
func (s *streamVMDK) inflate(off, size, lba int64) (data []byte, err error) {
	defer func() {
		// compress/flate runs on hostile bytes: a panic is damage of the file,
		// not a crash of the connector.
		if r := recover(); r != nil {
			err = vmdkAnomaly("the zlib decoder failed on the grain at offset %d: %v", off, r)
		}
	}()
	s.lr = io.LimitedReader{R: io.NewSectionReader(s.src, off, size), N: size}
	if s.br == nil {
		s.br = bufio.NewReaderSize(&s.lr, vmdkReadBuffer)
	} else {
		s.br.Reset(&s.lr)
	}
	if s.zr == nil {
		s.zr, err = zlib.NewReader(s.br)
	} else {
		r, ok := s.zr.(zlib.Resetter)
		if !ok {
			return nil, errors.New("the zlib reader cannot be reset")
		}
		err = r.Reset(s.br, nil)
	}
	if err != nil {
		return nil, vmdkAnomaly("grain at offset %d: %v", off, err)
	}
	left := (s.h.capacity - lba) * vmdkSector
	n, err := io.ReadFull(s.zr, s.out)
	switch {
	case err == nil:
		if left < s.grain && !allZero(s.out[left:]) {
			return nil, vmdkAnomaly("grain at offset %d holds data past the capacity", off)
		}
	case errors.Is(err, io.ErrUnexpectedEOF) && int64(n) == left:
	default:
		return nil, vmdkAnomaly("grain at offset %d inflates to %d bytes: %v", off, n, err)
	}
	// Only io.EOF proves the stream ended there, its checksum right: a cut
	// stream also stops ReadFull with io.ErrUnexpectedEOF.
	var probe [1]byte
	if _, err = io.ReadFull(s.zr, probe[:]); !errors.Is(err, io.EOF) {
		return nil, vmdkAnomaly("grain at offset %d does not end after %d bytes: %v", off, n, err)
	}
	if s.lr.N != 0 || s.br.Buffered() != 0 {
		return nil, vmdkAnomaly("grain at offset %d: bytes after the end of its zlib stream", off)
	}
	return s.out[:min(left, s.grain)], nil
}

// zeros checks that the bytes from off to end are zero.
func (s *streamVMDK) zeros(off, end int64) error {
	buf := s.out[:min(int64(len(s.out)), vmdkReadBuffer)]
	for off < end {
		if err := s.src.Ctx.Err(); err != nil {
			return err
		}
		b := buf[:min(int64(len(buf)), end-off)]
		if err := s.readAt(b, off); err != nil {
			return err
		}
		if !allZero(b) {
			return vmdkAnomaly("data where zeros are expected, at offset %d", off)
		}
		off += int64(len(b))
	}
	return nil
}

func allZero(b []byte) bool {
	for len(b) >= 8 {
		if byteorder.NativeEndian.Uint64(b) != 0 {
			return false
		}
		b = b[8:]
	}
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// vhdFixedFooter is the footer of a fixed VHD of diskSize bytes (a multiple of
// 512): "conectix", disk type 2, CHS geometry of the VHD specification, checksum.
func vhdFixedFooter(diskSize uint64) [vhdFooterSize]byte {
	var f [vhdFooterSize]byte
	be := byteorder.BigEndian
	copy(f[0:], "conectix")
	be.PutUint32(f[8:], 2)           // features: reserved bit, always set
	be.PutUint32(f[12:], 0x00010000) // file format version
	be.PutUint64(f[16:], ^uint64(0)) // data offset: none for a fixed disk
	copy(f[28:], "hcon")
	be.PutUint32(f[32:], 0x00010000)
	copy(f[36:], "Wi2k")
	be.PutUint64(f[40:], diskSize)
	be.PutUint64(f[48:], diskSize)
	cylinders, heads, sectors := vhdGeometry(diskSize / vmdkSector)
	be.PutUint16(f[56:], cylinders)
	f[58], f[59] = heads, sectors
	be.PutUint32(f[60:], 2) // disk type: fixed
	var sum uint32
	for _, v := range f {
		sum += uint32(v)
	}
	be.PutUint32(f[64:], ^sum)
	return f
}

// vhdGeometry is the CHS geometry of a disk of totalSectors, as computed by
// the appendix of the VHD specification.
func vhdGeometry(totalSectors uint64) (cylinders uint16, heads, sectorsPerTrack uint8) {
	const maxCHS = 65535 * 16 * 255
	totalSectors = min(totalSectors, maxCHS)
	var spt, h, cth uint64
	if totalSectors >= 65535*16*63 {
		spt, h = 255, 16
		cth = totalSectors / spt
	} else {
		spt = 17
		cth = totalSectors / spt
		h = max((cth+1023)/1024, 4)
		if cth >= h*1024 || h > 16 {
			spt, h = 31, 16
			cth = totalSectors / spt
		}
		if cth >= h*1024 {
			spt, h = 63, 16
			cth = totalSectors / spt
		}
	}
	// The branches above keep cth/h within 65535, h within 16 and spt within 255.
	return uint16(min(cth/h, math.MaxUint16)), uint8(min(h, math.MaxUint8)), uint8(min(spt, math.MaxUint8))
}

// extractStreamVMDK converts the stream-optimized VMDK f of size bytes into
// disk.vhd, in a private folder of the work directory removed on return, and
// checks or extracts that disk with 7z as ExtractFile does, reported as
// archiveLocation. Its names cannot be listed without decompressing the
// grains: limits.NamesOnly is plugins.ErrListingUnsupported.
func (p *SevenZipExtractPlugin) extractStreamVMDK(ctx context.Context, f *os.File, size int64, archiveLocation, outputDir string, limits plugins.ExtractLimits) (plugins.Extraction, error) {
	if limits.NamesOnly {
		return plugins.Extraction{}, plugins.ErrListingUnsupported
	}
	name := extractrule.TruncateName(filepath.Base(archiveLocation))
	if limits.MaxFiles < 1 || limits.MaxTotalSize < 1 {
		return p.vmdkOutcome(archiveLocation, name, errVMDKOverBudget)
	}
	ctx, cancel := context.WithTimeout(ctx, archiveTimeoutFor(size, limits.MaxTotalSize))
	defer cancel()
	dir, err := os.MkdirTemp(p.sze.workDir, "vmdk-")
	if err != nil {
		return plugins.Extraction{}, stagingFailure(err)
	}
	defer func() {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			p.logger.Warn("cannot remove the folder of a converted virtual disk", slog.String("dir", dir), slog.String("error", rmErr.Error()))
		}
	}()
	disk := filepath.Join(dir, "disk.vhd")
	if err = streamVMDKToVHD(ctx, f, size, disk, limits.MaxTotalSize); err != nil {
		return p.vmdkOutcome(archiveLocation, name, err)
	}
	return p.sevenZip(ctx, disk, archiveLocation, outputDir, limits)
}
