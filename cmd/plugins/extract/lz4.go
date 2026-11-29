//go:build linux

package main

import (
	"bufio"
	"context"
	byteorder "encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"strings"

	"github.com/pierrec/lz4/v4"

	"github.com/glimps-re/host-connector/internal/extractrule"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

const (
	lz4MaxFrames  = 1024
	lz4CopyBuffer = 64 << 10

	lz4FrameMagic uint32 = 0x184D2204
	// lz4SkippableMagic, under lz4SkippableMask, is the magic of the 16
	// skippable frames (0x184D2A50 to 0x184D2A5F).
	lz4SkippableMagic uint32 = 0x184D2A50
	lz4SkippableMask  uint32 = 0xFFFFFFF0
	// lz4LayoutWindow is how many bytes lz4Layout reads at once: a file of tiny
	// blocks costs one read per window, not one per block.
	lz4LayoutWindow = 4 << 10

	lz4FlagVersionMask   = 0xC0
	lz4FlagVersion01     = 0x40
	lz4FlagBlockChecksum = 0x10
	lz4FlagContentSize   = 0x08
	lz4FlagContentCheck  = 0x04
	lz4FlagReserved      = 0x02
	lz4FlagDictID        = 0x01
	lz4BDReserved        = 0x8F
	lz4BlockUncompressed = 0x80000000
)

// errLZ4Layout is the anomaly of an LZ4 file whose frames are not a run of
// standard frames ending at the end of the file.
var errLZ4Layout = fmt.Errorf("%w: the LZ4 frames do not cover the file exactly", plugins.ErrArchiveAnomaly)

// errLZ4OverBudget stops a decompression whose output would exceed its budget.
var errLZ4OverBudget = errors.New("the LZ4 member is over the extraction budget")

// isLZ4 tells whether head starts with an LZ4 frame magic (standard or skippable).
func isLZ4(head []byte) bool {
	if len(head) < 4 {
		return false
	}
	magic := byteorder.LittleEndian.Uint32(head)
	return magic == lz4FrameMagic || magic&lz4SkippableMask == lz4SkippableMagic
}

// lz4Layout checks, without decompressing, that the size bytes read by r are 1 to
// lz4MaxFrames standard LZ4 frames ending exactly at size. It returns an error
// wrapping errLZ4Layout, or a plain error for a failure to read. The layout
// pass and the decode pass read the file twice: that both see the same bytes
// rests on the core's identity check of the file (TOCTOU).
func lz4Layout(r io.ReaderAt, size int64) error {
	c := &lz4Cursor{r: r, size: size}
	frames := 0
	for c.off < size {
		if frames == lz4MaxFrames {
			return fmt.Errorf("%w: more than %d frames", errLZ4Layout, lz4MaxFrames)
		}
		if err := c.frame(); err != nil {
			return err
		}
		frames++
	}
	if frames == 0 {
		return fmt.Errorf("%w: no frame", errLZ4Layout)
	}
	return nil
}

// lz4Cursor walks the headers of an LZ4 file forward, through a small window.
type lz4Cursor struct {
	r      io.ReaderAt
	size   int64
	off    int64
	win    []byte
	winOff int64
	buf    [lz4LayoutWindow]byte
}

// frame checks the standard frame at the cursor and moves past it.
func (c *lz4Cursor) frame() error {
	start := c.off
	b, err := c.next(4)
	if err != nil {
		return err
	}
	if byteorder.LittleEndian.Uint32(b) != lz4FrameMagic {
		// A skippable frame, a legacy frame or any other bytes: content the
		// decoder would skip or misread, never analyzed.
		return fmt.Errorf("%w: no standard frame at offset %d", errLZ4Layout, start)
	}
	var desc [10]byte
	b, err = c.next(2)
	if err != nil {
		return err
	}
	flg, bd := b[0], b[1]
	switch {
	case flg&lz4FlagVersionMask != lz4FlagVersion01:
		return fmt.Errorf("%w: frame version %d at offset %d", errLZ4Layout, flg>>6, start)
	case flg&lz4FlagReserved != 0, bd&lz4BDReserved != 0:
		return fmt.Errorf("%w: reserved bits set at offset %d", errLZ4Layout, start)
	case flg&lz4FlagDictID != 0:
		return fmt.Errorf("%w: frame with a dictionary at offset %d", errLZ4Layout, start)
	}
	sizeID := bd >> 4 & 0x7
	if sizeID < 4 {
		return fmt.Errorf("%w: block size %d at offset %d", errLZ4Layout, sizeID, start)
	}
	blockMax := uint32(1) << (8 + 2*uint32(sizeID))
	desc[0], desc[1] = flg, bd
	n := 2
	if flg&lz4FlagContentSize != 0 {
		if b, err = c.next(8); err != nil {
			return err
		}
		n += copy(desc[2:], b)
	}
	if b, err = c.next(1); err != nil {
		return err
	}
	if uint32(b[0]) != xxh32Short(desc[:n])>>8&0xFF {
		return fmt.Errorf("%w: bad header checksum at offset %d", errLZ4Layout, start)
	}
	return c.blocks(start, blockMax, flg)
}

// blocks moves past the blocks of the frame at start, its EndMark and its
// content checksum.
func (c *lz4Cursor) blocks(start int64, blockMax uint32, flg byte) error {
	var sum int64
	if flg&lz4FlagBlockChecksum != 0 {
		sum = 4
	}
	for {
		b, err := c.next(4)
		if err != nil {
			return err
		}
		x := byteorder.LittleEndian.Uint32(b)
		if x == 0 {
			break
		}
		n := x &^ lz4BlockUncompressed
		if n > blockMax {
			return fmt.Errorf("%w: block of %d bytes over the %d of the frame at offset %d", errLZ4Layout, n, blockMax, start)
		}
		if err = c.skip(int64(n) + sum); err != nil {
			return err
		}
	}
	if flg&lz4FlagContentCheck != 0 {
		return c.skip(4)
	}
	return nil
}

// next returns the n bytes at the cursor, valid until the next call, and moves
// past them; n is at most lz4LayoutWindow.
func (c *lz4Cursor) next(n int) ([]byte, error) {
	if int64(n) > c.size-c.off {
		return nil, fmt.Errorf("%w: truncated at offset %d", errLZ4Layout, c.off)
	}
	if c.off < c.winOff || c.off+int64(n) > c.winOff+int64(len(c.win)) {
		want := int(min(int64(len(c.buf)), c.size-c.off))
		got, err := c.r.ReadAt(c.buf[:want], c.off)
		if got < want {
			if err == nil || errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, fmt.Errorf("cannot read the LZ4 file: %w", err)
		}
		c.win, c.winOff = c.buf[:want], c.off
	}
	i := c.off - c.winOff
	c.off += int64(n)
	return c.win[i : i+int64(n)], nil
}

// skip moves the cursor n bytes forward, within the file.
func (c *lz4Cursor) skip(n int64) error {
	if n > c.size-c.off {
		return fmt.Errorf("%w: truncated at offset %d", errLZ4Layout, c.off)
	}
	c.off += n
	return nil
}

// xxh32Short is the XXH32 hash, seed 0, of b, shorter than 16 bytes. The
// header checksum of a frame descriptor is computed here because the xxh32 of
// the LZ4 library is internal.
func xxh32Short(b []byte) uint32 {
	const (
		p1 uint32 = 2654435761
		p2 uint32 = 2246822519
		p3 uint32 = 3266489917
		p4 uint32 = 668265263
		p5 uint32 = 374761393
	)
	h := p5 + uint32(len(b)&0xF)
	for ; len(b) >= 4; b = b[4:] {
		h += byteorder.LittleEndian.Uint32(b) * p3
		h = bits.RotateLeft32(h, 17) * p4
	}
	for _, v := range b {
		h += uint32(v) * p5
		h = bits.RotateLeft32(h, 11) * p1
	}
	h ^= h >> 15
	h *= p2
	h ^= h >> 13
	h *= p3
	h ^= h >> 16
	return h
}

// lz4MemberName is the name of the one file an LZ4 archive holds.
func lz4MemberName(archiveLocation string) string {
	name := stagedName(filepath.Base(archiveLocation))
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".tlz4"):
		name = name[:len(name)-len(".tlz4")] + ".tar"
	case strings.HasSuffix(lower, ".lz4"):
		name = name[:len(name)-len(".lz4")]
	default:
		name += ".out"
	}
	// "..lz4" would give "." : a name made of dots only is no file name.
	if strings.Trim(name, ".") == "" {
		return "archive"
	}
	return name
}

// lz4Source reads the LZ4 file while ctx is live, and keeps the first failure
// of the host, to tell it apart from damage found by the decoder.
type lz4Source struct {
	ctx context.Context
	r   io.ReaderAt
	err error
}

func (s *lz4Source) ReadAt(p []byte, off int64) (int, error) {
	if err := s.ctx.Err(); err != nil {
		s.fail(err)
		return 0, err
	}
	n, err := s.r.ReadAt(p, off)
	if err != nil && !errors.Is(err, io.EOF) {
		s.fail(err)
	}
	return n, err
}

func (s *lz4Source) fail(err error) {
	if s.err == nil {
		s.err = err
	}
}

// extractLZ4 extracts, checks or names (limits.NamesOnly, limits.CheckOnly) the
// one member of the LZ4 file f of size bytes, as ExtractFile does for 7z.
func (p *SevenZipExtractPlugin) extractLZ4(ctx context.Context, f *os.File, size int64, archiveLocation, outputDir string, limits plugins.ExtractLimits) (plugins.Extraction, error) {
	ctx, cancel := context.WithTimeout(ctx, archiveTimeoutFor(size, limits.MaxTotalSize))
	defer cancel()
	src := &lz4Source{ctx: ctx, r: f}
	member := lz4MemberName(archiveLocation)
	if err := lz4Layout(src, size); err != nil {
		if !errors.Is(err, errLZ4Layout) {
			return plugins.Extraction{}, err
		}
		if limits.NamesOnly {
			return plugins.Extraction{}, nil
		}
		return p.lz4Anomaly(archiveLocation, err)
	}
	switch {
	case limits.NamesOnly:
		if limits.MaxFiles < 1 {
			return plugins.Extraction{}, nil
		}
		return plugins.Extraction{Names: []string{member}}, nil
	case limits.CheckOnly:
		// MaxFileSize does not apply to a check (plugins.ExtractLimits).
		limits.MaxFileSize = math.MaxInt64
	}
	if !extractrule.FitsBudget(0, 0, 0, limits.MaxFileSize, limits.MaxFiles, limits.MaxTotalSize) {
		return p.lz4Outcome(archiveLocation, member, errLZ4OverBudget)
	}
	if limits.CheckOnly {
		_, err := inflateLZ4(ctx, src, size, io.Discard, limits)
		return p.lz4Outcome(archiveLocation, member, err)
	}
	return p.writeLZ4Member(ctx, src, size, archiveLocation, outputDir, member, limits)
}

// lz4Outcome is the answer to an LZ4 check or extraction that wrote no member,
// from err: nil, over the budget (the member skipped as extract-limit, no
// error), damaged (lz4Anomaly) or a failure of the host, as is.
func (p *SevenZipExtractPlugin) lz4Outcome(archiveLocation, member string, err error) (plugins.Extraction, error) {
	switch {
	case err == nil:
		return plugins.Extraction{}, nil
	case errors.Is(err, errLZ4OverBudget):
		return plugins.Extraction{
			Skipped:      []datamodel.NotAnalyzedFile{{FileName: member, Reason: datamodel.NotAnalyzedExtractLimit}},
			SkippedCount: 1,
		}, nil
	case errors.Is(err, plugins.ErrArchiveAnomaly):
		return p.lz4Anomaly(archiveLocation, err)
	}
	return plugins.Extraction{}, err
}

// writeLZ4Member decompresses src into the new file member of outputDir,
// removed unless the member is extracted whole within limits.
func (p *SevenZipExtractPlugin) writeLZ4Member(ctx context.Context, src *lz4Source, size int64, archiveLocation, outputDir, member string, limits plugins.ExtractLimits) (plugins.Extraction, error) {
	path := filepath.Join(outputDir, member)
	out, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return plugins.Extraction{}, fmt.Errorf("cannot create the LZ4 member: %w", err)
	}
	written, err := inflateLZ4(ctx, src, size, out, limits)
	if closeErr := out.Close(); closeErr != nil {
		err = errors.Join(err, fmt.Errorf("cannot write the LZ4 member: %w", closeErr))
	}
	if err == nil {
		e := plugins.Extraction{Files: []string{path}}
		if written > 0 {
			e.Size = uint64(written)
		}
		return e, nil
	}
	if rmErr := os.Remove(path); rmErr != nil {
		// Left behind, the partial member would be counted by the core as a
		// file the extractor did not list: a host failure, retried.
		return plugins.Extraction{}, fmt.Errorf("cannot remove the partial LZ4 member: %w", rmErr)
	}
	return p.lz4Outcome(archiveLocation, member, err)
}

// inflateLZ4 decompresses the size bytes of src into dst while ctx is live, and
// returns the bytes written. Output that would leave the member outside limits
// (extractrule.FitsBudget) is errLZ4OverBudget, a bomb or damage found by the
// decoder (a panic of the decoder included) wraps plugins.ErrArchiveAnomaly, a
// failure of the host is a plain error.
func inflateLZ4(ctx context.Context, src *lz4Source, size int64, dst io.Writer, limits plugins.ExtractLimits) (written int64, err error) {
	defer func() {
		// The decoder runs on hostile bytes: a panic is damage of the file, not
		// a crash of the connector.
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: the LZ4 decoder failed on the stream: %v", plugins.ErrArchiveAnomaly, r)
		}
	}()
	zr := lz4.NewReader(bufio.NewReaderSize(io.NewSectionReader(src, 0, size), lz4CopyBuffer))
	// One goroutine: lz4Source.err is written by the reads without a lock.
	if err = zr.Apply(lz4.ConcurrencyOption(1)); err != nil {
		return 0, fmt.Errorf("cannot set up the LZ4 decoder: %w", err)
	}
	buf := make([]byte, lz4CopyBuffer)
	for {
		if err := ctx.Err(); err != nil {
			return written, err
		}
		n, rerr := zr.Read(buf)
		if n > 0 {
			total := written + int64(n)
			// The bomb first, as for 7z: it stays an anomaly whatever the budget.
			if total > zipBombThreshold && total/size > zipBombRatio {
				return written, fmt.Errorf("%w: the LZ4 member is high compared to the archive, potential ZipBomb (written: %d, packed: %d)", plugins.ErrArchiveAnomaly, total, size)
			}
			if !extractrule.FitsBudget(total, 0, 0, limits.MaxFileSize, limits.MaxFiles, limits.MaxTotalSize) {
				return written, errLZ4OverBudget
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				return written, fmt.Errorf("cannot write the LZ4 member: %w", err)
			}
			written = total
		}
		switch {
		case rerr == nil:
		case errors.Is(rerr, io.EOF):
			return written, nil
		case src.err != nil:
			return written, fmt.Errorf("cannot read the LZ4 file: %w", src.err)
		default:
			return written, fmt.Errorf("%w: the LZ4 stream is damaged: %w", plugins.ErrArchiveAnomaly, rerr)
		}
	}
}

// lz4Anomaly is the failure of an LZ4 file found damaged, err wrapping
// plugins.ErrArchiveAnomaly: LZ4 has no encryption, so never
// plugins.ErrEncryptionPossible, and an extract-error entry for the report.
func (p *SevenZipExtractPlugin) lz4Anomaly(archiveLocation string, err error) (plugins.Extraction, error) {
	p.logger.Error("extraction anomaly", slog.String("archive", sanitizeOutput(archiveLocation)), slog.String("anomalies", sanitizeOutput(err.Error())), slog.Bool("encryption_excluded", true))
	return plugins.Extraction{
		Skipped:      []datamodel.NotAnalyzedFile{{FileName: truncateName(filepath.Base(archiveLocation)), Reason: datamodel.NotAnalyzedExtractError}},
		SkippedCount: 1,
	}, err
}
