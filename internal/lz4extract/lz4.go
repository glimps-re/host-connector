// Package lz4extract extracts the one member of an LZ4 file (frame format) for the core.
package lz4extract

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
	"time"

	"github.com/pierrec/lz4/v4"

	"github.com/glimps-re/host-connector/internal/extractrule"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

// headSize is how many first bytes IsLZ4 needs.
const headSize = 4

const (
	lz4MaxFrames  = 1024
	lz4CopyBuffer = 64 << 10

	lz4FrameMagic uint32 = 0x184D2204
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

	// The time budget of an extraction: 2 minutes plus one second per 5 MiB of
	// input and budget, at most 1 hour. Generous for a decoder that runs at
	// about 1 GB/s, so only a stuck read or a hostile slow source hits it; the
	// same values as the plugin's archive timeout, so that an LZ4 gets the
	// deadline it had there.
	baseTimeout          = 2 * time.Minute
	maxTimeout           = 1 * time.Hour
	bytesPerSecond int64 = 5 << 20
)

// errLZ4Layout is the anomaly of an LZ4 file whose frames are not a run of
// standard frames ending at the end of the file.
var errLZ4Layout = fmt.Errorf("%w: the LZ4 frames do not cover the file exactly", plugins.ErrArchiveAnomaly)

// errLZ4OverBudget stops a decompression whose output would exceed its budget.
var errLZ4OverBudget = errors.New("the LZ4 member is over the extraction budget")

// errLZ4NoFileLeft is errLZ4OverBudget when no file is left in the budget.
var errLZ4NoFileLeft = fmt.Errorf("%w: no file left", errLZ4OverBudget)

// IsLZ4 tells whether head starts with the standard LZ4 frame magic (0x184D2204).
// A skippable or legacy head is not LZ4 for the core.
func IsLZ4(head []byte) bool {
	return len(head) >= headSize && byteorder.LittleEndian.Uint32(head) == lz4FrameMagic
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

// memberName is the name of the one file an LZ4 archive holds.
func memberName(archiveLocation string) string {
	name := extractrule.StagedName(filepath.Base(archiveLocation))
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

// Extract extracts, checks or names (limits.NamesOnly, limits.CheckOnly) the one
// member of the LZ4 file at archiveLocation, with the plugins.ExtractFile contract.
// The file must be 1 to 1024 standard frames ending exactly at its end, checked
// before any decompression. Damage or a bomb is plugins.ErrArchiveAnomaly, never
// joined to plugins.ErrEncryptionPossible, with one extract-error entry; a member
// over budget is one extract-limit entry and no error, its partial file removed;
// a failure of the host is a plain error. In NamesOnly, a damaged file gives no
// name and no error. ctx bounds the work (Extract adds its own deadline, from
// the size and limits.MaxTotalSize). It logs only a failure to close the file.
func Extract(ctx context.Context, archiveLocation, outputDir string, limits plugins.ExtractLimits) (plugins.Extraction, error) {
	f, err := openFile(archiveLocation)
	if err != nil {
		return plugins.Extraction{}, fmt.Errorf("cannot open the LZ4 file: %w", err)
	}
	defer func() {
		// The file is only read: a failed close loses nothing the result says.
		if closeErr := f.Close(); closeErr != nil {
			slog.Warn("cannot close the LZ4 file", slog.String("file", archiveLocation), slog.String("error", closeErr.Error()))
		}
	}()
	fi, err := f.Stat()
	if err != nil {
		return plugins.Extraction{}, fmt.Errorf("cannot read the LZ4 file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return plugins.Extraction{}, fmt.Errorf("the LZ4 file is not a regular file: %s", fi.Mode().Type())
	}
	return extract(ctx, f, fi.Size(), archiveLocation, outputDir, limits)
}

// extract is Extract on the size bytes of r.
func extract(ctx context.Context, r io.ReaderAt, size int64, archiveLocation, outputDir string, limits plugins.ExtractLimits) (plugins.Extraction, error) {
	ctx, cancel := context.WithTimeout(ctx, timeoutFor(size, limits.MaxTotalSize))
	defer cancel()
	src := &extractrule.HostSource{Ctx: ctx, R: r}
	member := memberName(archiveLocation)
	if err := lz4Layout(src, size); err != nil {
		if !errors.Is(err, errLZ4Layout) {
			return plugins.Extraction{}, err
		}
		if limits.NamesOnly {
			return plugins.Extraction{}, nil
		}
		return anomaly(archiveLocation, err)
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
	if files, _ := extractrule.OverBudget(0, 0, 0, limits.MaxFileSize, limits.MaxFiles, limits.MaxTotalSize); files {
		return outcome(archiveLocation, member, errLZ4NoFileLeft)
	}
	if !extractrule.FitsBudget(0, 0, 0, limits.MaxFileSize, limits.MaxFiles, limits.MaxTotalSize) {
		return outcome(archiveLocation, member, errLZ4OverBudget)
	}
	if limits.CheckOnly {
		_, err := inflate(ctx, src, size, io.Discard, limits)
		return outcome(archiveLocation, member, err)
	}
	return writeMember(ctx, src, size, archiveLocation, outputDir, member, limits)
}

// outcome is the answer to an LZ4 check or extraction that wrote no member,
// from err: nil, over budget (member left out as extract-limit, no error),
// damaged (anomaly) or a failure of the host, as is.
func outcome(archiveLocation, member string, err error) (plugins.Extraction, error) {
	switch {
	case err == nil:
		return plugins.Extraction{}, nil
	case errors.Is(err, errLZ4OverBudget):
		files := errors.Is(err, errLZ4NoFileLeft)
		return plugins.Extraction{
			Skipped:       []datamodel.NotAnalyzedFile{{FileName: member, Reason: datamodel.NotAnalyzedExtractLimit}},
			SkippedCount:  1,
			LimitsReached: plugins.LimitsReached{Files: files, Size: !files},
		}, nil
	case errors.Is(err, plugins.ErrArchiveAnomaly):
		return anomaly(archiveLocation, err)
	}
	return plugins.Extraction{}, err
}

// anomaly is the failure of an LZ4 file found damaged, err wrapping
// plugins.ErrArchiveAnomaly, with an extract-error entry for the report. LZ4
// has no encryption: err is never joined to plugins.ErrEncryptionPossible.
func anomaly(archiveLocation string, err error) (plugins.Extraction, error) {
	return plugins.Extraction{
		Skipped:      []datamodel.NotAnalyzedFile{{FileName: extractrule.TruncateName(filepath.Base(archiveLocation)), Reason: datamodel.NotAnalyzedExtractError}},
		SkippedCount: 1,
	}, err
}

// timeoutFor is the time budget of the extraction of an LZ4 file of size bytes.
func timeoutFor(size, maxTotal int64) time.Duration {
	// Bounded before the addition: a limit near MaxInt64 must not overflow.
	const bound = int64(1) << 50
	seconds := min((min(size, bound)+min(max(maxTotal, 0), bound))/bytesPerSecond, int64(maxTimeout/time.Second))
	return min(baseTimeout+time.Duration(seconds)*time.Second, maxTimeout)
}

// writeMember decompresses src into the new file member of outputDir,
// removed unless the member is extracted whole within limits.
func writeMember(ctx context.Context, src *extractrule.HostSource, size int64, archiveLocation, outputDir, member string, limits plugins.ExtractLimits) (plugins.Extraction, error) {
	path := filepath.Join(outputDir, member)
	out, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return plugins.Extraction{}, fmt.Errorf("cannot create the LZ4 member: %w", err)
	}
	written, err := inflate(ctx, src, size, out, limits)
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
	return outcome(archiveLocation, member, err)
}

// inflate decompresses the size bytes of src into dst while ctx is live, and
// returns the bytes written. Output that would leave the member outside limits
// (extractrule.FitsBudget) is errLZ4OverBudget, a bomb or damage found by the
// decoder (a panic of the decoder included) wraps plugins.ErrArchiveAnomaly, a
// failure of the host is a plain error.
func inflate(ctx context.Context, src *extractrule.HostSource, size int64, dst io.Writer, limits plugins.ExtractLimits) (written int64, err error) {
	defer func() {
		// The decoder runs on hostile bytes: a panic is damage of the file, not
		// a crash of the connector.
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: the LZ4 decoder failed on the stream: %v", plugins.ErrArchiveAnomaly, r)
		}
	}()
	zr := lz4.NewReader(bufio.NewReaderSize(io.NewSectionReader(src, 0, size), lz4CopyBuffer))
	// One decoding goroutine: src.Err is written by the reads without a lock,
	// which only holds while a single goroutine reads src.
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
			if extractrule.IsBomb(total, size) {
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
		case src.Err != nil:
			return written, fmt.Errorf("cannot read the LZ4 file: %w", src.Err)
		default:
			return written, fmt.Errorf("%w: the LZ4 stream is damaged: %w", plugins.ErrArchiveAnomaly, rerr)
		}
	}
}
