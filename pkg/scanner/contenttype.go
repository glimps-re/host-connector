package scanner

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/gabriel-vasile/mimetype"
)

// mimeAppleDiskImage is the type of a UDIF disk image, which mimetype does not
// detect; registered in init so that mimetype.Lookup gives it.
const mimeAppleDiskImage = "application/x-apple-diskimage"

// mimeZlib is a DMG candidate: the first chunk of a UDZO image is a zlib stream.
const mimeZlib = "application/zlib"

// udifTrailerSize is the size of the "koly" block, read from the end because a
// UDIF image has no magic at its start.
const udifTrailerSize = 512

const udifVersion = 4

var udifMagic = []byte("koly")

var appleDiskImage *mimetype.MIME

// The magic of a DMG is at the end of the content, out of the bytes mimetype
// reads: its detector never matches and refineType types it.
func init() {
	mimetype.Extend(func([]byte, uint32) bool { return false }, mimeAppleDiskImage, ".dmg")
	appleDiskImage = mimetype.Lookup(mimeAppleDiskImage)
	if appleDiskImage == nil {
		// Unreachable: Extend has just registered the type.
		panic("mimetype does not know " + mimeAppleDiskImage + " after Extend")
	}
}

// dmgCandidate reports whether a content of the detected type may be refined into a DMG:
// only the types mimetype gives the first bytes of a real UDIF image (octet-stream,
// zlib). Any other type is kept, so a trailer never retypes an executable or a text.
func dmgCandidate(detected *mimetype.MIME) bool {
	return detected != nil && (detected.String() == mimeOctetStream || detected.String() == mimeZlib)
}

// isUDIFTrailer reports whether b, the last udifTrailerSize bytes of a content,
// is a UDIF trailer: "koly", version 4 and header size 512, big endian.
func isUDIFTrailer(b []byte) bool {
	return len(b) == udifTrailerSize &&
		bytes.Equal(b[:4], udifMagic) &&
		binary.BigEndian.Uint32(b[4:8]) == udifVersion &&
		binary.BigEndian.Uint32(b[8:12]) == udifTrailerSize
}

// refineType gives the type of a content detected by mimetype: a DMG candidate
// (dmgCandidate) that ends with a UDIF trailer is a DMG, any other type is
// returned unchanged without reading. r reads the content, size is its size.
// An error is a failure to read: the caller handles it as a type that could not
// be read (typeErr), as today.
func refineType(detected *mimetype.MIME, r io.ReaderAt, size int64) (*mimetype.MIME, error) {
	if size < udifTrailerSize || !dmgCandidate(detected) {
		return detected, nil
	}
	buf, ok := probeBuffers.Get().(*[]byte)
	if !ok {
		return nil, errors.New("no probe buffer")
	}
	defer probeBuffers.Put(buf)
	trailer := (*buf)[:udifTrailerSize]
	n, err := r.ReadAt(trailer, size-udifTrailerSize)
	// io.ReaderAt may return io.EOF with a full read; any other error, or a short
	// read, means the bytes cannot be trusted.
	if n < udifTrailerSize || (err != nil && !errors.Is(err, io.EOF)) {
		if err == nil || errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, fmt.Errorf("reading the last %d bytes: %w", udifTrailerSize, err)
	}
	if isUDIFTrailer(trailer) {
		return appleDiskImage, nil
	}
	return detected, nil
}

// typeReader types the content r reads, of the given size: the first bytes by
// mimetype, then refineType. An empty content has no type; an error is a failure
// to read, and nothing is typed from bytes read before it.
func typeReader(r io.ReaderAt, size int64) (*mimetype.MIME, error) {
	buf, ok := probeBuffers.Get().(*[]byte)
	if !ok {
		return nil, errors.New("no probe buffer")
	}
	defer probeBuffers.Put(buf)
	n, err := readProbe(r, *buf)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	return refineType(mimetype.Detect((*buf)[:n]), r, size)
}

// detectFileType types the file at path, of the given size, with one open.
func detectFileType(path string, size int64) (*mimetype.MIME, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			logger.Debug("could not close a typed file", slog.String("path", path), slog.String(logErrorKey, closeErr.Error()))
		}
	}()
	return typeReader(f, size)
}
