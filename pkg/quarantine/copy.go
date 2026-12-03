package quarantine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	// ErrContentChanged is returned when the bytes copied do not hash to the
	// SHA256 that was analyzed: the source changed between the analysis and the
	// copy. Nothing is published.
	ErrContentChanged = errors.New("copied content does not match the analyzed content")
	// ErrNoExpectedHash is returned when the SHA256 to check the copy against is
	// missing or malformed: a copy that cannot be verified is never published.
	ErrNoExpectedHash = errors.New("no valid SHA256 to verify the copy against")
)

// copyBlockSize is the size of the blocks of a verified copy: a fixed buffer,
// whatever the size of the file.
const copyBlockSize = 128 << 10

var copyBlocks = sync.Pool{New: func() any {
	b := make([]byte, copyBlockSize)
	return &b
}}

// Replaced in tests: a hook run after every block (a writer that rewrites the
// source, a cancellation) and a wrapper of the writer of the copy (a full disk).
var (
	afterCopyBlock = func(copied int64) {}
	wrapCopyWriter = func(w io.Writer) io.Writer { return w }
)

// MoveVerifiedCopy copies src into a new file of to.Dir, made in to.Staging (on
// the same file system) and never replacing anything, then calls remove, which
// removes the name the source was found under. It fails with ErrContentChanged
// when the copied bytes do not hash to wantSHA256: what is published is exactly
// what was analyzed, whatever the writer of src does afterwards; with
// ErrNoExpectedHash when wantSHA256 is empty or not a SHA256. src is read from
// its start, neither closed nor removed. When to.Name exists the copy, made
// once, takes a ConflictName next to it (up to maxConflicts names) and its path
// is returned. A name that no longer holds the source (changed, replaced, gone)
// is left alone and the copy stays: it is the analyzed content. Any other
// failure of remove takes the copy back, so the file is never in two places,
// and is marked with ErrSourceNotRemovable. A nil remove removes nothing.
func MoveVerifiedCopy(ctx context.Context, src *os.File, remove func() error, to Target, wantSHA256 string, now func() time.Time, maxConflicts int) (string, error) {
	if err := to.check(); err != nil {
		return "", err
	}
	want, err := parseSHA256(wantSHA256)
	if err != nil {
		return "", err
	}
	staging, err := to.transit()
	if err != nil {
		return "", err
	}
	staged, _, err := stageVerified(ctx, src, staging, want)
	if err != nil {
		to.releaseTransit()
		return "", err
	}
	return runPublication(&stagedCopy{to: to, staged: staged, remove: remove, label: src.Name()}, to, conflictNames(to.Name, now, maxConflicts))
}

// MoveEmpty creates to.Name as a new empty file of to.Dir with the permission
// bits of perm (without write for others), under a ConflictName when it exists,
// then removes the source with remove as MoveVerifiedCopy does; label names the
// source in messages. An empty file has no content to verify, and nothing is
// linked or renamed from the source.
func MoveEmpty(remove func() error, label string, perm os.FileMode, to Target, now func() time.Time, maxConflicts int) (string, error) {
	return runPublication(&emptyFile{dir: to.Dir, perm: perm, remove: remove, label: label}, to, conflictNames(to.Name, now, maxConflicts))
}

// emptyFile publishes a new empty file: no inode of the source is involved.
type emptyFile struct {
	dir     *os.Root
	perm    os.FileMode
	remove  func() error
	label   string
	created fs.FileInfo
}

func (e *emptyFile) publish(name string) error {
	f, err := e.dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%w: %s", ErrDestinationExists, name)
	}
	if err != nil {
		return err
	}
	e.created, err = f.Stat()
	if err == nil {
		// On the descriptor, so that the umask does not decide.
		err = f.Chmod(e.perm & copiedMode)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return rollback(e.dir, name, e.created, err)
	}
	return nil
}

// finish makes the new empty file durable, then removes the source. A source that
// is no longer the empty file it was (it was written to meanwhile) is left alone,
// and so the empty copy is taken back: it would stand for a file that has content.
func (e *emptyFile) finish(name string) error {
	if err := syncDir(e.dir); err != nil {
		return rollback(e.dir, name, e.created, fmt.Errorf("could not make %s durable: %w", name, err))
	}
	if e.remove == nil {
		return nil
	}
	removed, err := removeNamed(e.dir, name, e.created, e.label, e.remove)
	if err == nil && !removed {
		return rollback(e.dir, name, e.created, fmt.Errorf("%w: %s is no longer the empty file that was moved", ErrSourceChanged, e.label))
	}
	return err
}

func (*emptyFile) cleanup() {}

// stagedCopy publishes a private, verified copy: the inode of the source is
// never involved.
type stagedCopy struct {
	to     Target
	staged stagedFile
	remove func() error
	label  string
}

func (c *stagedCopy) publish(name string) error {
	_, err := publishNoReplace(c.to.Staging, c.staged.name, c.to.Dir, name)
	return err
}

func (c *stagedCopy) finish(name string) error {
	return finishCopy(c.to.Dir, name, c.staged.info, c.label, c.remove)
}

func (c *stagedCopy) cleanup() {
	removeStaged(c.to.Staging, c.staged.name)
	c.to.releaseTransit()
}

// finishCopy makes the new name of a copy durable, then removes the source: a
// crash between the two must not keep the removal and lose the new name. A
// directory that cannot be synced takes the copy back and keeps the source.
func finishCopy(dir *os.Root, name string, published fs.FileInfo, label string, remove func() error) error {
	if err := syncDir(dir); err != nil {
		return rollback(dir, name, published, fmt.Errorf("could not make %s durable: %w", name, err))
	}
	if remove == nil {
		return nil
	}
	_, err := removeNamed(dir, name, published, label, remove)
	return err
}

func parseSHA256(s string) ([]byte, error) {
	if len(s) != sha256.Size*2 {
		return nil, fmt.Errorf("%w: %q", ErrNoExpectedHash, s)
	}
	b, err := hex.DecodeString(strings.ToLower(s))
	if err != nil {
		return nil, fmt.Errorf("%w: %q", ErrNoExpectedHash, s)
	}
	return b, nil
}

// stageVerified copies src into a new private file of the transit directory,
// hashing what it writes, and returns it once the copy has the wanted hash. On
// any failure nothing is left behind.
func stageVerified(ctx context.Context, src *os.File, staging *os.Root, want []byte) (stagedFile, fs.FileInfo, error) {
	return stagePrivate(src, src.Name(), staging, func(out *os.File, info fs.FileInfo) error {
		sum, n, err := copyHashing(ctx, out, src, info.Size())
		if err != nil {
			return err
		}
		if n != info.Size() {
			return fmt.Errorf("%w: %d bytes read, %d expected", ErrContentChanged, n, info.Size())
		}
		if !bytes.Equal(sum, want) {
			return fmt.Errorf("%w: the copy hashes to %s, want %s", ErrContentChanged, hex.EncodeToString(sum), hex.EncodeToString(want))
		}
		return nil
	}, nil)
}

// copyHashing copies the first size bytes of src, read from the start by
// position (the offset of src is not used and not changed), plus one byte to
// notice a file that grew, and returns their hash and the number of bytes read
// up to size.
func copyHashing(ctx context.Context, dst io.Writer, src io.ReaderAt, size int64) (sum []byte, n int64, err error) {
	buf, ok := copyBlocks.Get().(*[]byte)
	if !ok {
		return nil, 0, errors.New("could not get a copy buffer from the pool")
	}
	defer copyBlocks.Put(buf)
	h := sha256.New()
	w := wrapCopyWriter(dst)
	var off int64
	for {
		if err = ctx.Err(); err != nil {
			return nil, off, err
		}
		toRead := int64(len(*buf))
		if off+toRead > size+1 {
			toRead = size + 1 - off
		}
		if toRead <= 0 {
			break
		}
		read, rerr := src.ReadAt((*buf)[:toRead], off)
		if read > 0 {
			chunk := (*buf)[:read]
			if off+int64(read) > size {
				// More than the size observed: the file grew. Only the observed
				// size is copied; the extra byte tells the caller.
				chunk = chunk[:max(size-off, 0)]
				off += int64(read)
				if _, werr := w.Write(chunk); werr != nil {
					return nil, off, werr
				}
				h.Write(chunk)
				return h.Sum(nil), off, nil
			}
			if _, werr := w.Write(chunk); werr != nil {
				return nil, off, werr
			}
			h.Write(chunk)
			off += int64(read)
			afterCopyBlock(off)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return nil, off, rerr
		}
	}
	return h.Sum(nil), off, nil
}
