package quarantine

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

// StagingDir is the private directory, at the root of a destination, where a
// file crossing file systems is copied before being linked to its final name.
// Whoever consumes the destination must ignore it.
const StagingDir = ".gmhost-staging"

// maxFileNameLen is the usual file name limit, in bytes.
const maxFileNameLen = 255

// stagingTTL is how old a leftover of a crashed move must be to be purged.
const stagingTTL = 24 * time.Hour

var (
	// ErrDestinationExists is returned when the destination of a move is
	// taken: moves never overwrite.
	ErrDestinationExists = errors.New("destination already exists")
	// ErrStagingUnsafe is returned when the transit directory is not a private
	// directory of this process owner.
	ErrStagingUnsafe = errors.New("transit directory is not a private directory")
	// ErrSourceNotRemovable is returned when the source of a move cannot be
	// removed for a lasting reason (permission, read-only file system): the
	// moved file is taken back, retrying cannot help.
	ErrSourceNotRemovable = errors.New("source cannot be removed")
	// ErrSourceChanged is returned when the source changed while it was copied.
	ErrSourceChanged = errors.New("source changed while it was moved")
)

// Replaced in tests: a refused link, a system without atomic rename, a
// directory that cannot be synced, a collision of transit names.
var (
	moveLink         = rootLinkOS
	moveRename       = rootRenameOS
	osRemove         = os.Remove
	atomicRename     = renameAtNoReplaceOS
	syncDir          = syncRoot
	stagedNameSuffix = randomHex
)

// linkMu lets links run in parallel while the rename fallback, which has to
// check then rename, excludes them and itself within this process. Consumers of
// the destination can still create the name in between: the window stays inside
// the opened folder and nothing is followed, at worst their file is replaced.
var linkMu sync.RWMutex

// stagingPurged remembers the transit directories already purged.
var stagingPurged sync.Map

// IsRemovalRefused reports whether err is the refusal of the file system or of
// its permissions (EACCES, EPERM, EROFS): a lasting one, retrying cannot help.
func IsRemovalRefused(err error) bool {
	return errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EROFS)
}

// MarkRemovalRefused wraps a refusal of a removal in ErrSourceNotRemovable.
func MarkRemovalRefused(err error) error {
	if IsRemovalRefused(err) {
		return fmt.Errorf("%w: %w", ErrSourceNotRemovable, err)
	}
	return err
}

// stagedFile is a private copy in the transit directory: its name there and
// what it is (the identity a rollback checks).
type stagedFile struct {
	name string
	info fs.FileInfo
}

// copiedMode is what a copy keeps of the mode of the source: the permission
// bits, without setuid, setgid or sticky, and without write for others (a file
// the connector publishes must not be writable by anyone).
const copiedMode = 0o775

// stagePrivate creates a new private file in the transit directory, has fill
// write the content of in into it, then verify check the source, and makes the
// file durable. Nothing is left behind on failure.
func stagePrivate(in *os.File, label string, staging *os.Root, fill func(out *os.File, info fs.FileInfo) error, verify func(info fs.FileInfo) error) (staged stagedFile, info fs.FileInfo, err error) {
	if staging == nil {
		return stagedFile{}, nil, ErrNoStaging
	}
	info, err = in.Stat()
	if err != nil {
		return stagedFile{}, nil, err
	}
	if !info.Mode().IsRegular() {
		return stagedFile{}, nil, fmt.Errorf("%s is not a regular file", label)
	}
	name, out, err := createStaged(staging)
	if err != nil {
		return stagedFile{}, nil, err
	}
	defer func() {
		if err != nil {
			removeStaged(staging, name)
			staged = stagedFile{}
		}
	}()
	err = fill(out, info)
	if err == nil && verify != nil {
		err = verify(info)
	}
	if err == nil {
		err = out.Chmod(info.Mode() & copiedMode)
	}
	if err == nil {
		err = out.Sync()
	}
	var copied fs.FileInfo
	if err == nil {
		copied, err = out.Stat()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	return stagedFile{name: name, info: copied}, info, err
}

// unchanged reports whether now is the very file that before described: same
// identity, size, modification time and, where the system tells it, change
// time. A rewrite with the modification time reset moves the change time, a
// swap for another file changes the identity.
func unchanged(before, now fs.FileInfo) bool {
	if !os.SameFile(before, now) || before.Size() != now.Size() || !before.ModTime().Equal(now.ModTime()) {
		return false
	}
	b, bok := changeTime(before)
	n, nok := changeTime(now)
	return !bok || !nok || b.Equal(n)
}

func createStaged(staging *os.Root) (string, *os.File, error) {
	var lastErr error
	for range 5 {
		name, err := stagedNameSuffix(8)
		if err != nil {
			return "", nil, err
		}
		f, err := staging.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return name, f, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", nil, err
		}
		lastErr = err
	}
	return "", nil, lastErr
}

// ConflictName returns the name given to a file whose destination dst is
// taken: <base>.conflict-<UTC time>[-n]<ext>, in the same directory. The name
// never exceeds 255 bytes: the base is cut first, on a character boundary,
// then the extension when even that is not enough; the suffix is never cut.
func ConflictName(dst string, t time.Time, n int) string {
	dir, name := filepath.Split(dst)
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	suffix := ".conflict-" + t.UTC().Format("20060102T150405Z")
	if n > 0 {
		suffix += "-" + strconv.Itoa(n)
	}
	if room := maxFileNameLen - len(suffix); len(ext) > room {
		ext = truncateOnRune(ext, room)
	}
	return FitName(dir, base, suffix+ext)
}

// FitName joins dir, base and suffix into a path whose last element stays
// within 255 bytes: the base is cut, on a character boundary, never the suffix.
func FitName(dir, base, suffix string) string {
	if room := maxFileNameLen - len(suffix); len(base) > room {
		base = truncateOnRune(base, room)
	}
	return dir + base + suffix
}

func truncateOnRune(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
