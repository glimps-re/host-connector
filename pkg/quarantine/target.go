package quarantine

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glimps-re/host-connector/internal/pathutil"
)

// Target is where a move publishes a file: a directory opened without following
// any link, the transit directory on the same file system, and the name to give.
// Every write goes through the opened directories, one name at a time: a link
// planted in the destination tree after they were opened redirects nothing.
type Target struct {
	// Dir is the directory of the file, opened without following any link
	// (safepath.OpenDir). It is not closed by the move.
	Dir *os.Root
	// Staging is the transit directory of the destination, opened by
	// OpenStaging. It is not closed by the move. When nil, the move opens it
	// from Root only if it has to copy the file.
	Staging *os.Root
	// Root is the destination, which holds StagingDir; it is not closed by the
	// move. With neither Staging nor Root, no copy can be made (ErrNoStaging).
	Root *os.Root
	// Name is the name to give: a single path component.
	Name string
	// Path is Dir/Name as reported (logs, returned paths); it is never opened.
	Path string

	// ownStaging tells that Staging was opened by the move from Root, and
	// must be closed by it.
	ownStaging bool
}

// ErrBadTarget is returned for a Target without directory or whose name is not
// a single path component.
var ErrBadTarget = errors.New("invalid move target")

// ErrNoStaging is returned when a move has to copy the file and its Target has
// no transit directory.
var ErrNoStaging = errors.New("the move needs a copy and has no transit directory")

func (t *Target) check() error {
	if t.Dir == nil || !isComponent(t.Name) {
		return fmt.Errorf("%w: %q", ErrBadTarget, t.Name)
	}
	return nil
}

// isComponent accepts a name that designates an entry of the directory itself:
// no separator, not "." nor "..".
func isComponent(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsRune(name, '/') && filepath.Base(name) == name
}

// transit returns the transit directory, opening it from Root the first time a
// copy needs it: a move that only links or renames never creates it, so an
// unsafe or unwritable transit directory only stops the moves that copy.
func (t *Target) transit() (*os.Root, error) {
	if t.Staging != nil {
		return t.Staging, nil
	}
	if t.Root == nil {
		return nil, ErrNoStaging
	}
	s, err := OpenStaging(t.Root)
	if err != nil {
		return nil, err
	}
	t.Staging, t.ownStaging = s, true
	return s, nil
}

// releaseTransit closes the transit directory if the move opened it.
func (t *Target) releaseTransit() {
	if t.ownStaging {
		closeQuietly(t.Staging, "transit directory")
		t.Staging, t.ownStaging = nil, false
	}
}

// pathOf is the reported path of name, a name of the directory of the target.
func (t *Target) pathOf(name string) string {
	return filepath.Join(filepath.Dir(t.Path), name)
}

// OpenStaging opens the transit directory of dest (StagingDir), creating it with
// mode 0700, without following any link; it fails with ErrStagingUnsafe if it
// is not a private directory of this process owner. The leftovers of crashed
// moves are purged on its first use by this process.
func OpenStaging(dest *os.Root) (*os.Root, error) {
	if err := dest.Mkdir(StagingDir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	pre, err := dest.Lstat(StagingDir)
	if err != nil {
		return nil, err
	}
	label := filepath.Join(dest.Name(), StagingDir)
	if !pre.IsDir() || pathutil.IsLinkLike(pre.Mode()) || !ownedByCurrentUser(pre) || pre.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s", ErrStagingUnsafe, label)
	}
	staging, err := dest.OpenRoot(StagingDir)
	if err != nil {
		return nil, err
	}
	post, err := staging.Stat(".")
	if err != nil || !os.SameFile(pre, post) {
		closeQuietly(staging, "transit directory")
		return nil, fmt.Errorf("%w: %s was replaced while it was opened", ErrStagingUnsafe, label)
	}
	if _, done := stagingPurged.LoadOrStore(label, struct{}{}); !done {
		purgeStaging(staging)
	}
	return staging, nil
}

func purgeStaging(staging *os.Root) {
	d, err := staging.Open(".")
	if err != nil {
		return
	}
	entries, err := d.ReadDir(-1)
	closeQuietly(d, "transit directory")
	if err != nil {
		return
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || time.Since(info.ModTime()) < stagingTTL {
			continue
		}
		if err := staging.Remove(e.Name()); err != nil {
			logger.Warn("cannot purge an old transit file", slog.String("file", e.Name()), slog.String("error", err.Error()))
		}
	}
}

// rollback takes back name, published in dir as the file want, and returns
// cause. The name is removed only while it still is that file: one that a
// consumer of the destination replaced meanwhile is left alone.
func rollback(dir *os.Root, name string, want fs.FileInfo, cause error) error {
	cur, err := dir.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		logger.Error("move cannot roll back the destination", slog.String("file", name), slog.String("error", err.Error()))
	case want == nil || !os.SameFile(cur, want):
		logger.Warn("move does not roll back the destination: the name no longer holds the published file", slog.String("file", name))
	default:
		if e := dir.Remove(name); e != nil && !errors.Is(e, fs.ErrNotExist) {
			logger.Error("move cannot roll back the destination", slog.String("file", name), slog.String("error", e.Error()))
		}
	}
	return cause
}

// publishNoReplace makes name of dir a new name of oldname of from, without
// replacing anything: a hard link (EEXIST is atomic), or when the file system
// refuses links a rename that refuses an existing name (atomically where the
// system offers it, else a check then a rename under an exclusive lock: a small
// window remains against writers outside this process, inside dir). renamed
// reports that oldname is gone rather than still there.
func publishNoReplace(from *os.Root, oldname string, dir *os.Root, name string) (renamed bool, err error) {
	linkMu.RLock()
	err = moveLink(from, oldname, dir, name)
	linkMu.RUnlock()
	switch {
	case err == nil:
		return false, nil
	case errors.Is(err, fs.ErrExist):
		return false, fmt.Errorf("%w: %s", ErrDestinationExists, name)
	case isLinkRefused(err):
		return true, renameNoReplace(from, oldname, dir, name)
	default:
		return false, err
	}
}

// renameNoReplace renames oldname of from to name of dir without ever replacing
// it: atomically when the system offers it, else under an exclusive lock.
func renameNoReplace(from *os.Root, oldname string, dir *os.Root, name string) error {
	handled, err := atomicRename(from, oldname, dir, name)
	if handled {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%w: %s", ErrDestinationExists, name)
		}
		return err
	}
	linkMu.Lock()
	defer linkMu.Unlock()
	if _, err := dir.Lstat(name); err == nil {
		return fmt.Errorf("%w: %s", ErrDestinationExists, name)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return moveRename(from, oldname, dir, name)
}

// PublishResolvingConflicts gives tmpName, a file of dir, the name name, or when
// it is taken a ConflictName next to it (up to maxConflicts names), never
// replacing anything; the last ErrDestinationExists is returned past that.
// created is the file as it was when the caller created it (Stat of its
// descriptor): a tmpName that holds another file now, swapped by whoever can
// write in dir, is refused with ErrSourceChanged. It returns the name the file
// now has. tmpName is gone once it succeeds; on failure it is left to the
// caller.
func PublishResolvingConflicts(dir *os.Root, tmpName string, created fs.FileInfo, name string, now func() time.Time, maxConflicts int) (string, error) {
	if dir == nil || created == nil || !isComponent(tmpName) {
		return "", fmt.Errorf("%w: %q", ErrBadTarget, tmpName)
	}
	cur, err := dir.Lstat(tmpName)
	if err != nil {
		return "", err
	}
	if !os.SameFile(cur, created) {
		return "", fmt.Errorf("%w: %s is no longer the file that was written", ErrSourceChanged, tmpName)
	}
	final, err := runPublication(&dirRename{dir: dir, tmp: tmpName, info: created}, Target{Dir: dir, Name: name, Path: name}, conflictNames(name, now, maxConflicts))
	if err != nil {
		return "", err
	}
	return filepath.Base(final), nil
}

// dirRename publishes a file of the directory under another name of it.
type dirRename struct {
	dir     *os.Root
	tmp     string
	info    fs.FileInfo
	renamed bool
}

func (r *dirRename) publish(name string) (err error) {
	r.renamed, err = publishNoReplace(r.dir, r.tmp, r.dir, name)
	return err
}

func (r *dirRename) finish(name string) error {
	// publish linked or renamed by name: a writer of dir may have swapped the
	// temporary name around it, so the published name must hold the file that
	// was written. Otherwise the name and the temporary file are not ours to
	// touch.
	if pub, err := r.dir.Lstat(name); err != nil || !os.SameFile(pub, r.info) {
		return fmt.Errorf("%w: %s does not hold the file that was written", ErrSourceChanged, name)
	}
	if err := syncDir(r.dir); err != nil {
		return rollback(r.dir, name, r.info, fmt.Errorf("could not make %s durable: %w", name, err))
	}
	if r.renamed {
		return nil
	}
	cur, err := r.dir.Lstat(r.tmp)
	if err != nil || !os.SameFile(cur, r.info) {
		return rollback(r.dir, name, r.info, fmt.Errorf("%w: %s is no longer the file that was published", ErrSourceChanged, r.tmp))
	}
	if err := r.dir.Remove(r.tmp); err != nil {
		return rollback(r.dir, name, r.info, fmt.Errorf("could not remove %s after publishing it: %w", r.tmp, err))
	}
	return nil
}

func (*dirRename) cleanup() {}
