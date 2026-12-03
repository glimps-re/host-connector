package quarantine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"

	"github.com/glimps-re/host-connector/internal/crossdev"
)

// pathMove moves a file known by its name in the folder from, opened once: every
// later look at the source (check, copy, removal) goes through that folder, so a
// folder swapped meanwhile cannot make it act on a file of the same name
// elsewhere. The copy made across devices is read under ctx and must hash to
// sha256. Only systems without a verified descriptor use it.
type pathMove struct {
	ctx     context.Context
	sha256  string
	src     string
	from    *os.Root
	oldname string
	to      Target
	staged  stagedFile
	srcInfo fs.FileInfo
	// published is the file name was given: the source itself, or its copy.
	published fs.FileInfo
	renamed   bool
}

func (m *pathMove) publish(name string) error {
	for {
		var (
			renamed bool
			err     error
		)
		if m.staged.name != "" {
			m.published = m.staged.info
			renamed, err = publishNoReplace(m.to.Staging, m.staged.name, m.to.Dir, name)
		} else {
			if m.published, err = m.from.Lstat(m.oldname); err != nil {
				return err
			}
			renamed, err = publishNoReplace(m.from, m.oldname, m.to.Dir, name)
		}
		switch {
		case err == nil:
			m.renamed = renamed
			return nil
		case crossdev.Is(err) && m.staged.name == "":
			if m.staged, m.srcInfo, err = m.stage(); err != nil {
				return err
			}
		default:
			return err
		}
	}
}

// stage copies the source into the transit directory.
func (m *pathMove) stage() (stagedFile, fs.FileInfo, error) {
	want, err := parseSHA256(m.sha256)
	if err != nil {
		return stagedFile{}, nil, err
	}
	in, err := m.from.Open(m.oldname)
	if err != nil {
		return stagedFile{}, nil, err
	}
	defer func() {
		if e := in.Close(); e != nil {
			logger.Error("move cannot close the source file", slog.String("file", m.src), slog.String("error", e.Error()))
		}
	}()
	staging, err := m.to.transit()
	if err != nil {
		return stagedFile{}, nil, err
	}
	return stageVerified(m.ctx, in, staging, want)
}

func (m *pathMove) finish(name string) error {
	copied := m.staged.name != ""
	if copied {
		if err := syncDir(m.to.Dir); err != nil {
			return rollback(m.to.Dir, name, m.published, fmt.Errorf("could not make %s durable: %w", name, err))
		}
	}
	switch {
	case m.renamed && !copied:
		return nil // the rename moved the source itself
	case !copied:
		return m.removeSource(name, true)
	default:
		return m.removeCopiedSource(name)
	}
}

func (m *pathMove) cleanup() {
	removeStaged(m.to.Staging, m.staged.name)
	m.to.releaseTransit()
}

// removeSource ends a link-based move: only the old name is left to remove,
// provided it still is the file that was linked. When the removal fails the
// destination is taken back too, so the file is never in two places.
func (m *pathMove) removeSource(name string, linked bool) error {
	srcInfo, err := m.from.Lstat(m.oldname)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return rollback(m.to.Dir, name, m.published, fmt.Errorf("could not examine %s after moving it: %w", m.src, err))
	}
	if linked {
		dstInfo, err := m.to.Dir.Lstat(name)
		if err != nil || !os.SameFile(srcInfo, dstInfo) {
			// The name now holds another file than the one that was linked: the
			// destination is not what was verified either, it is taken back.
			return rollback(m.to.Dir, name, m.published, fmt.Errorf("%w: %s is no longer the file that was moved", ErrSourceChanged, m.src))
		}
	}
	if err := m.from.Remove(m.oldname); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return rollback(m.to.Dir, name, m.published, fmt.Errorf("could not remove %s after moving it: %w", m.src, MarkRemovalRefused(err)))
	}
	return nil
}

// removeCopiedSource removes the source after a copy, unless it changed since it
// was read: then the copy is removed and the source is kept.
func (m *pathMove) removeCopiedSource(name string) error {
	now, err := m.from.Lstat(m.oldname)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !unchanged(m.srcInfo, now) {
		return rollback(m.to.Dir, name, m.published, fmt.Errorf("%w: %s", ErrSourceChanged, m.src))
	}
	return m.removeSource(name, false)
}
