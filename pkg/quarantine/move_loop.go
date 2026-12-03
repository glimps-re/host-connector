package quarantine

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"time"

	"github.com/glimps-re/host-connector/internal/safepath"
)

// publication is one way of making a name of the destination directory the
// content to move. The loop that resolves name conflicts, and the order publish,
// finish, cleanup, are the same for every way: a move by name, by descriptor,
// or of a verified copy.
type publication interface {
	// publish makes name a name of the content, never replacing anything. It
	// returns ErrDestinationExists when name is taken.
	publish(name string) error
	// finish ends the move once name is published: it removes the source, or
	// takes name back when the source cannot be removed.
	finish(name string) error
	// cleanup removes whatever publish left in the transit directory.
	cleanup()
}

// runPublication publishes p under to.Name, then under next(attempt) while the
// name is taken, finishes the move under the name that was free, and returns
// its reported path.
func runPublication(p publication, to Target, next func(attempt int) (string, bool)) (final string, err error) {
	defer p.cleanup()
	if err = to.check(); err != nil {
		return "", err
	}
	name := to.Name
	for attempt := 0; ; {
		pubErr := p.publish(name)
		if pubErr == nil {
			if err = p.finish(name); err != nil {
				return "", err
			}
			return to.pathOf(name), nil
		}
		if !errors.Is(pubErr, ErrDestinationExists) {
			return "", pubErr
		}
		candidate, ok := next(attempt)
		if !ok {
			return "", pubErr
		}
		name = candidate
		attempt++
	}
}

// conflictNames gives the names next to name a move tries when it is taken: at
// most maxConflicts, each made of the time and the attempt.
func conflictNames(name string, now func() time.Time, maxConflicts int) func(attempt int) (string, bool) {
	return func(attempt int) (string, bool) {
		if attempt >= maxConflicts {
			return "", false
		}
		return ConflictName(name, now(), attempt), true
	}
}

// removeStaged removes a file of the transit directory; a file already gone
// (published by rename) is not an error.
func removeStaged(staging *os.Root, name string) {
	if staging == nil || name == "" {
		return
	}
	if e := staging.Remove(name); e != nil && !errors.Is(e, fs.ErrNotExist) {
		logger.Error("move cannot remove the staged copy", slog.String("file", name), slog.String("error", e.Error()))
	}
}

// removeNamed removes the name the source was found under, once name of dir
// holds its content (the file published). A name that no longer holds the
// source (changed, replaced, gone) is left alone: removed reports false and the
// destination stays. Any other failure takes the destination back and is marked
// with ErrSourceNotRemovable.
func removeNamed(dir *os.Root, name string, published fs.FileInfo, label string, remove func() error) (removed bool, err error) {
	err = remove()
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, safepath.ErrChanged), errors.Is(err, ErrSourceChanged), errors.Is(err, fs.ErrNotExist):
		logger.Warn("the source name no longer holds the file that was copied, it is left alone", slog.String("file", label))
		return false, nil
	default:
		return false, rollback(dir, name, published, fmt.Errorf("could not remove %s after moving it: %w", label, MarkRemovalRefused(err)))
	}
}
