//go:build linux

package main

import (
	"context"
	"fmt"
	"time"
)

// maxCleanupDepth is how deep the cleanup goes: one descriptor is open per
// level, so a tree of any depth cannot exhaust them.
const maxCleanupDepth = 128

// errTooDeep is returned by removeEmptyDirs, alongside the stats, when a part of the
// tree was left because it is deeper than maxCleanupDepth.
var errTooDeep = fmt.Errorf("the tree is deeper than %d levels: the deeper part was left", maxCleanupDepth)

// minEmptyDirAge is the least age of an empty folder for it to be removed, whatever
// the delay of the sessions: a folder being filled slowly must not disappear
// between two of its files.
const minEmptyDirAge = time.Minute

// maxCleanupRetries bounds how many times the cleanup of one session is run
// again for folders kept because they were too recent.
const maxCleanupRetries = 3

// cleanupStats is what a cleanup did: folders removed, folders left on purpose
// (not empty, too recent, protected, swapped), and operations that failed, with
// the first of their errors.
type cleanupStats struct {
	removed, kept, failed int
	// young counts the empty folders kept only because they are too recent.
	young    int
	firstErr error
}

func (s *cleanupStats) fail(err error) {
	s.failed++
	if s.firstErr == nil {
		s.firstErr = err
	}
}

// emptyDirsRemover removes the empty folders below the session folder root/rel.
type emptyDirsRemover func(ctx context.Context, root, rel string, olderThan time.Duration, protect string) (cleanupStats, error)
