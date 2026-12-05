package handler

import (
	"errors"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"sync"

	"github.com/fsnotify/fsnotify"
	"github.com/glimps-re/host-connector/internal/pathutil"
	"github.com/glimps-re/host-connector/pkg/quarantine"
	"github.com/glimps-re/rfsnotify"
)

// handoffDroppedMsg is the WARN raised when the bridge could not note every
// path, or when the watcher reported an error while bridged.
const handoffDroppedMsg = "files written during the reconfiguration may not be analyzed until they change or a rescan finds them"

// watchHandoff is the watcher of a closed monitor, kept open until the next
// monitor takes it; meanwhile its bridge notes the paths of its events.
type watchHandoff struct {
	watcher *rfsnotify.RWatcher
	skip    func(path string) bool

	mu         sync.Mutex // guards the fields below, written by the bridge
	roots      map[string]os.FileInfo
	removed    []string // roots whose watches take drops
	seen       map[string]struct{}
	used       int64
	dropped    int
	overflowed bool
	finished   bool // finish already ran

	stopOnce sync.Once
	stop     chan struct{}
	done     chan struct{}
}

// watchTakeover is what the next monitor receives.
type watchTakeover struct {
	watcher *rfsnotify.RWatcher
	// roots maps the absolute roots still watched (lost ones excluded) to the
	// identity recorded when their watches were placed.
	roots map[string]os.FileInfo
}

func newWatchHandoff(watcher *rfsnotify.RWatcher, skip func(path string) bool) *watchHandoff {
	return &watchHandoff{
		watcher: watcher,
		skip:    skip,
		roots:   make(map[string]os.FileInfo),
		seen:    make(map[string]struct{}),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
}

// wantsEvent tells whether event may name a new or changed file to analyze.
func wantsEvent(event fsnotify.Event) bool {
	return (event.Has(fsnotify.Create) || event.Has(fsnotify.Write)) && !quarantine.IsTempFile(event.Name)
}

// handOff closes m like Close but leaves its watcher open and bridged; nil
// when m has no watcher (DisableWatcher), then it is exactly Close. A second
// call, or a call after Close, returns nil. The caller owns the result and
// must call take or drop on it exactly once, or the watcher leaks.
func (m *Monitor) handOff() (*watchHandoff, error) {
	if m.watcher == nil {
		return nil, m.Close()
	}
	w := m.startBridge()
	m.awaitClosed(w)
	return w, nil
}

// startBridge closes m and starts the bridge at once, before the goroutines
// of m end: one of them may wait long in the callback, and meanwhile nobody
// would read the events, which would pile up in rfsnotify. It returns nil when
// m was already closed.
func (m *Monitor) startBridge() *watchHandoff {
	first := false
	m.closeOnce.Do(func() {
		first = true
		m.markClosed()
	})
	if !first {
		return nil
	}
	w := newWatchHandoff(m.watcher, m.skip)
	m.lostMu.Lock()
	m.paths.Range(func(key, _ any) bool {
		if root, ok := key.(string); ok {
			w.roots[root] = m.rootIDs[root]
		}
		return true
	})
	// Handed roots never added still have their watches: the next monitor
	// must know them to keep or drop them.
	maps.Copy(w.roots, m.handed)
	m.lostMu.Unlock()
	go w.bridge()
	return w
}

// awaitClosed waits for the goroutines of m, which share the events with the
// bridge until they end, then takes the roots m lost out of w (nil: m was
// already closed).
func (m *Monitor) awaitClosed(w *watchHandoff) {
	m.waitEnded()
	if w == nil {
		return
	}
	lost := m.lostRoots()
	w.mu.Lock()
	defer w.mu.Unlock()
	if m.closingErr.Load() {
		w.overflowed = true
	}
	for _, root := range lost {
		w.forget(root)
	}
}

// bridge notes the events of the watcher until stop.
func (w *watchHandoff) bridge() {
	defer close(w.done)
	for {
		select {
		case <-w.stop:
			return
		case event, ok := <-w.watcher.Events:
			if !ok {
				return
			}
			w.note(event)
		case err, ok := <-w.watcher.Errors:
			if !ok {
				return
			}
			logger.Error(watcherErrorMsg, slog.String("error", err.Error()))
			w.mu.Lock()
			w.overflowed = true
			w.mu.Unlock()
		}
	}
}

// note records the path of event once, within maxCarriedBytes. No stat: the
// bridge must keep up with a flood better than dispatchEvents.
func (w *watchHandoff) note(event fsnotify.Event) {
	if w.skip != nil && w.skip(event.Name) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if event.Has(fsnotify.Remove) || event.Has(fsnotify.Rename) {
		name := filepath.Clean(event.Name)
		if _, ok := w.roots[name]; ok {
			w.forget(name)
		}
	}
	if !wantsEvent(event) {
		return
	}
	if _, ok := w.seen[event.Name]; ok {
		return
	}
	// A hostile flood of distinct paths must not grow the set without bound.
	cost := carriedCost(event.Name)
	if w.used+cost > maxCarriedBytes {
		w.dropped++
		return
	}
	w.seen[event.Name] = struct{}{}
	w.used += cost
}

// forget takes root out of the handed roots, with every root nested in it:
// dropping the watches of root drops theirs too, so the next monitor places
// them again (watchRoot). An enclosing root loses part of its watches too: it
// stays handed without identity. The caller holds mu.
func (w *watchHandoff) forget(root string) {
	for other := range w.roots {
		switch {
		case pathutil.Under(root, other):
			delete(w.roots, other)
		case pathutil.Under(other, root):
			// Still handed, so that adopt drops its watches when it is not
			// watched any more; no identity, so that placeRoot places it again.
			w.roots[other] = nil
		}
	}
	w.removed = append(w.removed, root)
}

// finish stops the bridge and returns the noted paths within room bytes; ok
// is false when it already ran.
func (w *watchHandoff) finish(room int64) (files []carriedFile, dropped int, ok bool) {
	w.stopOnce.Do(func() { close(w.stop) })
	<-w.done
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.finished {
		return nil, 0, false
	}
	w.finished = true
	var used int64
	for path := range w.seen {
		if cost := carriedCost(path); used+cost <= room {
			used += cost
			files = append(files, carriedFile{path: path, examine: true})
		} else {
			dropped++
		}
	}
	dropped += w.dropped
	if dropped > 0 || w.overflowed {
		logger.Warn(handoffDroppedMsg, slog.Int("files", dropped), slog.Int("max_bytes", maxCarriedBytes))
	}
	w.seen = nil
	return files, dropped, true
}

// take stops the bridge and returns the watcher, and the noted paths as
// carriedFile{examine: true} within room bytes (carriedCost); dropped counts
// the others plus those the bridge could not note. Logs one WARN if
// dropped > 0 or the watcher reported an error during the bridge; after such
// an error it closes the watcher and t is nil. Only the first call of take or
// drop returns anything.
func (w *watchHandoff) take(room int64) (t *watchTakeover, files []carriedFile, dropped int) {
	files, dropped, ok := w.finish(room)
	if !ok {
		return nil, nil, 0
	}
	// finish waited for the bridge: nothing writes these fields any more.
	if w.overflowed {
		// A lost event may have been the removal or the rename of any folder:
		// no watch of this watcher can be trusted, a fresh one is placed.
		closeWatcher(w.watcher)
		return nil, files, dropped
	}
	// Removed or renamed roots: the watches under their old names would report
	// paths that no longer exist, or the files of a folder moved elsewhere.
	for _, root := range w.removed {
		dropRootWatches(w.watcher, root)
	}
	return &watchTakeover{watcher: w.watcher, roots: w.roots}, files, dropped
}

// drop is take followed by closing the watcher; it never blocks longer than
// RWatcher.Close.
func (w *watchHandoff) drop(room int64) (files []carriedFile, dropped int) {
	files, dropped, ok := w.finish(room)
	if ok {
		closeWatcher(w.watcher)
	}
	return files, dropped
}

// adopt drops the watches of the handed roots that are not watched any more,
// before the next monitor places any, and returns the handed roots whose
// watches are still in place, with their identity.
func (t *watchTakeover) adopt(watched []string) map[string]os.FileInfo {
	wanted := make(map[string]struct{}, len(watched))
	for _, root := range watched {
		wanted[root] = struct{}{}
	}
	kept := make(map[string]os.FileInfo, len(t.roots))
	var gone []string
	for root, id := range t.roots {
		if _, ok := wanted[root]; ok {
			kept[root] = id
		} else {
			gone = append(gone, root)
		}
	}
	for _, root := range gone {
		// Below a watched root, the watches are that root's too.
		if underAny(root, watched) {
			continue
		}
		dropRootWatches(t.watcher, root)
		for other := range kept {
			if pathutil.Under(root, other) {
				delete(kept, other)
			}
		}
	}
	return kept
}

// close closes the handed watcher, for a monitor that does not use it.
func (t *watchTakeover) close() {
	closeWatcher(t.watcher)
}

func underAny(path string, roots []string) bool {
	for _, root := range roots {
		if root != path && pathutil.Under(root, path) {
			return true
		}
	}
	return false
}

func dropRootWatches(watcher *rfsnotify.RWatcher, root string) {
	if err := watcher.RemoveRecursive(root); err != nil && !errors.Is(err, fsnotify.ErrNonExistentWatch) {
		logger.Debug("could not drop the watches of a watched folder", slog.String("path", root), slog.String("error", err.Error()))
	}
}

func closeWatcher(watcher *rfsnotify.RWatcher) {
	if err := watcher.Close(); err != nil {
		logger.Error("cannot close watcher", slog.String("error", err.Error()))
	}
}
