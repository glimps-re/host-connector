package handler

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"io/fs"
	"log/slog"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/connector-integration/sdk/events"
	"github.com/glimps-re/host-connector/internal/monitorstate"
	"github.com/glimps-re/host-connector/internal/pathutil"
	"github.com/glimps-re/host-connector/pkg/config"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/quarantine"
	"github.com/glimps-re/host-connector/pkg/scanner"
	"github.com/glimps-re/rfsnotify"
)

type Monitorer interface {
	Start()
	Close() error
	Add(path string) error
}

// OnNewFileFunc receives a file whose identity id was observed stable. It
// reports whether the file was accepted for processing; a refusal without
// failure leaves the file to be found again by the next rescan.
type OnNewFileFunc func(file string, id scanner.FileIdentity) (accepted bool, err error)

type Config struct {
	// DisableWatcher turns off filesystem events: files are only found by
	// the pre-scan and the periodic rescan (network filesystems where watches
	// are not available or reliable). It requires a non-zero Period.
	DisableWatcher bool
	// FollowSymlinks makes the stability check follow links; without it the
	// link itself is examined (a swapped folder must not lend its target's metadata).
	FollowSymlinks bool
	// Skip, when set, tells paths that must never be reported (the connector
	// work directory): it is checked during the rescan walk and on events.
	Skip     func(path string) bool
	PreScan  bool
	Period   sdk.Duration
	ModDelay sdk.Duration
	// MaxTrackedBytes bounds the memory of the table of tracked files; zero
	// means defaultMaxTracked. QuotaPercent is the share above which an owner
	// is visited first when the table is full; zero means defaultQuotaPercent.
	MaxTrackedBytes int64
	QuotaPercent    int
	// Owners groups files into owners as declared by the plugins; Watched are
	// the monitored paths (the default owner is the first folder below one).
	Owners  []scanner.OwnerRule
	Watched []string
	// Context carries the values used to push console events; the monitor
	// outlives its cancellation (nil means context.Background).
	Context context.Context

	// moveProcessed tells that processed files leave INPUT (actions.move): it
	// only chooses the advice of the table-full event. Unexported on purpose:
	// set by apply.
	moveProcessed bool
	// pause holds the hand-over of files to analysis; nil takes an open gate.
	// Unexported on purpose: set by apply from the Handler.
	pause *pauseGate
	// state remembers the processed files, nil in memory mode; statePath is
	// its file, named in the console events. reanalyze is the period after
	// which a final outcome is analyzed again, 0 for never, at most
	// maxReanalyzePeriod. Set by apply.
	state     *monitorstate.Binding
	statePath string
	reanalyze time.Duration
	// handoff is the watcher of the previous monitor, used instead of a new
	// one. Unexported on purpose: set by install only.
	handoff *watchTakeover
}

// stateBinding is what the monitor uses of *monitorstate.Binding.
type stateBinding interface {
	stateSink
	Lookup(ctx context.Context, path string) (r monitorstate.Record, found bool, err error)
	Sweep(ctx context.Context, budget int, gone func(path string) bool) (checked, removed int, err error)
	Stats() monitorstate.Stats
}

const (
	defaultMaxTracked   = 256 << 20
	defaultQuotaPercent = 25
	mib                 = 1 << 20

	// adviceMargin is the room the advised table size keeps over the estimate.
	adviceMargin = 1.25

	// minReportInterval spaces the pressure reports raised outside a rescan.
	minReportInterval = time.Minute

	// Console event types of the monitoring table.
	HostMonitorPressure  events.ErrorEventType = "host-monitor-pressure"
	HostMonitorTableFull events.ErrorEventType = "host-monitor-table-full"

	// HostMonitorStalled is raised when files wait for analysis and none was
	// handed to it for several modification delays although files are refused
	// or evicted; its resolution is raised when files are handed again, when no file waits
	// any more, or when the monitor stops.
	HostMonitorStalled events.ErrorEventType = "host-monitor-stalled"

	// HostMonitorStateError is raised when the monitor state database
	// (monitoring.state_db) is corrupt, at its opening or while it runs; its
	// resolution is raised when the monitor stops, or when the next
	// configuration opens the database without finding it corrupt.
	HostMonitorStateError events.ErrorEventType = "host-monitor-state-error"

	// stateSweepBudget is the number of records of the store checked at the end
	// of each rescan.
	stateSweepBudget = 8192
	// lookupTimeout bounds one read of the store: a failed read tracks the file
	// as unknown, which costs one analysis, never a skipped file.
	lookupTimeout = 2 * time.Second
	// maxRetryDelay is the longest delay Finish gives a retry: a stored retry
	// date further away comes from a clock set back.
	maxRetryDelay = retryCeiling * 6 / 5

	// stallFactor and minStallWindow give the time without submission after
	// which the table is told to be stalled: stallFactor modification delays,
	// at least minStallWindow. The check runs once per minReportInterval, so the
	// alert comes up to one minute after the window.
	stallFactor    = 3
	minStallWindow = time.Minute
)

type Monitor struct {
	watcher     *rfsnotify.RWatcher
	skip        func(path string) bool
	stat        func(path string) (fs.FileInfo, error)
	now         func() time.Time // clock of processDue, replaced by tests
	wg          sync.WaitGroup
	cb          OnNewFileFunc // callbacks
	preScan     bool
	period      sdk.Duration
	modDelay    sdk.Duration // modification delay
	paths       *sync.Map
	done        chan struct{}
	closeOnce   sync.Once
	table       *fileTable
	wake        chan struct{} // a deadline earlier than the timer may exist
	seed        maphash.Seed
	walkMu      sync.Mutex
	walkPending map[string]struct{} // folders waiting to be walked
	walkWake    chan struct{}
	ctx         context.Context
	repMu       sync.Mutex // guards pressured, tableFull and lastReport
	pressured   bool
	tableFull   bool
	lastReport  time.Time
	stalled     bool // written by watchStall only
	stallTick   time.Duration
	stallMin    time.Duration
	liveCtx     context.Context // cancelled by Close: a push or a read of the store must not hold it
	liveCancel  context.CancelFunc
	closeEvents sync.Once
	started     atomic.Bool
	move        bool
	lostMu      sync.Mutex
	lost        map[string]bool        // roots removed or renamed, not watched again yet; true once a failed watch was warned
	handed      map[string]os.FileInfo // roots whose watches came with the handed watcher, not added yet, with their identity; guarded by lostMu
	rootIDs     map[string]os.FileInfo // identity of each root when its watches were placed; guarded by lostMu
	rootChecks  atomic.Uint64          // completed checks of the lost roots, read by tests
	lostWake    chan struct{}
	rootCheck   time.Duration
	pause       *pauseGate
	state       stateBinding // nil: memory only
	statePath   string
	reanalyze   time.Duration
	stateSeen   monitorstate.Stats // counters already reported, guarded by repMu
	stateFailed bool               // host-monitor-state-error raised, guarded by repMu
	// stateSkip suspends the lookups until the next rescan: a store that
	// timed out or failed would cost lookupTimeout per file walked.
	stateSkip atomic.Bool
	// closingErr: dispatchEvents read a watcher error once closed, while the
	// bridge already ran; a handed watcher is then not trusted.
	closingErr atomic.Bool
}

func NewMonitor(onNewFile OnNewFileFunc, cfg Config) (*Monitor, error) {
	if cfg.DisableWatcher && cfg.Period == 0 {
		if cfg.handoff != nil {
			cfg.handoff.close()
		}
		return nil, config.ErrWatcherNeedsPeriod
	}
	watched := make([]string, len(cfg.Watched))
	for i, w := range cfg.Watched {
		abs, err := filepath.Abs(w)
		if err != nil {
			if cfg.handoff != nil {
				cfg.handoff.close()
			}
			return nil, fmt.Errorf("could not resolve watched path %q: %w", w, err)
		}
		watched[i] = abs
	}
	var watcher *rfsnotify.RWatcher
	var handed map[string]os.FileInfo
	switch {
	case cfg.handoff != nil && cfg.DisableWatcher:
		cfg.handoff.close()
	case cfg.handoff != nil:
		watcher = cfg.handoff.watcher
		handed = cfg.handoff.adopt(watched)
	case !cfg.DisableWatcher:
		var err error
		watcher, err = rfsnotify.NewWatcher()
		if err != nil {
			return nil, err
		}
	}
	maxBytes, quota := cfg.MaxTrackedBytes, cfg.QuotaPercent
	if maxBytes <= 0 {
		maxBytes = defaultMaxTracked
	}
	if quota <= 0 {
		quota = defaultQuotaPercent
	}
	base := cfg.Context
	if base == nil {
		base = context.Background()
	}
	// Only a monitor that is made says that its delay is short: one that fails to
	// start does not.
	warnShortModDelay(time.Duration(cfg.ModDelay))
	ctx := context.WithoutCancel(base)
	liveCtx, liveCancel := context.WithCancel(ctx)
	gate := cfg.pause
	if gate == nil {
		gate = &pauseGate{}
	}
	m := &Monitor{
		ctx:         ctx,
		liveCtx:     liveCtx,
		liveCancel:  liveCancel,
		stallTick:   minReportInterval,
		stallMin:    minStallWindow,
		watcher:     watcher,
		cb:          onNewFile,
		skip:        cfg.Skip,
		move:        cfg.moveProcessed,
		pause:       gate,
		stat:        statFor(cfg.FollowSymlinks),
		now:         time.Now,
		preScan:     cfg.PreScan,
		period:      cfg.Period,
		modDelay:    cfg.ModDelay,
		paths:       new(sync.Map),
		table:       newFileTable(maxBytes, quota, cfg.Owners, watched),
		wake:        make(chan struct{}, 1),
		seed:        maphash.MakeSeed(),
		walkPending: make(map[string]struct{}),
		walkWake:    make(chan struct{}, 1),
		lost:        make(map[string]bool),
		handed:      handed,
		rootIDs:     make(map[string]os.FileInfo),
		lostWake:    make(chan struct{}, 1),
		rootCheck:   rootCheckInterval,
		done:        make(chan struct{}),
		statePath:   cfg.statePath,
		reanalyze:   cfg.reanalyze,
	}
	// A nil *Binding in the interface would not be nil.
	var sink stateSink
	if cfg.state != nil {
		m.state, sink = cfg.state, cfg.state
	}
	m.table.setState(sink, cfg.reanalyze, m.seed)
	return m, nil
}

// shortModDelay is the modification_delay under which the identity of a file
// stops being a safe proof that it is complete and unchanged.
const shortModDelay = time.Second

// warnShortModDelay says, in the log, what a modification_delay under shortModDelay
// risks. The value is accepted: an operator who knows the file system may want
// it, but he must know that a file still being written can be analyzed
// incomplete, and that a rewrite of the same size within one tick of the
// timestamps of the file system escapes the check of the identity of a file.
func warnShortModDelay(delay time.Duration) {
	if delay >= shortModDelay {
		return
	}
	logger.Warn("modification_delay is short: a file still being written may be analyzed incomplete, and a rewrite of the same size within one timestamp tick of the file system is not seen by the identity check; it must exceed the timestamp granularity of the file system",
		slog.Duration("modification_delay", delay), slog.Duration("recommended_minimum", shortModDelay))
}

// PendingFiles returns how many files detected under the owner whose folder is
// dir have not finished processing (see fileTable.Pending). dir is the name of
// the owner as declared: it is 0 for any other folder, a parent, a sub-folder or
// a file of the owner.
func (m *Monitor) PendingFiles(dir string) int {
	return m.table.Pending(filepath.Clean(dir))
}

func statFor(followSymlinks bool) func(string) (fs.FileInfo, error) {
	if followSymlinks {
		return os.Stat
	}
	return os.Lstat
}

func (m *Monitor) Close() (err error) {
	m.closeOnce.Do(func() {
		if m.watcher != nil {
			if e := m.watcher.Close(); e != nil {
				logger.Error("cannot close watcher", slog.String("error", e.Error()))
				err = fmt.Errorf("cannot close watcher, error: %w", e)
			}
		}
		m.markClosed()
	})
	m.waitEnded()
	return err
}

// markClosed tells the goroutines of m to end. Call it once, in closeOnce.
func (m *Monitor) markClosed() {
	close(m.done)
	m.liveCancel()
}

// waitEnded waits for the goroutines of m, then resolves its console events.
func (m *Monitor) waitEnded() {
	m.wg.Wait()
	m.closeEvents.Do(m.resolveOnClose)
	m.started.Store(false)
}

func (m *Monitor) Start() {
	if m.watcher != nil {
		m.wg.Go(func() {
			m.dispatchEvents()
		})
		m.wg.Go(func() {
			m.watchLostRoots()
		})
	}
	if m.period != 0 {
		m.wg.Go(func() {
			m.periodicalScan()
		})
	}
	m.wg.Go(func() {
		m.scanFiles()
	})
	m.wg.Go(func() {
		m.walkQueue()
	})
	m.wg.Go(func() {
		m.watchStall()
	})
	m.started.Store(true)
	if m.preScan {
		m.paths.Range(func(key, _ any) bool {
			if root, ok := key.(string); ok {
				m.preScanPath(root)
			}
			return true
		})
	}
}

func (m *Monitor) periodicalScan() {
	ticker := time.NewTicker(time.Duration(m.period))
	defer ticker.Stop()
	for {
		select {
		case <-m.done:
			return
		case <-ticker.C:
			m.rescan()
		}
	}
}

// rescan walks every root, then purges what was not seen. Only the folders that
// could not be read protect the entries below them.
func (m *Monitor) rescan() {
	m.stateSkip.Store(false)
	m.table.BeginRescan()
	var unreadable []string
	overflow := false
	filesSeen := 0
	m.paths.Range(func(key, _ any) bool {
		root, ok := key.(string)
		if !ok {
			m.paths.Delete(key)
			return true
		}
		dirs, over, files := m.walkRoot(root, maxUnreadableDirs-len(unreadable), true)
		filesSeen += files
		unreadable = append(unreadable, dirs...)
		overflow = overflow || over
		return true
	})
	m.table.EndRescan(unreadable, overflow)
	if overflow {
		logger.Warn("too many folders could not be read at rescan: every tracked file is protected for this rescan", slog.Int("folders", maxUnreadableDirs))
	}
	m.sweepState(unreadable, overflow)
	m.reportPressure(filesSeen)
}

// beforeWalk is called between the link check of a root and its walk; tests
// use it to swap the root for a link at the worst moment.
var beforeWalk = func(string) {}

// maxUncheckedFiles bounds the files a walk discovers between two checks of
// its root (rootGuard): what it must forget if the root was swapped.
const maxUncheckedFiles = 256

// rootGuard tells whether a walked root still is the folder it was when its
// walk started. It is checked at every folder, every maxUncheckedFiles files
// and at the end: one Lstat each time.
type rootGuard struct {
	root string
	// pre is the root as the walk found it; nil if it could not be examined
	// (the walk then reports the root itself).
	pre fs.FileInfo
	// since lists the files discovered since the last check that found the
	// root unchanged.
	since []string
}

// replaced tells whether the root is no longer pre (a link, another folder,
// or gone). When it is unchanged, the files discovered so far are confirmed.
func (g *rootGuard) replaced() bool {
	if g.pre == nil {
		return false
	}
	now, err := os.Lstat(g.root)
	if err == nil && !pathutil.IsLinkLike(now.Mode()) && os.SameFile(g.pre, now) {
		g.since = g.since[:0]
		return false
	}
	return true
}

// sweepState checks a batch of the records of the store at the end of a rescan
// and removes those of the files gone: not under a watched root, skipped,
// missing or now a folder. Like EndRescan, it keeps what the rescan could not
// see: a path under an unreadable folder is kept without a stat, and nothing is
// swept when overflow is true (lost root, unmounted share: the files are
// recognised when they are back).
func (m *Monitor) sweepState(unreadable []string, overflow bool) {
	if m.state == nil || overflow {
		return
	}
	dirs := dirSet(unreadable)
	var roots []string
	m.paths.Range(func(key, _ any) bool {
		if root, ok := key.(string); ok {
			roots = append(roots, root)
		}
		return true
	})
	gone := func(path string) bool {
		if underAnyDir(dirs, path) {
			return false
		}
		if !slices.ContainsFunc(roots, func(root string) bool { return pathutil.Under(root, path) }) {
			return true
		}
		if m.skip != nil && m.skip(path) {
			return true
		}
		info, err := m.stat(path)
		if err != nil {
			return errors.Is(err, fs.ErrNotExist)
		}
		return info.IsDir()
	}
	checked, removed, err := m.state.Sweep(m.liveCtx, stateSweepBudget, gone)
	if err != nil && m.liveCtx.Err() == nil && !m.state.Stats().Failed {
		logger.Warn("could not sweep the monitor state database", slog.String("error", err.Error()))
	}
	logger.Debug("monitor state database swept", slog.Int("checked", checked), slog.Int("removed", removed))
}

// maxRescanWarns caps the per-root Warn logs of one rescan: a network
// filesystem can deny access to thousands of directories at every rescan.
const maxRescanWarns = 10

// walkRoot is walkTree without cut, for the rescan.
func (m *Monitor) walkRoot(root string, room int, walked bool) (unreadable []string, overflow bool, files int) {
	unreadable, overflow, files, _ = m.walkTree(root, room, walked)
	return unreadable, overflow, files
}

// walkTree tracks every file under root. An unreadable entry is logged and
// skipped so the other entries are still visited; the folders that could not be
// read are returned, which protects the entries below them from the purge: an
// unreadable entry, a missing root (e.g. unmounted share) or an interrupted
// walk. A subdirectory removed during the walk is not one: its files are
// really gone. At most room folders are listed, whatever the walk meets (a
// hostile tree must not grow the list); overflow tells that more were met.
//
// walked is true for the walk of a rescan: its files are tracked by
// TrackWalked, which rotates each owner through its files. The folder walks of
// events pass false (Track). A walk stopped by m.done or a root that cannot be
// read, or swapped for a link, adds the root to unreadable: EndRescan then
// leaves the cursors below it.
// files counts the non-directory entries handed to discover, which sizes the
// table advice of the table-full event. It is indicative: low when the walk
// stops early or folders cannot be read, high when roots are nested. cut is
// true when m.done stopped the walk before its end.
func (m *Monitor) walkTree(root string, room int, walked bool) (unreadable []string, overflow bool, files int, cut bool) {
	add := func(dir string) {
		if len(unreadable) >= room {
			overflow = true
			return
		}
		unreadable = append(unreadable, dir)
	}
	root = filepath.Clean(root)
	// A root swapped for a link since it was watched or queued is not walked:
	// the walk would track files out of the tree. A swap during the walk can
	// still make it list the entries of the link's target, since WalkDir reads
	// every folder by name: the guard drops what was discovered once it sees
	// the swap, and those files are never opened anyway (safepath refuses a
	// root that is a link).
	pre, preErr := os.Lstat(root)
	if preErr == nil && pathutil.IsLinkLike(pre.Mode()) {
		logger.Warn("link to a folder ignored", slog.String("path", root))
		add(root)
		return unreadable, overflow, 0, false
	}
	guard := rootGuard{root: root}
	if preErr == nil {
		guard.pre = pre
	}
	swapped := false
	beforeWalk(root)
	warns, skipped := 0, 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		select {
		case <-m.done:
			add(root)
			cut = true
			return fs.SkipAll
		default:
		}
		if walkErr == nil && path == root && !d.IsDir() {
			if pathutil.IsLinkLike(d.Type()) {
				swapped = true
			} else {
				logger.Warn("watched path is not a folder, not walked", slog.String("path", root))
				add(root)
			}
			return fs.SkipAll
		}
		if walkErr != nil {
			isRoot := path == root
			if !isRoot && errors.Is(walkErr, fs.ErrNotExist) {
				logger.Debug("path removed during rescan", slog.String("path", path))
			} else {
				dir := path
				if !isRoot && (d == nil || !d.IsDir()) {
					dir = filepath.Dir(path)
				}
				add(filepath.Clean(dir))
				if warns < maxRescanWarns {
					warns++
					logger.Warn("cannot access path at rescan", slog.String("path", path), slog.String("error", walkErr.Error()))
				} else {
					skipped++
					logger.Debug("cannot access path at rescan", slog.String("path", path), slog.String("error", walkErr.Error()))
				}
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if m.skip != nil && m.skip(path) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if path != root && guard.replaced() {
				swapped = true
				return fs.SkipAll
			}
			return nil
		}
		if quarantine.IsTempFile(path) {
			return nil
		}
		files++
		m.discover(path, false, walked)
		guard.since = append(guard.since, path)
		if len(guard.since) >= maxUncheckedFiles && guard.replaced() {
			swapped = true
			return fs.SkipAll
		}
		return nil
	})
	if swapped || guard.replaced() {
		logger.Warn("link to a folder ignored", slog.String("path", root), slog.String("reason", "the watched path was replaced during its walk"))
		add(root)
		for _, p := range guard.since {
			m.table.Forget(p)
		}
		files -= len(guard.since)
	}
	if err != nil {
		add(root)
		logger.Error("cannot walk dir at rescan", slog.String("path", root), slog.String("error", err.Error()))
	}
	if skipped > 0 {
		logger.Warn("more paths could not be accessed at rescan", slog.String("root", root), slog.Int("more", skipped))
	}
	return unreadable, overflow, files, cut
}

// discover starts tracking path. A rescan only marks the files it already
// tracks (no stat); an event always examines the file, so that a change pushes
// its deadline back. walked (files met by the walk of a rescan) tracks with
// TrackWalked.
func (m *Monitor) discover(path string, examine, walked bool) {
	now := m.now()
	unknown := false
	if !examine {
		switch m.table.Touch(path, now) {
		case touchSeen:
			return
		case touchReopened:
			m.wakeScan()
			return
		case touchUnknown:
			// looked up in the store after the stat, tracked when not recognised
			unknown = true
		case touchDone:
			// a processed file is compared to its stamp below (one stat)
		}
	}
	info, err := m.stat(path)
	if err != nil {
		m.table.Forget(path)
		return
	}
	if info.IsDir() {
		// A folder created or moved in: its files may predate the watch placed
		// on it, so they are walked like at a rescan. A link to a folder is never
		// walked: it would lead out of the monitored tree (the work directory,
		// /etc, a parent), or loop.
		if scanner.IsLinkToFolder(path) {
			logger.Warn("link to a folder ignored", slog.String("path", path))
			return
		}
		m.preScanPath(path)
		return
	}
	id := scanner.IdentityOf(info)
	if unknown {
		if m.recall(path, id, walked, now) {
			return
		}
		// The lookup may have waited up to lookupTimeout.
		now = m.now()
	}
	track := m.table.Track
	if walked {
		track = m.table.TrackWalked
	}
	admitted := track(path, id, now, stabilityDeadline(id, now, time.Duration(m.modDelay)))
	if admitted {
		m.wakeScan()
	}
	if m.period == 0 {
		m.reportPressureIfDue(now)
	}
}

// recall looks path up in the store and handles a recognised file: a final
// outcome not due for reanalysis, or a retry not due yet, is recalled into the
// free room of the table (nothing to analyze); a retry that came due is
// resumed with its counters. It returns false when the file must be tracked as
// unknown: not found, changed, final outcome due, or a read error. It runs
// without any lock of the table.
func (m *Monitor) recall(path string, id scanner.FileIdentity, walked bool, now time.Time) (handled bool) {
	if m.state == nil || m.stateSkip.Load() {
		return false
	}
	if m.state.Stats().Failed {
		m.suspendLookups("the monitor state database is corrupt")
		return false
	}
	r, found, err := m.lookup(m.liveCtx, path)
	if err != nil {
		logger.Debug("monitor state lookup failed: the file is tracked as unknown", slog.String("path", path), slog.String("error", err.Error()))
		if errors.Is(err, context.DeadlineExceeded) {
			m.suspendLookups("a read of the monitor state database timed out")
		}
		return false
	}
	if !found || !recordMatches(r, id) {
		return false
	}
	// Dates in the future (clock set back) would postpone the reanalysis or the
	// retry until the clock reaches them.
	r.Analyzed = min(r.Analyzed, now.Unix())
	if r.RetryAt == 0 {
		if reanalyzeDue(time.Unix(r.Analyzed, 0), now, m.reanalyze, path, m.seed) {
			return false
		}
		m.table.Recall(path, id, r, now)
		return true
	}
	r.RetryAt = min(r.RetryAt, now.Add(maxRetryDelay).Unix())
	if now.Before(time.Unix(r.RetryAt, 0)) {
		m.table.Recall(path, id, r, now)
		return true
	}
	if m.table.Resume(path, id, now, stabilityDeadline(id, now, time.Duration(m.modDelay)), walked, r.Attempts, r.Resource) {
		m.wakeScan()
	}
	return true
}

// suspendLookups stops the lookups until the next rescan, with one warning.
func (m *Monitor) suspendLookups(why string) {
	if m.stateSkip.CompareAndSwap(false, true) {
		logger.Warn(why+": the files met until the next rescan are tracked as unknown and analyzed again", slog.String("file", m.statePath))
	}
}

// lookup reads the record of path, for at most lookupTimeout.
func (m *Monitor) lookup(parent context.Context, path string) (monitorstate.Record, bool, error) {
	ctx, cancel := context.WithTimeout(parent, lookupTimeout)
	defer cancel()
	return m.state.Lookup(ctx, path)
}

// wakeScan tells the timer goroutine that a deadline earlier than its timer may
// exist.
func (m *Monitor) wakeScan() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// reportPressureIfDue serves the event-only mode, where no rescan ends to
// report: a refusal or an eviction is raised as soon as it happens, then at
// most once a minute, and the end of the pressure is raised once a minute has
// passed without any.
func (m *Monitor) reportPressureIfDue(now time.Time) {
	m.repMu.Lock()
	if now.Sub(m.lastReport) < minReportInterval || !m.table.HasPressure() && !m.pressured && !m.tableFull && !m.stateDelta().news() {
		m.repMu.Unlock()
		return
	}
	notes := m.collectPressure(now, -1)
	m.repMu.Unlock()
	m.push(m.ctx, notes)
}

func withSeparator(path string) string {
	if strings.HasSuffix(path, string(filepath.Separator)) {
		return path
	}
	return path + string(filepath.Separator)
}

// dispatchEvents reads filesystem events from the watcher and queue these files for scanning.
// Returns when m.done or a watcher channel is closed.
func (m *Monitor) dispatchEvents() {
	var lastConsole time.Time
	muted := 0
	for {
		select {
		case <-m.done:
			return
		case event, ok := <-m.watcher.Events:
			if !ok {
				return
			}
			if m.skip != nil && m.skip(event.Name) {
				continue
			}
			m.reportRootRemoved(event)
			if wantsEvent(event) {
				m.discover(event.Name, true, false)
			}
		case err, ok := <-m.watcher.Errors:
			if !ok {
				return
			}
			logger.Error(watcherErrorMsg, slog.String("error", err.Error()))
			select {
			case <-m.done:
				m.closingErr.Store(true)
			default:
			}
			// An event queue overflow repeats as fast as events come: the console
			// gets at most one line per minReportInterval.
			if now := time.Now(); now.Sub(lastConsole) >= minReportInterval {
				consoleLogger.Error(watcherErrorConsole(err.Error(), muted))
				lastConsole, muted = now, 0
			} else {
				muted++
			}
		}
	}
}

func watcherErrorConsole(text string, muted int) string {
	msg := watcherErrorMsg + ": " + text
	if muted > 0 {
		msg += fmt.Sprintf(" (%d more watcher error(s) since the last one reported here)", muted)
	}
	return msg
}

const (
	watcherErrorMsg = "watcher error"
	// watchedFolderRemovedPrefix starts the error text logged when a watched folder is removed.
	watchedFolderRemovedPrefix = "watched folder removed: "
	// watchedFolderBackMsg starts the log raised when a removed watched folder is watched again.
	watchedFolderBackMsg = "watched folder is back"

	// rootCheckInterval spaces the checks of a removed watched folder: one Lstat
	// per removed folder, and at most one removal and one recovery logged per
	// folder and interval when a folder is removed and recreated in a loop.
	rootCheckInterval = 10 * time.Second
)

// reportRootRemoved logs an error, to the console too, when a watched root is
// removed or renamed, and hands the root to watchLostRoots, which watches it
// again once it is back. Once per loss: a nested root removed and recreated in
// a loop is logged again only after it was watched again.
func (m *Monitor) reportRootRemoved(event fsnotify.Event) {
	if !event.Has(fsnotify.Remove) && !event.Has(fsnotify.Rename) {
		return
	}
	name := filepath.Clean(event.Name)
	if _, ok := m.paths.Load(name); !ok {
		return
	}
	m.lostMu.Lock()
	_, dup := m.lost[name]
	if !dup {
		m.lost[name] = false
	}
	m.lostMu.Unlock()
	if dup {
		return
	}
	logger.Error(watcherErrorMsg, slog.String("error", watchedFolderRemovedPrefix+name))
	consoleLogger.Error(watcherErrorMsg + ": " + watchedFolderRemovedPrefix + name)
	select {
	case m.lostWake <- struct{}{}:
	default:
	}
}

// watchLostRoots checks every rootCheck the roots that were removed, and
// watches again those that are back. Its ticker only runs while a root is lost.
func (m *Monitor) watchLostRoots() {
	var ticker *time.Ticker
	var tick <-chan time.Time
	defer func() {
		if ticker != nil {
			ticker.Stop()
		}
	}()
	for {
		select {
		case <-m.done:
			return
		case <-m.lostWake:
			m.dropLostWatches()
			if ticker == nil {
				ticker = time.NewTicker(m.rootCheck)
				tick = ticker.C
			}
			continue
		case <-tick:
		}
		if m.recoverRoots() == 0 {
			ticker.Stop()
			ticker, tick = nil, nil
		}
	}
}

// dropLostWatches removes the watches left below the lost roots: the
// sub-folders of a renamed root stay watched under their old names, and would
// report the files of the moved folder as if they were still under the root.
func (m *Monitor) dropLostWatches() {
	for _, root := range m.lostRoots() {
		m.dropWatches(root)
	}
}

func (m *Monitor) lostRoots() []string {
	m.lostMu.Lock()
	defer m.lostMu.Unlock()
	return slices.Collect(maps.Keys(m.lost))
}

// recoverRoots watches again the lost roots that are folders again, and walks
// them: their files may predate the new watch. It returns how many stay lost.
func (m *Monitor) recoverRoots() (left int) {
	defer m.rootChecks.Add(1)
	for _, root := range m.lostRoots() {
		// Out of lost while it is watched again: a removal seen meanwhile is a
		// new loss, reported and checked again, not a duplicate of this one.
		m.lostMu.Lock()
		warned := m.lost[root]
		delete(m.lost, root)
		m.lostMu.Unlock()
		err := m.rewatch(root)
		if err == nil {
			logger.Warn(watchedFolderBackMsg, slog.String("path", root))
			consoleLogger.Warn(watchedFolderBackMsg + ": " + root + " is watched again")
			m.preScanPath(root)
			continue
		}
		left++
		if !warned && !errors.Is(err, errRootNotBack) {
			warned = true
			msg := fmt.Sprintf("watched folder is back but cannot be watched: %s; it is checked again every %s", err, m.rootCheck)
			logger.Warn(msg)
			consoleLogger.Warn(msg)
		}
		m.lostMu.Lock()
		if _, again := m.lost[root]; !again {
			m.lost[root] = warned
		}
		m.lostMu.Unlock()
	}
	return left
}

// errRootNotBack tells that a lost root is not a folder again.
var errRootNotBack = errors.New("not a folder")

// rewatch places the watches of root again when it is a folder again. The
// watches a renamed root left under its old names are dropped first.
func (m *Monitor) rewatch(root string) error {
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || pathutil.IsLinkLike(info.Mode()) {
		return errRootNotBack
	}
	m.dropWatches(root)
	return m.watchRoot(root)
}

func (m *Monitor) dropWatches(root string) {
	dropRootWatches(m.watcher, root)
}

// watchRoot refuses a root that does not exist or is a link (refuseLinkRoot),
// then places its watches. The root is examined again once they are placed: a
// root swapped meanwhile (for a link to /etc, say) loses its watches and is
// refused, or the walk that follows would lead out of the tree. A file root is
// never lost: rfsnotify only watches folders, so no removal event names it.
func (m *Monitor) watchRoot(root string) error {
	before, err := refuseLinkRoot(root)
	if err != nil {
		return err
	}
	if m.watcher == nil {
		return nil
	}
	// Partial watches are kept on failure: below a nested root they are also
	// those of the enclosing root.
	if err := m.watcher.AddRecursive(root); err != nil {
		return fmt.Errorf("error watching %s: %w", root, err)
	}
	after, err := os.Lstat(root)
	if err != nil || pathutil.IsLinkLike(after.Mode()) || !os.SameFile(before, after) {
		m.dropWatches(root)
		return fmt.Errorf("error watching %s: the watched path was replaced while its watches were placed", root)
	}
	m.recordRoot(root, after)
	return nil
}

// recordRoot remembers the identity of root, handed with the watcher. On
// Windows a FileInfo loads its identity from the path at its first os.SameFile:
// only an info already compared is recorded, or a later comparison would read
// the folder that replaced root.
func (m *Monitor) recordRoot(root string, id os.FileInfo) {
	m.lostMu.Lock()
	m.rootIDs[root] = id
	m.lostMu.Unlock()
}

// scanFiles is the only goroutine that owns the deadlines: one timer, set to the
// earliest of them, whatever the number of tracked files.
func (m *Monitor) scanFiles() {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		// Paused: no timer on deadlines that pass meanwhile, they stay due.
		resumed := m.pause.waitCh()
		var due <-chan time.Time
		if resumed == nil {
			if next, ok := m.table.NextDeadline(); ok {
				timer.Reset(max(time.Until(next), 0))
			} else {
				timer.Reset(time.Hour)
			}
			due = timer.C
		}
		select {
		case <-m.done:
			return
		case <-resumed:
		case <-m.wake:
			if resumed != nil && m.period == 0 {
				m.reportPressureIfDue(m.now())
			}
		case <-due:
			m.processDue()
		}
	}
}

func (m *Monitor) stallWindow() time.Duration {
	return max(stallFactor*time.Duration(m.modDelay), m.stallMin)
}

// watchStall runs the stall check from its own goroutine: scanFiles is
// blocked while the callback is, which is the very case to tell.
func (m *Monitor) watchStall() {
	ticker := time.NewTicker(m.stallTick)
	defer ticker.Stop()
	for {
		select {
		case <-m.done:
			return
		case now := <-ticker.C:
			if due, since := m.pause.remindDue(now); due {
				logger.Error(pausedMsg, slog.Duration("paused_for", now.Sub(since).Round(time.Second)))
			}
			m.checkStall(now)
		}
	}
}

// checkStall tells the operator when files wait for analysis while none was
// handed to it for stallWindow although files are refused or evicted, and when
// that ends. It pushes on transitions only and is called by watchStall alone.
// A pause is wanted, not a stall: the state is kept while paused and the window
// starts again at the resume.
func (m *Monitor) checkStall(now time.Time) {
	if m.pause.waitCh() != nil {
		return
	}
	info := m.table.Stall()
	if resumed := m.pause.lastResume(); !info.StarvedSince.IsZero() && resumed.After(info.StarvedSince) {
		info.StarvedSince = resumed
	}
	stalled := info.Waiting > 0 && !info.StarvedSince.IsZero() && now.Sub(info.StarvedSince) >= m.stallWindow()
	if stalled == m.stalled {
		return
	}
	m.stalled = stalled
	note := pressureNote{resolution: true, key: HostMonitorStalled, msg: "files are handed to analysis again"}
	switch {
	case stalled:
		note = pressureNote{key: HostMonitorStalled, msg: stallMessage(info, now)}
	case info.Waiting == 0:
		note.msg = "no file waits for analysis any more"
	}
	m.push(m.liveCtx, []pressureNote{note})
}

// resolveStallOnClose resolves an alert still raised when the monitor stops:
// nothing watches it any more.
func (m *Monitor) resolveStallOnClose() {
	if !m.stalled {
		return
	}
	m.stalled = false
	ctx, cancel := context.WithTimeout(context.WithoutCancel(m.ctx), notifyTimeout)
	defer cancel()
	msg := "the monitor stopped: files are no longer watched for a stall"
	logger.Info(msg)
	if err := eventHandler.NotifyResolution(ctx, msg, HostMonitorStalled); err != nil {
		logger.Warn("could not push console event", slog.String("type", string(HostMonitorStalled)), slog.String("error", err.Error()))
	}
}

// resolveOnClose resolves the alerts of the monitor still raised when it stops.
func (m *Monitor) resolveOnClose() {
	m.resolveStallOnClose()
	m.resolveStateOnClose()
}

// resolveStateOnClose resolves host-monitor-state-error raised by this monitor:
// the next configuration reopens the database.
func (m *Monitor) resolveStateOnClose() {
	m.repMu.Lock()
	failed := m.stateFailed
	m.stateFailed = false
	m.repMu.Unlock()
	if !failed {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(m.ctx), notifyTimeout)
	defer cancel()
	msg := "the monitor stopped: the monitor state database is opened again with the next configuration"
	logger.Info(msg)
	if err := eventHandler.NotifyResolution(ctx, msg, HostMonitorStateError); err != nil {
		logger.Warn("could not push console event", slog.String("type", string(HostMonitorStateError)), slog.String("error", err.Error()))
	}
}

func stallMessage(info stallInfo, now time.Time) string {
	since := now.Sub(info.StarvedSince).Round(time.Second)
	if !info.NextDeadline.After(now) {
		return fmt.Sprintf("%d file(s) wait for analysis and none was handed to it for %s although files are refused or evicted: the analysis does not take files (check the workers and the detect service)", info.Waiting, since)
	}
	return fmt.Sprintf("%d file(s) wait for analysis and none was handed to it for %s: files are evicted from the monitoring table before their modification_delay; increase monitoring.max_tracked_memory", info.Waiting, since)
}

// processDue hands to the callback the files whose deadline has passed and
// whose metadata did not change meanwhile; a changed one waits again. No lock
// is held while stat or the callback run.
func (m *Monitor) processDue() {
	if m.period == 0 {
		m.reportPressureIfDue(m.now())
	}
	for {
		select {
		case <-m.done:
			return
		default:
		}
		if m.pause.waitCh() != nil {
			return
		}
		path, stamp, ok := m.table.PopDue(m.now())
		if !ok {
			return
		}
		info, err := m.stat(path)
		if err != nil {
			m.table.Forget(path)
			continue
		}
		if cur := scanner.IdentityOf(info); !cur.Equal(stamp) {
			now := m.now()
			m.table.Requeue(path, cur, now, stabilityDeadline(cur, now, time.Duration(m.modDelay)))
			continue
		}
		accepted, err := m.cb(path, stamp)
		switch {
		case errors.Is(err, context.Canceled):
			// The submissions were stopped because the monitor closes: the entry
			// stays submitted without an outcome, so that it is carried to the
			// next monitor (unfinished).
			return
		case errors.Is(err, scanner.ErrRefused):
			// Refused without failure (empty file, link): asking again at every
			// rescan would be refused again, until the file changes.
			logger.Debug("file refused", slog.String("path", path), slog.String("reason", err.Error()))
			m.table.Finish(path, finishArgs{Now: m.now(), Submitted: stamp, Current: stamp})
		case err != nil:
			logger.Error("could not scan file", slog.String("path", path), slog.String("err", err.Error()), slog.String(datamodel.LogSourceKey, "monitor"))
			m.table.Forget(path)
		case !accepted:
			// Nothing will report an outcome: the file is found again later.
			m.table.Forget(path)
		}
	}
}

// reportPressure tells the operator what the rescan took from whom, and when
// it stopped. The first event names the owners that were refused or evicted;
// the second one is raised when processed files fill the table. filesSeen is
// what the walk of the rescan found, zero or negative when no walk ended.
func (m *Monitor) reportPressure(filesSeen int) {
	m.repMu.Lock()
	notes := m.collectPressure(m.now(), filesSeen)
	m.repMu.Unlock()
	m.push(m.ctx, notes)
}

// pressureNote is one event to push: an error, or the resolution of one.
type pressureNote struct {
	resolution bool
	key        events.ErrorEventType
	msg        string
}

// notifyTimeout bounds one push to the console: the table must never wait on it.
const notifyTimeout = 5 * time.Second

// collectPressure takes the pressure of the table and decides what to tell. It
// runs under repMu; the events are pushed after the lock is released.
func (m *Monitor) collectPressure(now time.Time, filesSeen int) (notes []pressureNote) {
	rep := m.table.TakePressure()
	if rep.CursorlessTurns > 0 {
		logger.Warn("monitoring table: files refused or evicted while no rotation slot was left, or inside a group of paths sharing their first bytes under their folder: they rotate without priority; raise max_tracked_memory or shorten the paths",
			slog.Int("files", rep.CursorlessTurns), slog.Int("shared_bytes", maxCursorPath))
	}
	stateLines, failed := m.takeStateStats()
	if failed {
		notes = append(notes, pressureNote{key: HostMonitorStateError, msg: stateErrorMessage(m.statePath)})
		m.lastReport = now
	}
	tablePressure := rep.Refused > 0 || len(rep.Owners) > 0 || rep.Others > 0
	if tablePressure || len(stateLines) > 0 {
		msg := strings.Join(stateLines, "; ")
		if tablePressure {
			msg = strings.Join(append([]string{describePressure(rep)}, stateLines...), "; ")
		}
		notes = append(notes, pressureNote{key: HostMonitorPressure, msg: msg})
		m.pressured = true
		m.lastReport = now
	} else if m.pressured {
		m.pressured = false
		m.lastReport = now
		notes = append(notes, pressureNote{resolution: true, key: HostMonitorPressure, msg: "monitoring table pressure ended"})
	}
	switch {
	case rep.FullOfDone:
		notes = append(notes, pressureNote{key: HostMonitorTableFull, msg: tableFullMessage(rep, m.table.maxBytes, m.move, filesSeen)})
		m.tableFull = true
		m.lastReport = now
	case m.tableFull:
		m.tableFull = false
		m.lastReport = now
		notes = append(notes, pressureNote{resolution: true, key: HostMonitorTableFull, msg: "monitoring table no longer full of files left in INPUT"})
	}
	return notes
}

// stateDelta is what the store has to report since the last report.
type stateDelta struct {
	st              monitorstate.Stats
	dropped, pruned int64
	failed          bool // failure not raised yet
}

func (d stateDelta) news() bool { return d.dropped > 0 || d.pruned > 0 || d.failed }

// stateDelta reads the store counters against the last report; zero in memory
// mode. The caller holds repMu.
func (m *Monitor) stateDelta() stateDelta {
	if m.state == nil {
		return stateDelta{}
	}
	st := m.state.Stats()
	return stateDelta{
		st:      st,
		dropped: st.Dropped - m.stateSeen.Dropped,
		pruned:  st.Pruned - m.stateSeen.Pruned,
		failed:  st.Failed && !m.stateFailed,
	}
}

// takeStateStats returns the sentences of host-monitor-pressure about the
// writes the store lost since the last report, and whether its failure must be
// raised now (once per monitor). The caller holds repMu.
func (m *Monitor) takeStateStats() (lines []string, raiseFailed bool) {
	if m.state == nil {
		return nil, false
	}
	d := m.stateDelta()
	if n := d.dropped; n > 0 {
		logger.Warn("analyzed files could not be recorded in the monitor state database", slog.Int64("files", n))
		lines = append(lines, fmt.Sprintf("%d analyzed file(s) could not be recorded in the monitor state database: they will be analyzed again if the table evicts them or the connector restarts", n))
	}
	if n := d.pruned; n > 0 {
		logger.Warn("the monitor state database reached its cap", slog.Int64("records", n))
		lines = append(lines, fmt.Sprintf("the state database reached its cap: %d records were dropped, those files will be analyzed again; increase monitoring.max_tracked_memory (the cap is 16 times it) or remove processed files from INPUT", n))
	}
	m.stateSeen = d.st
	if d.failed {
		m.stateFailed = true
	}
	return lines, d.failed
}

func stateErrorMessage(path string) string {
	return fmt.Sprintf("the monitor state database is corrupt: files it recorded will be analyzed again; restart the connector or apply the configuration again to recreate it (the corrupt file is kept as %s.corrupt)", path)
}

func (m *Monitor) push(parent context.Context, notes []pressureNote) {
	for _, n := range notes {
		ctx, cancel := context.WithTimeout(parent, notifyTimeout)
		var err error
		switch {
		case n.resolution:
			logger.Info(n.msg)
			err = eventHandler.NotifyResolution(ctx, n.msg, n.key)
		case n.key == HostMonitorTableFull || n.key == HostMonitorStalled || n.key == HostMonitorStateError:
			logger.Error(n.msg)
			consoleLogger.Error(n.msg)
			err = eventHandler.NotifyError(ctx, n.key, errors.New(n.msg))
		default:
			logger.Warn(n.msg)
			consoleLogger.Warn(n.msg)
			err = eventHandler.NotifyError(ctx, n.key, errors.New(n.msg))
		}
		cancel()
		if err != nil {
			logger.Warn("could not push console event", slog.String("type", string(n.key)), slog.String("error", err.Error()))
		}
	}
}

// tableFullMessage tells why the table is full of processed files and what to
// do about it. filesSeen is the number of files of the last rescan walk, zero
// or negative when unknown; the size advice needs it, and is left out when the
// table already holds as many files as the walk saw.
func tableFullMessage(rep pressureReport, maxBytes int64, move bool, filesSeen int) string {
	switch {
	case move:
		return fmt.Sprintf("the monitoring table is full of processed files left in INPUT (%d files): they are analyzed again when the table evicts them; remove them from INPUT", rep.DoneFiles)
	case filesSeen <= 0 || rep.Files <= 0 || filesSeen <= rep.Files:
		return "the monitoring table is too small for the files monitored: processed files are evicted and analyzed again; increase monitoring.max_tracked_memory"
	}
	need := math.Ceil(float64(filesSeen) * float64(rep.Used) / float64(rep.Files) * adviceMargin / mib)
	floor := maxBytes/mib + 1
	if maxBytes%mib != 0 {
		floor++
	}
	return fmt.Sprintf("the monitoring table is too small for the %d files monitored: processed files are evicted and analyzed again at the next rescans; increase monitoring.max_tracked_memory to about %d MiB", filesSeen, max(int64(need), floor))
}

func describePressure(rep pressureReport) string {
	owners := slices.SortedFunc(maps.Values(rep.Owners), func(a, b *ownerPressure) int { return cmp.Compare(a.Owner, b.Owner) })
	var b strings.Builder
	fmt.Fprintf(&b, "monitoring table under pressure: %d file(s) refused", rep.Refused)
	for _, p := range owners {
		fmt.Fprintf(&b, "; %q holds %d bytes, evicted %d waiting, %d to retry, %d final, %d refused (they are rescanned)", p.Owner, p.Share, p.Waiting, p.Retry, p.Final, p.RefusedFiles)
	}
	if rep.Others > 0 {
		fmt.Fprintf(&b, "; %d more file(s) of other owners", rep.Others)
	}
	if rep.CursorlessTurns > 0 {
		fmt.Fprintf(&b, "; %d file(s) were refused or evicted while no rotation slot was left, or inside a group of paths sharing their first %d bytes under their folder: they rotate without priority, raise max_tracked_memory or shorten the paths", rep.CursorlessTurns, maxCursorPath)
	}
	return b.String()
}

// refuseLinkRoot fails when path does not exist, is itself a symbolic link or
// a Windows junction, or sits where another account can redirect it
// (pathutil.CheckRootAncestors, wrapping pathutil.ErrUnsafeAncestor). A root
// swapped for a link after the check is not followed by the walk, and its
// files are opened without following it.
func refuseLinkRoot(path string) (fs.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("error watching %s: %w", path, err)
	}
	if pathutil.IsLinkLike(info.Mode()) {
		return nil, fmt.Errorf("error watching %s: the watched path is a symbolic link, configure the folder it points to", path)
	}
	if err := pathutil.CheckRootAncestors(path); err != nil {
		return nil, fmt.Errorf("error watching %s: %w", path, err)
	}
	return info, nil
}

// Add watches path, made absolute. It refuses a path that does not exist, that
// is itself a symbolic link or junction, or whose location another account can
// redirect (refuseLinkRoot); adding a path already watched is a no-op.
func (m *Monitor) Add(path string) error {
	// Absolute, like the watched paths of the table: the walk yields paths of
	// the same form, or a user would be split into one owner per sub-folder.
	path, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("error watching %s: %w", path, err)
	}
	if _, ok := m.paths.Load(path); ok {
		return nil
	}
	if err := m.placeRoot(path); err != nil {
		return err
	}
	m.paths.Store(path, struct{}{})
	if m.preScan && m.started.Load() {
		m.preScanPath(path)
	}
	return nil
}

// placeRoot watches root (watchRoot), unless the handed watcher still watches
// that same folder: then the tree is not walked again. A root replaced while
// no monitor ran (its rename gives no event on Windows) is watched afresh.
func (m *Monitor) placeRoot(root string) error {
	m.lostMu.Lock()
	id, handed := m.handed[root]
	delete(m.handed, root)
	m.lostMu.Unlock()
	if !handed {
		return m.watchRoot(root)
	}
	info, err := refuseLinkRoot(root)
	if err != nil {
		m.dropWatches(root)
		return err
	}
	if !os.SameFile(id, info) {
		m.dropWatches(root)
		return m.watchRoot(root)
	}
	m.recordRoot(root, info)
	return nil
}

// preScanPath asks for the files already under root to be tracked (at start,
// when a path is added, or when a folder appears). A single goroutine walks, one
// folder at a time; a folder whose walk is already waiting, or whose parent's
// is, is not queued again: `mkdir -p` of depth N asks for one walk, not N.
func (m *Monitor) preScanPath(root string) {
	root = filepath.Clean(root)
	m.walkMu.Lock()
	for dir := root; ; {
		if _, covered := m.walkPending[dir]; covered {
			m.walkMu.Unlock()
			return
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	m.dropBelow(root)
	m.walkPending[root] = struct{}{}
	m.walkMu.Unlock()
	select {
	case m.walkWake <- struct{}{}:
	default:
	}
}

// walkQueue is the only consumer of the folders to walk. The unreadable
// folders it meets are not reported: only a rescan purges, and only a rescan
// needs them. It returns when the monitor closes; a folder whose walk the
// close cut is queued again, for unfinished to carry.
func (m *Monitor) walkQueue() {
	for {
		select {
		case <-m.done:
			return
		case <-m.walkWake:
		}
		for {
			root, ok := m.nextWalk()
			if !ok {
				break
			}
			if _, _, _, cut := m.walkTree(root, 0, false); cut {
				// The folders still queued stay there: their walks would stop
				// at once.
				m.preScanPath(root)
				return
			}
		}
	}
}

// dropBelow removes from the queue the folders below root: its walk covers
// them. The caller holds walkMu.
func (m *Monitor) dropBelow(root string) {
	prefix := withSeparator(root)
	for other := range m.walkPending {
		if strings.HasPrefix(other, prefix) {
			delete(m.walkPending, other)
		}
	}
}

// nextWalk takes a folder to walk.
func (m *Monitor) nextWalk() (string, bool) {
	m.walkMu.Lock()
	defer m.walkMu.Unlock()
	for root := range m.walkPending {
		delete(m.walkPending, root)
		return root, true
	}
	return "", false
}

// FileDone records the end of the processing of a file the callback accepted:
// the entry stays as it is (a processed file is not read again) until the file
// changes, or until a failure is due for another attempt. It never blocks on
// the pipeline: one stat outside any lock, then a short critical section.
func (m *Monitor) FileDone(o scanner.FileOutcome) {
	if o.Kind == scanner.OutcomeResource && m.liveCtx.Err() != nil {
		// Closed: the stop of the Connector cut the file. It stays in flight,
		// its counters untouched, and the next monitor takes it at once
		// (unfinished, carry).
		return
	}
	info, err := m.stat(o.Location)
	if err != nil {
		m.table.Forget(o.Location)
		return
	}
	now := m.now()
	current := scanner.IdentityOf(info)
	gaveUp, reopened := m.table.Finish(o.Location, finishArgs{
		Retry:     o.Kind != scanner.OutcomeFinal,
		Resource:  o.Kind == scanner.OutcomeResource,
		Now:       now,
		Base:      m.retryBase(),
		Jitter:    m.jitter(o.Location),
		Submitted: o.Identity,
		Current:   current,
		Deadline:  stabilityDeadline(current, now, time.Duration(m.modDelay)),
	})
	if reopened {
		m.wakeScan()
	}
	if gaveUp {
		logger.Error("giving up on a file after repeated failures, it is left in place", slog.String("path", o.Location), slog.Int("attempts", maxAttempts))
		consoleLogger.Error(fmt.Sprintf("giving up on %s after %d attempts: its processing keeps failing, the file is left in place", o.Location, maxAttempts))
	}
}

// retryBase is the delay before the first retry: the rescan period, one minute
// when there is none (the retry then waits for the next event on the file).
func (m *Monitor) retryBase() time.Duration {
	if m.period > 0 {
		return time.Duration(m.period)
	}
	return retryFloor
}

// jitter spreads the retries of files that failed together: a fraction in
// [-0.2, 0.2) that depends on the path.
func (m *Monitor) jitter(path string) float64 {
	return float64(maphash.String(m.seed, path)%1000)/1000*0.4 - 0.2
}

// carriedFile is a file the previous monitor had not finished.
type carriedFile struct {
	path               string
	stamp              scanner.FileIdentity
	due                time.Time // when it may be submitted again; zero: at once
	attempts, resource uint8
	// examine: identity unknown (an event the closed monitor did not handle,
	// or a folder it had not walked); carry discovers it like an event.
	examine bool
}

// carriedOverhead is what a carriedFile takes in memory besides its path.
const carriedOverhead = 128

// carriedCost is the unit of the maxCarriedBytes budget.
func carriedCost(path string) int64 { return int64(len(path)) + carriedOverhead }

// unfinished returns the files of the table that are not done: waiting for
// stability, due, in flight, or due for a retry, then the folders still
// waiting to be walked (examine), within room bytes (carriedCost); dropped
// counts the others. Call it after Close and after the Connector shut down, so
// that every outcome is in.
func (m *Monitor) unfinished(room int64) (files []carriedFile, dropped int) {
	files, dropped, used := m.unfinishedFiles(room)
	m.walkMu.Lock()
	defer m.walkMu.Unlock()
	for dir := range m.walkPending {
		if cost := carriedCost(dir); used+cost <= room {
			used += cost
			files = append(files, carriedFile{path: dir, examine: true})
		} else {
			dropped++
		}
	}
	return files, dropped
}

func (m *Monitor) unfinishedFiles(room int64) (files []carriedFile, dropped int, used int64) {
	t := m.table
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, f := range t.files {
		c := carriedFile{path: f.path, stamp: f.stamp, attempts: f.attempts, resource: f.resource}
		switch {
		case f.phase == phaseWaiting:
			c.due = f.deadline
		case f.phase == phaseDone && f.retryAt.IsZero():
			continue
		case f.phase == phaseDone:
			c.due = f.retryAt
		}
		if cost := carriedCost(f.path); used+cost <= room {
			used += cost
			files = append(files, c)
		} else {
			dropped++
		}
	}
	return files, dropped, used
}

// carry tracks files of a previous monitor in this one, before Start, with
// their counters (fileTable.Resume): due at once, or at their retry. A path to
// examine is discovered like an event: a file is tracked after its stability
// delay, a folder is walked, a missing path is ignored. A path no longer under
// a watched path, or internal to the connector, is dropped. It returns how
// many files with an identity the table refused (admission bounds).
func (m *Monitor) carry(files []carriedFile) (refused int) {
	now := m.now()
	for _, f := range files {
		if !m.watches(f.path) {
			continue
		}
		if f.examine {
			m.discover(f.path, true, false)
			continue
		}
		due := now
		if f.due.After(now) {
			due = f.due
		}
		if !m.table.Resume(f.path, f.stamp, now, due, false, f.attempts, f.resource) {
			refused++
		}
	}
	return refused
}

// watches tells whether path lies under a watched path and is not internal to
// the connector.
func (m *Monitor) watches(path string) bool {
	if m.skip != nil && m.skip(path) {
		return false
	}
	for _, root := range m.table.watched {
		if pathutil.Under(root, path) {
			return true
		}
	}
	return false
}
