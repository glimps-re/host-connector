package handler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/alecthomas/units"
	"github.com/glimps-re/connector-integration/sdk/events"
	"github.com/glimps-re/go-gdetect/pkg/gdetect"
	"github.com/glimps-re/host-connector/pkg/config"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
	"github.com/glimps-re/host-connector/pkg/quarantine"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

const (
	// HostConfigRejected stays raised until a Configure succeeds: the console
	// and the connector disagree on the configuration while it lasts.
	HostConfigRejected events.ErrorEventType = "host-config-rejected"
	// HostConfigUnknownKeys is raised when the console sends keys this version
	// does not know, and resolved by the next Configure without such keys.
	HostConfigUnknownKeys events.ErrorEventType = "host-config-unknown-keys"
	// HostMoveRename is raised at each configuration applied with the move
	// action in rename mode, and resolved by the next one that is not.
	HostMoveRename events.ErrorEventType = "host-move-rename"
	// HostPluginRemovedFilesize is raised at each configuration applied with an
	// entry of the removed filesize_filter plugin in the plugins file, and
	// resolved by the next one without it.
	HostPluginRemovedFilesize events.ErrorEventType = "plugin-removed-filesize-filter"
	// HostPluginRemovedFilepath is HostPluginRemovedFilesize for the removed
	// filepath_filter plugin.
	HostPluginRemovedFilepath events.ErrorEventType = "plugin-removed-filepath-filter"
	// HostPluginRemovedError is HostPluginRemovedFilesize for the removed
	// error_filter plugin.
	HostPluginRemovedError events.ErrorEventType = "plugin-removed-error-filter"
	// HostExtractErrorAsFile is raised at each configuration applied with
	// unanalyzable_policy.extract_error set to as_file, and resolved by the next
	// one that is not.
	HostExtractErrorAsFile events.ErrorEventType = "extract-error-as-file"
)

const extractErrorAsFileWarning = "unanalyzable_policy.extract_error is as_file: an archive that is damaged in a structural way (data after its end, a stub in front of it, members sharing a name) is analyzed as a plain file and delivered when nothing is detected, its members are not analyzed, and a member hidden by the damage can reach the destination; an archive damaged in its data, which may be encrypted, follows unanalyzable_policy.encrypted; use error to keep every damaged archive in place"

const moveRenameWarning = "move.mode is rename: files are moved as the inode that was analyzed, a writer that still holds one open can change what reaches the destination; use copy to publish exactly what was analyzed"

const (
	rejectedNotApplied  = "the previous configuration stays in service; the requested configuration is NOT applied; after a restart the connector will receive the rejected configuration and will not start"
	rejectedInterrupted = "processing was interrupted and resumed with the previous configuration; the requested configuration is NOT applied; after a restart the connector will receive the rejected configuration and will not start"
	rejectedNoConfig    = "no configuration is in service and the connector is not running; the requested configuration is NOT applied; fix it and send it again"
	rejectedStoppedConn = "the connector is stopped; the previous configuration will be used at the next Start; the requested configuration is NOT applied; after a restart the connector will receive the rejected configuration and will not start"
	rejectedStopped     = "the rollback failed too: processing is STOPPED; the requested configuration is NOT applied and the previous one could not be restored; fix the configuration and send it again"
	unknownKeysNoEffect = "these keys have NO effect on this connector; update the connector for them to apply"
)

// rejectReminderEvery is the period of the reminder logged while a rejected
// configuration is still pending. A variable so tests can shorten it.
var rejectReminderEvery = time.Hour

var errGMalwareConfig = errors.New("gmalware client configuration")

// minTrackedMemory keeps the table able to hold more than a few files.
const minTrackedMemory = 1 << 20

// prepared holds what the validation step computed, so the apply steps do not
// parse the configuration again.
type prepared struct {
	maxFileSize             int64
	extractMinSize          int64
	recursiveExtractMaxSize int64
	maxTracked              int64
	moveMinThroughput       int64
	pluginsConfig           []scanner.PluginConfig
	removedPlugins          []scanner.PluginConfig
	pathFilter              *scanner.PathFilter
	reanalyze               time.Duration
}

// maxReanalyzePeriod bounds monitoring.reanalyze_period: a longer period means
// "never" in practice, and keeps the due date of reanalyzeDue within a Duration.
const maxReanalyzePeriod = 10 * 365 * 24 * time.Hour

var (
	errReanalyzeNegative    = errors.New("monitoring.reanalyze_period must not be negative")
	errReanalyzeNeedsPeriod = errors.New("monitoring.reanalyze_period requires monitoring.period: it is checked at rescans")
	errReanalyzeTooShort    = errors.New("monitoring.reanalyze_period must not be shorter than monitoring.period")
)

// reanalyzePeriod validates monitoring.reanalyze_period and returns it, capped
// at maxReanalyzePeriod.
func reanalyzePeriod(conf *config.Config) (time.Duration, error) {
	v, period := time.Duration(conf.Monitoring.ReanalyzePeriod), time.Duration(conf.Monitoring.Period)
	switch {
	case v < 0:
		return 0, fmt.Errorf("%w (%s)", errReanalyzeNegative, v)
	case v == 0:
		return 0, nil
	case period <= 0:
		return 0, errReanalyzeNeedsPeriod
	case v < period:
		return 0, fmt.Errorf("%w (%s < %s)", errReanalyzeTooShort, v, period)
	}
	return min(v, maxReanalyzePeriod), nil
}

// prepare validates conf without any effect on what is running. On disk, it
// only creates the missing parent folder of monitoring.state_db.
func (h *Handler) prepare(conf *config.Config) (p *prepared, err error) {
	if err = config.Validate(conf); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	p = new(prepared)
	if p.pathFilter, err = scanner.NewPathFilter(conf.FilepathFilter.ForbiddenPaths, conf.FilepathFilter.SkippedPaths); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	if p.maxFileSize, err = units.ParseStrictBytes(conf.MaxFileSize); err != nil {
		return nil, fmt.Errorf("could not parse max-file-size: %w", err)
	}
	if conf.ExtractMinSize != "" {
		if p.extractMinSize, err = units.ParseStrictBytes(conf.ExtractMinSize); err != nil {
			return nil, fmt.Errorf("could not parse extract-min-size: %w", err)
		}
	}
	if conf.RecursiveExtractMaxSize != "" {
		if p.recursiveExtractMaxSize, err = units.ParseStrictBytes(conf.RecursiveExtractMaxSize); err != nil {
			return nil, fmt.Errorf("could not parse recursive-extract-max-size: %w", err)
		}
	}
	if conf.Monitoring.MaxTrackedMemory != "" {
		if p.maxTracked, err = units.ParseStrictBytes(conf.Monitoring.MaxTrackedMemory); err != nil {
			return nil, fmt.Errorf("could not parse monitoring.max_tracked_memory %q: %w", conf.Monitoring.MaxTrackedMemory, err)
		}
		if p.maxTracked < minTrackedMemory {
			return nil, fmt.Errorf("monitoring.max_tracked_memory %q is below the minimum of 1MiB", conf.Monitoring.MaxTrackedMemory)
		}
	}
	p.moveMinThroughput = scanner.DefaultMoveMinThroughput
	if conf.Move.MinThroughput != "" {
		if p.moveMinThroughput, err = units.ParseStrictBytes(conf.Move.MinThroughput); err != nil {
			return nil, fmt.Errorf("could not parse move.min_throughput %q: %w", conf.Move.MinThroughput, err)
		}
		if p.moveMinThroughput <= 0 {
			return nil, fmt.Errorf("move.min_throughput %q must be greater than 0", conf.Move.MinThroughput)
		}
	}
	if p.reanalyze, err = reanalyzePeriod(conf); err != nil {
		return nil, err
	}
	if err = scanner.CheckUnanalyzable(unanalyzablePolicy(conf), effectiveMoveMode(conf)); err != nil {
		return nil, err
	}
	switch {
	case p.maxFileSize > maxFileSizeDetect && !conf.GMalwareSyndetect:
		logger.Warn("max file size can't exceed 100MiB, set the value to 100MiB", slog.String("max-file-size", conf.MaxFileSize))
		p.maxFileSize = maxFileSizeDetect
	case p.maxFileSize > maxFileSizeSynDetect:
		logger.Warn("max file size can't exceed 2GiB, set the value to 2GiB", slog.String("max-file-size", conf.MaxFileSize))
		p.maxFileSize = maxFileSizeSynDetect
	case p.maxFileSize <= 0:
		logger.Warn("max file size must be greater than 0, set the value to 100MiB", slog.String("max-file-size", conf.MaxFileSize))
		p.maxFileSize = maxFileSizeDetect
	}
	if err = checkWorkDir(conf); err != nil {
		return nil, err
	}
	if err = checkMoveDestination(conf); err != nil {
		return nil, err
	}
	if err = checkReportLocation(conf.Print.Location); err != nil {
		return nil, err
	}
	if err = checkQuarantineLocation(conf); err != nil {
		return nil, err
	}
	if err = checkStateLocation(conf); err != nil {
		return nil, err
	}
	if _, err = gdetect.NewClientFromConfig(gmalwareClientConfig(conf)); err != nil {
		return nil, fmt.Errorf("%w: %w", errGMalwareConfig, err)
	}
	if p.pluginsConfig, err = readPluginsConfig(conf.PluginsConfig); err != nil {
		return nil, err
	}
	p.pluginsConfig, p.removedPlugins = dropRemovedPlugins(p.pluginsConfig)
	if len(p.removedPlugins) > 0 && len(p.pluginsConfig) == 0 {
		return nil, errOnlyRemovedPlugins
	}
	if err = h.validatePluginsConfig(conf, p.pluginsConfig); err != nil {
		return nil, err
	}
	return p, nil
}

// validatePluginsConfig runs the plugins validation in a scratch directory,
// then checks what they declared against the configuration. Nothing of the
// running connector is touched.
func (h *Handler) validatePluginsConfig(conf *config.Config, pluginsConfig []scanner.PluginConfig) error {
	if len(pluginsConfig) == 0 {
		return nil
	}
	vc, err := scanner.NewValidationContext(conf.WorkDir)
	if err != nil {
		return err
	}
	defer func() {
		if e := vc.Close(); e != nil {
			logger.Warn("could not remove the validation directory", slog.String("error", e.Error()))
		}
	}()
	validate := h.validatePlugins
	if validate == nil {
		validate = scanner.ValidatePlugins
	}
	if err = validate(pluginsConfig, vc); err != nil {
		return fmt.Errorf("plugins validation: %w", err)
	}
	return checkDeclarations(conf, vc.Declarations())
}

func readPluginsConfig(path string) ([]scanner.PluginConfig, error) {
	if path == "" {
		return nil, nil
	}
	warnings, err := plugins.CheckPluginFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("plugins config file: %w", err)
	}
	for _, w := range warnings {
		logger.Warn(w)
	}
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("could not open plugins config file %q: %w", path, err)
	}
	defer func() {
		if e := f.Close(); e != nil {
			logger.Warn("error closing plugin config file", slog.String("file", path), slog.String("error", e.Error()))
		}
	}()
	pluginsConfig, err := decodePluginsConfig(f)
	if err != nil {
		return nil, fmt.Errorf("could not decode plugins config file, error: %w", err)
	}
	return pluginsConfig, nil
}

// apply validates conf, then applies it. A configuration that fails validation
// touches nothing. One that fails while being applied is rolled back to the
// previous configuration; without any previous valid configuration, or when
// the rollback fails too, the connector stops completely.
func (h *Handler) apply(ctx context.Context, conf *config.Config, start bool) (err error) {
	p, err := h.prepare(conf)
	if err != nil {
		return h.refuse(ctx, conf, err)
	}
	if err = h.install(ctx, conf, p, start); err == nil {
		h.commit(ctx, conf)
		h.reportRemovedPlugins(ctx, p.removedPlugins, newRemovedContext(conf))
		return nil
	}
	if ctx.Err() != nil {
		return h.interrupted(ctx, conf, err)
	}
	if !h.configured || conf == h.conf {
		h.conf = conf
		h.failSetup(ctx, err)
		return err
	}

	if errors.Is(err, quarantine.ErrRollbackIncomplete) {
		// Some lock files or entries are in the wrong place: replaying the
		// previous configuration on top would hide it.
		h.failSetup(ctx, err)
		h.notifyRejected(ctx, err, rejectedStopped)
		return err
	}

	rerr := h.replay(ctx, h.conf, start)
	if rerr != nil {
		err = errors.Join(err, fmt.Errorf("rollback failed: %w", rerr))
		if ctx.Err() != nil {
			return h.interrupted(ctx, h.conf, err)
		}
		h.failSetup(ctx, err)
		h.notifyRejected(ctx, err, rejectedStopped)
		return err
	}
	h.notifyRejected(ctx, err, rejectedInterrupted)
	return err
}

// replay applies the previous configuration again after a failed application.
func (h *Handler) replay(ctx context.Context, old *config.Config, start bool) error {
	p, err := h.prepare(old)
	if err != nil {
		return err
	}
	if err = h.install(ctx, old, p, start); err != nil {
		return err
	}
	h.commit(ctx, old)
	h.reportRemovedPlugins(ctx, p.removedPlugins, newRemovedContext(old))
	return nil
}

// errStopping is returned by an application cut because the process stops.
var errStopping = errors.New("the connector is stopping: the configuration was not applied")

// interrupted handles an application whose ctx ended while it, or the replay of
// the previous configuration, was installed:
// the process stops, so a replay, a rejection or host-bad-config would be
// false. What may still run is closed (install can fail before it closes the
// previous connector); the next Start applies the running configuration again.
func (h *Handler) interrupted(ctx context.Context, conf *config.Config, err error) error {
	if !h.configured {
		h.conf = conf
	}
	h.closeRunning(ctx)
	h.dropHandoff()
	h.stopped = true
	h.needSetup = true
	level := slog.LevelWarn
	if errors.Is(err, quarantine.ErrRollbackIncomplete) {
		// Lock files or entries may be left in the wrong place: an operator must
		// check the quarantine before the next start.
		level = slog.LevelError
	}
	logger.Log(ctx, level, "configuration interrupted by the stop of the connector", slog.String("error", err.Error()))
	return fmt.Errorf("%w: %w", errStopping, err)
}

// refuse handles a configuration that failed validation.
func (h *Handler) refuse(ctx context.Context, conf *config.Config, err error) error {
	if !h.configured || conf == h.conf {
		h.conf = conf
		h.failSetup(ctx, err)
		return err
	}
	h.notifyRejected(ctx, err, h.consequence())
	return err
}

// consequence tells what a rejection means in the real state of the connector.
func (h *Handler) consequence() string {
	switch {
	case !h.configured:
		return rejectedNoConfig
	case h.stopped:
		return rejectedStoppedConn
	default:
		return rejectedNotApplied
	}
}

func (h *Handler) commit(ctx context.Context, conf *config.Config) {
	h.conf = conf
	h.configured = true
	h.needSetup = false
	if conf.Actions.Quarantine && conf.Quarantine.Format == string(quarantine.FormatZip) {
		warnZipPasswordPublic()
	}
	warnFollowSymlinks(conf)
	if e := eventHandler.NotifyResolution(ctx, "config setup succeeded", HostConfigError, events.GMalwareConfigError); e != nil {
		logger.Warn("could not push resolution event to connector manager", slog.String("error", e.Error()))
	}
	h.reportMoveMode(ctx, conf)
	h.reportExtractErrorPolicy(ctx, conf)
}

// failSetup stops everything and arms the next Start to apply the
// configuration again.
func (h *Handler) failSetup(ctx context.Context, err error) {
	h.closeRunning(ctx)
	// A stopped connector watches nothing, as after a console Stop.
	h.dropHandoff()
	h.stopped = true
	h.needSetup = true
	key := HostConfigError
	if errors.Is(err, errGMalwareConfig) {
		key = events.GMalwareConfigError
	}
	logger.Error("configuration cannot be applied, connector stopped", slog.String("error", err.Error()))
	if e := eventHandler.NotifyError(ctx, key, err); e != nil {
		logger.Warn("could not push console error", slog.String("error", e.Error()))
	}
}

// closeRunning closes what is running within the bounds of stopBounds: the
// submissions of the monitor and the monitor first, so it stops feeding a
// closing Connector, then the Connector, then the report destination, which
// ongoing analyses write to until Connector.Shutdown returns.
func (h *Handler) closeRunning(ctx context.Context) {
	drain, closing, cancel := h.stopBounds(ctx)
	defer cancel()
	h.shutdownRunning(drain, closing)
}

// cancelSubmits makes a monitor goroutine waiting in SubmitFile return at once:
// the file is not accepted and stays unfinished in the monitor.
func (h *Handler) cancelSubmits() {
	if h.stopSubmits != nil {
		h.stopSubmits()
		h.stopSubmits = nil
	}
}

// shutdownRunning is closeRunning with the two bounds of Connector.Shutdown.
func (h *Handler) shutdownRunning(drain, closing context.Context) (summary scanner.ShutdownSummary) {
	h.cancelSubmits()
	var closed *Monitor
	if h.monitor != nil {
		closed, _ = h.monitor.(*Monitor)
		var e error
		if closed != nil {
			h.dropHandoff()
			h.handoff, e = closed.handOff()
		} else {
			e = h.monitor.Close()
		}
		if e != nil {
			logger.Error("could not close monitor", slog.String("error", e.Error()))
		}
		h.monitor = nil
	}
	if h.Conn != nil {
		summary = h.Conn.Shutdown(drain, closing)
		h.Conn = nil
	}
	if closed != nil {
		// After Connector.Shutdown: the outcomes of the files it cut are in.
		h.keepCarried(closed.unfinished(h.carriedRoom()))
	}
	if h.informDest != nil {
		if e := h.informDest.Close(); e != nil {
			logger.Warn("could not close inform destination", slog.String("error", e.Error()))
		}
		h.informDest = nil
	}
	return summary
}

// install runs the applying steps. 2: stop what runs, rebuild the Connector,
// load the plugins, prepare the monitor. 3: reconfigure the quarantine, last
// because it moves files. 4: start the workers and the monitor.
func (h *Handler) install(ctx context.Context, conf *config.Config, p *prepared, start bool) (err error) {
	setLogLevel(conf)
	var reportFile io.WriteCloser
	informDest := io.WriteCloser(os.Stdout)
	if conf.Print.Location != "" {
		dir := filepath.Dir(conf.Print.Location)
		if err = os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("could not create report directory %q: %w", dir, err)
		}
		reportFile, err = os.OpenFile(filepath.Clean(conf.Print.Location), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			return fmt.Errorf("could not open report location, error: %w", err)
		}
		informDest = reportFile
	}

	h.closeRunning(ctx)
	h.informDest = reportFile

	var (
		conn *scanner.Connector
		done bool
	)
	defer func() {
		if done {
			return
		}
		h.cancelSubmits()
		// The new monitor, never started, is h.monitor: closeRunning hands its
		// watcher over, so that the replay keeps watching.
		if conn != nil {
			drain, closing, cancel := h.stopBounds(ctx)
			conn.Shutdown(drain, closing)
			cancel()
		}
		h.closeRunning(ctx)
	}()

	// After closeRunning: a store replaced here is closed once the analyses of
	// the previous configuration have written their outcomes.
	stateBinding, err := h.openState(ctx, conf, p.pluginsConfig)
	if err != nil {
		return err
	}

	if err = h.setupGMalwareClient(ctx, conf); err != nil {
		return fmt.Errorf("%w: %w", errGMalwareConfig, err)
	}

	quarantineCreated := false
	if conf.Actions.Quarantine && h.Quarantiner == nil {
		if err = h.setupQuarantiner(ctx, conf); err != nil {
			return fmt.Errorf("error init quarantine: %w", err)
		}
		quarantineCreated = true
	}

	var monitorLink atomic.Pointer[Monitor]
	conn, err = h.newConnector(conf, p, informDest, func(o scanner.FileOutcome) {
		if m := monitorLink.Load(); m != nil {
			m.FileDone(o)
		}
	}, func(dir string) int {
		if m := monitorLink.Load(); m != nil {
			return m.PendingFiles(dir)
		}
		return 0
	})
	if err != nil {
		return err
	}
	h.bindQuarantine(conn.GetWorkDir())
	load := h.loadPlugins
	if load == nil {
		load = (*scanner.Connector).LoadPlugins
	}
	if err = load(conn, p.pluginsConfig); err != nil {
		return fmt.Errorf("could not load plugins, error: %w", err)
	}
	if err = checkDeclarations(conf, conn.Declarations()); err != nil {
		return err
	}
	h.Conn = conn

	var handoff *watchTakeover
	if start {
		handoff = h.takeHandoff()
	} else {
		// A monitor that does not start would leave the events piling up
		// unread in the watcher.
		h.dropHandoff()
	}
	submitCtx, stopSubmits := context.WithCancel(ctx)
	mon, err := NewMonitor(h.OnNewFile(submitCtx), Config{
		DisableWatcher: conf.Monitoring.DisableFSWatcher,
		Skip:           conn.IsInternalPath,
		PreScan:        conf.Monitoring.PreScan,
		Period:         conf.Monitoring.Period,
		ModDelay:       conf.Monitoring.ModificationDelay,
		FollowSymlinks: conf.FollowSymlinks,
		moveProcessed:  conf.Actions.Move,
		pause:          &h.pause,
		state:          stateBinding,
		statePath:      h.state.path,
		reanalyze:      p.reanalyze,

		MaxTrackedBytes: p.maxTracked,
		QuotaPercent:    conf.Monitoring.MaxTrackedDirPercent,
		Owners:          conn.TrackingOwners(),
		Watched:         conf.Paths,
		Context:         ctx,
		handoff:         handoff,
	})
	if err != nil {
		stopSubmits()
		return fmt.Errorf("could not init monitoring: %w", err)
	}
	h.monitor = mon
	h.stopSubmits = stopSubmits
	monitorLink.Store(mon)
	if start {
		if err = addWatches(mon, conf.Paths); err != nil {
			return err
		}
	} else if err = checkWatchRoots(conf.Paths); err != nil {
		return err
	}

	if !quarantineCreated {
		if err = h.reconfigureQuarantine(ctx, conf); err != nil {
			return fmt.Errorf("error init quarantine: %w", err)
		}
	}

	if start {
		if err = startConnector(conn); err != nil {
			return fmt.Errorf("could not start host connector workers, error: %w", err)
		}
		h.startMonitor(mon)
		h.stopped = false
	}
	done = true
	return nil
}

// maxCarriedBytes bounds the memory of carried (carriedCost): past it, the
// files are dropped with a warning.
const maxCarriedBytes = 4 << 20

// carriedRoom returns what is left of maxCarriedBytes.
func (h *Handler) carriedRoom() int64 {
	room := int64(maxCarriedBytes)
	for _, f := range h.carried {
		room -= carriedCost(f.path)
	}
	return max(room, 0)
}

// keepCarried adds files to h.carried once per path; dropped is the number of
// files the room left out. Merging keeps what a failed install or a console
// Stop left for the next monitor that starts.
func (h *Handler) keepCarried(files []carriedFile, dropped int) {
	if dropped > 0 {
		logger.Warn("files left unfinished by the stop are not analyzed again until they change or a rescan finds them: too many to carry to the next monitor",
			slog.Int("files", dropped), slog.Int("max_bytes", maxCarriedBytes))
	}
	if len(files) == 0 {
		return
	}
	kept := make(map[string]struct{}, len(h.carried))
	for _, f := range h.carried {
		kept[f.path] = struct{}{}
	}
	for _, f := range files {
		if _, ok := kept[f.path]; !ok {
			kept[f.path] = struct{}{}
			h.carried = append(h.carried, f)
		}
	}
}

// takeHandoff takes the watcher a closed monitor handed over, nil when none,
// and keeps the paths its bridge noted for the next monitor.
func (h *Handler) takeHandoff() *watchTakeover {
	if h.handoff == nil {
		return nil
	}
	t, files, _ := h.handoff.take(h.carriedRoom())
	h.handoff = nil
	// take already warned about the dropped paths.
	h.keepCarried(files, 0)
	return t
}

// dropHandoff is takeHandoff closing the watcher.
func (h *Handler) dropHandoff() {
	if h.handoff == nil {
		return
	}
	files, _ := h.handoff.drop(h.carriedRoom())
	h.handoff = nil
	h.keepCarried(files, 0)
}

// startMonitor starts mon with the files a previous stop left unfinished.
func (h *Handler) startMonitor(mon Monitorer) {
	if m, ok := mon.(*Monitor); ok && len(h.carried) > 0 {
		logger.Info("analyzing again the files left unfinished by the previous stop", slog.Int("files", len(h.carried)))
		if refused := m.carry(h.carried); refused > 0 {
			logger.Warn("the monitoring table has no room for files left unfinished by the previous stop: they are analyzed again only when they change or a rescan finds them",
				slog.Int("files", refused))
		}
		h.carried = nil
	}
	mon.Start()
}

// startConnector starts the workers of conn. A variable so tests can inject a
// failure at the last step of an application.
var startConnector = func(conn *scanner.Connector) error { return conn.Start() }

func addWatches(mon Monitorer, paths []string) error {
	logger.Info("setting up directory monitoring, this may take a while for large directories ...", slog.Int("paths", len(paths)))
	for _, path := range paths {
		if err := mon.Add(path); err != nil {
			return fmt.Errorf("error adding path %s to monitoring: %w", path, err)
		}
	}
	return nil
}

// checkWatchRoots is addWatches for a connector that does not start: the
// monitored paths must pass refuseLinkRoot, or the configuration would fail at
// the next Start.
func checkWatchRoots(paths []string) error {
	for _, path := range paths {
		abs, err := filepath.Abs(path)
		if err != nil {
			return fmt.Errorf("error watching %s: %w", path, err)
		}
		if _, err := refuseLinkRoot(abs); err != nil {
			return err
		}
	}
	return nil
}

// reconfigureQuarantine applies the quarantine settings of conf to the running
// Quarantiner; unchanged settings are left alone.
func (h *Handler) reconfigureQuarantine(ctx context.Context, conf *config.Config) error {
	if !conf.Actions.Quarantine {
		return h.setupQuarantiner(ctx, conf)
	}
	if h.Quarantiner != nil && reflect.DeepEqual(h.qConf, quarantineConfig(conf)) {
		return nil
	}
	return h.setupQuarantiner(ctx, conf)
}

func (h *Handler) newConnector(conf *config.Config, p *prepared, informDest io.WriteCloser, onFileDone func(scanner.FileOutcome), pending func(dir string) int) (*scanner.Connector, error) {
	customAction := make([]scanner.Action, 0)
	if conf.Gui {
		customAction = append(customAction, new(GuiHandleResult))
	}
	quarantiner := h.Quarantiner
	if !conf.Actions.Quarantine {
		quarantiner = nil
	}
	return scanner.NewConnector(scanner.Config{
		QuarantineFolder:    conf.Quarantine.Location,
		MaxFileSize:         p.maxFileSize,
		ExtractMinThreshold: p.extractMinSize,
		Workers:             conf.Workers,
		ExtractWorkers:      conf.ExtractWorkers,
		Password:            conf.Quarantine.Password,
		Timeout:             conf.GMalwareTimeout,
		FollowSymlinks:      conf.FollowSymlinks,
		WorkDir:             conf.WorkDir,
		Roots:               conf.Paths,
		OnFileDone:          onFileDone,
		PendingFiles:        pending,
		Actions: scanner.Actions{
			Log:        conf.Actions.Log,
			Quarantine: conf.Actions.Quarantine,
			Inform:     conf.Actions.Print,
			Verbose:    conf.Print.Verbose,
			Move:       conf.Actions.Move,
			Deleted:    conf.Actions.Delete || conf.Actions.Quarantine,
			InformDest: informDest,
		},
		WaitOpts: gdetect.WaitForOptions{
			SubmitOptions: gdetect.SubmitOptions{
				Tags:        append(conf.GMalwareUserTags, "GMHost"),
				BypassCache: conf.GMalwareBypassCache,
			},
			Timeout:  time.Duration(conf.GMalwareTimeout),
			PullTime: time.Millisecond * 500,
		},
		CustomActions:            customAction,
		Extract:                  conf.Extract,
		RecursiveExtractMaxDepth: conf.RecursiveExtractMaxDepth,
		RecursiveExtractMaxSize:  p.recursiveExtractMaxSize,
		RecursiveExtractMaxFiles: conf.RecursiveExtractMaxFiles,
		MoveTo:                   conf.Move.Destination,
		MoveFrom:                 conf.Move.Source,
		MoveMode:                 effectiveMoveMode(conf),
		MoveMinThroughput:        p.moveMinThroughput,
		Unanalyzable:             unanalyzablePolicy(conf),
		PathFilter:               p.pathFilter,
	}, quarantiner, h.submitter)
}

// notifyRejected raises the durable event telling that conf was not applied.
func (h *Handler) notifyRejected(ctx context.Context, err error, consequence string) {
	msg := fmt.Errorf("configuration rejected: %w; %s", err, consequence)
	logger.Error("configuration rejected", slog.String("error", msg.Error()))
	if e := eventHandler.NotifyError(ctx, HostConfigRejected, msg); e != nil {
		logger.Warn("could not push console error", slog.String("error", e.Error()))
	}
	h.startRejectReminder(msg.Error())
}

func (h *Handler) resolveRejected(ctx context.Context) {
	h.stopRejectReminder()
	if e := eventHandler.NotifyResolution(ctx, "configuration applied", HostConfigRejected); e != nil {
		logger.Warn("could not push resolution event to connector manager", slog.String("error", e.Error()))
	}
}

func (h *Handler) startRejectReminder(message string) {
	h.remindMu.Lock()
	defer h.remindMu.Unlock()
	h.lastRejected = message
	if h.remindStop != nil {
		return
	}
	stop, done := make(chan struct{}), make(chan struct{})
	h.remindStop, h.remindDone = stop, done
	every := rejectReminderEvery
	go func() {
		defer close(done)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				h.remindMu.Lock()
				last := h.lastRejected
				h.remindMu.Unlock()
				logger.Warn("a rejected configuration is still pending: " + last)
			}
		}
	}()
}

// stopRejectReminder returns once the reminder goroutine has exited. It waits
// after releasing remindMu, which the goroutine takes before logging.
func (h *Handler) stopRejectReminder() {
	h.remindMu.Lock()
	stop, done := h.remindStop, h.remindDone
	h.remindStop, h.remindDone = nil, nil
	h.remindMu.Unlock()
	if stop == nil {
		return
	}
	close(stop)
	<-done
}

// reportUnknownKeys keeps the unknown keys of the last Configure visible: they
// are applied without effect, which must never pass for applied.
func (h *Handler) reportUnknownKeys(ctx context.Context, keys []string) {
	if len(keys) == 0 {
		if e := eventHandler.NotifyResolution(ctx, "no unknown configuration key", HostConfigUnknownKeys); e != nil {
			logger.Warn("could not push resolution event to connector manager", slog.String("error", e.Error()))
		}
		return
	}
	msg := fmt.Sprintf("unknown configuration keys: %s; %s", boundedKeys(keys), unknownKeysNoEffect)
	logger.Warn(msg)
	if e := eventHandler.NotifyError(ctx, HostConfigUnknownKeys, errors.New(msg)); e != nil {
		logger.Warn("could not push console error", slog.String("error", e.Error()))
	}
}

// reportMoveMode keeps the rename mode of the move action visible for as long as
// it is in service: files reach the destination as the very inode a writer may
// still hold open, so what is published is not guaranteed to be what was analyzed.
func (h *Handler) reportMoveMode(ctx context.Context, conf *config.Config) {
	if effectiveMoveMode(conf) != scanner.MoveModeRename {
		if e := eventHandler.NotifyResolution(ctx, "the move action copies files", HostMoveRename); e != nil {
			logger.Warn("could not push resolution event to connector manager", slog.String("error", e.Error()))
		}
		return
	}
	msg := moveRenameWarning
	logger.Warn(msg)
	scanner.ConsoleLogger.Warn(msg)
	if e := eventHandler.NotifyError(ctx, HostMoveRename, errors.New(msg)); e != nil {
		logger.Warn("could not push console error", slog.String("error", e.Error()))
	}
}

// reportExtractErrorPolicy keeps the as_file policy of the damaged archives
// visible for as long as it is in service: the content such an archive hides is
// not analyzed.
func (h *Handler) reportExtractErrorPolicy(ctx context.Context, conf *config.Config) {
	if conf.UnanalyzablePolicy.ExtractError != scanner.PolicyAsFile {
		if e := eventHandler.NotifyResolution(ctx, "damaged archives are kept in place", HostExtractErrorAsFile); e != nil {
			logger.Warn("could not push resolution event to connector manager", slog.String("error", e.Error()))
		}
		return
	}
	msg := extractErrorAsFileWarning
	logger.Warn(msg)
	scanner.ConsoleLogger.Warn(msg)
	if e := eventHandler.NotifyError(ctx, HostExtractErrorAsFile, errors.New(msg)); e != nil {
		logger.Warn("could not push console error", slog.String("error", e.Error()))
	}
}

// effectiveMoveMode is the mode of the move action that counts: the copy when the
// action is off, whatever the mode says.
func effectiveMoveMode(conf *config.Config) scanner.MoveMode {
	return scanner.EffectiveMoveMode(conf.Actions.Move, scanner.MoveMode(conf.Move.Mode))
}

// unanalyzablePolicy is what the configuration says of the unanalyzable files;
// a key left out stays empty, the connector gives it its default.
func unanalyzablePolicy(conf *config.Config) scanner.Unanalyzable {
	return scanner.Unanalyzable{
		TooBig:        conf.UnanalyzablePolicy.TooBig,
		Empty:         conf.UnanalyzablePolicy.Empty,
		Encrypted:     conf.UnanalyzablePolicy.Encrypted,
		ExtractError:  conf.UnanalyzablePolicy.ExtractError,
		AnalysisError: conf.UnanalyzablePolicy.AnalysisError,
	}
}

func setLogLevel(conf *config.Config) {
	level := slog.LevelInfo
	if conf.Debug {
		level = slog.LevelDebug
	}
	scanner.LogLevel.Set(level)
	datamodel.LogLevel.Set(level)
	LogLevel.Set(level)
	logger.Debug("log level set to debug")
}

func gmalwareClientConfig(conf *config.Config) gdetect.ClientConfig {
	// The default idle pool keeps only 2 connections per host, which fits occasional requests but not a worker pool.
	// Sizing the idle pool to the worker count lets connections be reused across requests instead of paying a TCP+TLS handshake on nearly every one.
	nbAnalysisWorkers := conf.Workers
	if nbAnalysisWorkers < 1 {
		nbAnalysisWorkers = config.DefaultWorkers
	}
	return gdetect.ClientConfig{
		Endpoint:            conf.GMalwareAPIURL,
		ExpertURL:           conf.GMalwareExpertURL,
		Token:               conf.GMalwareAPIToken,
		Insecure:            conf.GMalwareNoCertCheck,
		Syndetect:           conf.GMalwareSyndetect,
		MaxIdleConnsPerHost: nbAnalysisWorkers,
	}
}

func quarantineConfig(conf *config.Config) quarantine.Config {
	return quarantine.Config{
		Location:         conf.Quarantine.Location,
		RegistryLocation: conf.Quarantine.Registry,
		LockPassword:     conf.Quarantine.Password,
		Format:           quarantine.Format(conf.Quarantine.Format),
		WatchedPaths:     conf.Paths,
	}
}

// checkReportLocation checks, without creating anything, that print.location
// can be written: an existing file must open for appending, a missing one needs
// an existing, writable ancestor directory.
func checkReportLocation(location string) error {
	if location == "" {
		return nil
	}
	location = filepath.Clean(location)
	info, err := os.Stat(location)
	if err == nil {
		if info.IsDir() {
			return fmt.Errorf("print.location %q is a directory", location)
		}
		f, openErr := os.OpenFile(location, os.O_WRONLY|os.O_APPEND, 0)
		if openErr != nil {
			return fmt.Errorf("print.location %q cannot be written: %w", location, openErr)
		}
		return f.Close()
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("print.location %q: %w", location, err)
	}
	for dir := filepath.Dir(location); ; dir = filepath.Dir(dir) {
		di, statErr := os.Stat(dir)
		if statErr == nil {
			if !di.IsDir() {
				return fmt.Errorf("print.location %q: %q is not a directory", location, dir)
			}
			if di.Mode().Perm()&0o200 == 0 {
				return fmt.Errorf("print.location %q: directory %q is not writable", location, dir)
			}
			return nil
		}
		if !errors.Is(statErr, os.ErrNotExist) || dir == filepath.Dir(dir) {
			return fmt.Errorf("print.location %q: %w", location, statErr)
		}
	}
}
