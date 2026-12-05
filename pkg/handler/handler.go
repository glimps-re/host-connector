package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/connector-integration/sdk/events"
	"github.com/glimps-re/go-gdetect/pkg/gdetect"
	"github.com/glimps-re/host-connector/pkg/config"
	quarantine "github.com/glimps-re/host-connector/pkg/quarantine"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

var LogLevel = &slog.LevelVar{}

var logger = slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
	Level: LogLevel,
}))

var (
	consoleLogger                     = slog.New(slog.DiscardHandler)
	eventHandler  events.EventHandler = events.NoopEventHandler{}
)

type Handler struct {
	Conn        *scanner.Connector
	submitter   gdetect.ControllerExtendedGDetectSubmitter
	monitor     Monitorer
	Quarantiner quarantine.Quarantiner
	informDest  io.WriteCloser
	// stopSubmits cancels the submissions of the running monitor: a monitor
	// goroutine blocked in SubmitFile on a full queue would hold Monitor.Close.
	stopSubmits context.CancelFunc
	// carried are the files a stop left unfinished, given to the next monitor
	// that starts: without pre_scan or period nothing else finds them again.
	carried []carriedFile
	// handoff is the watcher of the last closed monitor, bridged until the
	// next install takes it or a stop drops it.
	handoff *watchHandoff

	mu          sync.RWMutex
	stopped     bool
	wantStopped bool
	needSetup   bool
	// configured is true once a configuration has been applied: from then on a
	// refused one leaves the running configuration in place.
	configured bool
	conf       *config.Config
	qConf      quarantine.Config

	remindMu     sync.Mutex
	remindStop   chan struct{}
	remindDone   chan struct{}
	lastRejected string

	// pause is shared with every monitor built, never replaced.
	pause pauseGate

	// state is the monitor state database (monitoring.state_db), closed last,
	// after Connector.Shutdown.
	state openStore

	// validatePlugins replaces scanner.ValidatePlugins when set (tests).
	validatePlugins func([]scanner.PluginConfig, *scanner.ValidationContext) error
	// loadPlugins replaces the loading of the plugins into the connector when set
	// (tests: a plugin is a shared object).
	loadPlugins func(*scanner.Connector, []scanner.PluginConfig) error
}

const (
	HostConfigError events.ErrorEventType = "host-bad-config"
	HostStartError  events.ErrorEventType = "host-start"
)

const (
	maxFileSizeDetect    = 100 * 1024 * 1024  // 100 MiB
	maxFileSizeSynDetect = 2048 * 1024 * 1024 // 2 GiB
)

var _ sdk.Connector = &Handler{}

func NewHandler(ctx context.Context, config *config.Config, consoleClient *sdk.ConnectorManagerClient, unresolvedErrors map[events.ErrorEventType]string) (h *Handler, err error) {
	h = new(Handler)
	h.stopped = true
	if consoleClient != nil {
		eventHandler = consoleClient.NewConsoleEventHandler(LogLevel, unresolvedErrors)
		consoleLogger = slog.New(eventHandler.GetLogHandler())
		scanner.ConsoleLogger = consoleLogger
		scanner.EventHandler = eventHandler
	}
	err = h.setup(ctx, config)
	if err != nil {
		return
	}
	if consoleClient != nil {
		scanner.MetricCollecter = consoleClient.NewMetricCollecter(h.submitter)
	}
	return
}

func (h *Handler) setup(ctx context.Context, conf *config.Config) error {
	h.conf = conf
	return h.apply(ctx, conf, false)
}

func (h *Handler) setupGMalwareClient(ctx context.Context, conf *config.Config) (err error) {
	detectConfig := gmalwareClientConfig(conf)
	if h.submitter == nil {
		client, err := gdetect.NewClientFromConfig(detectConfig)
		if err != nil {
			return fmt.Errorf("init glimps malware client error: %w", err)
		}
		h.submitter = client
		return nil
	}
	if err = h.submitter.Reconfigure(ctx, detectConfig); err != nil {
		return fmt.Errorf("reconfigure gdetect client error: %w", err)
	}
	return nil
}

func (h *Handler) setupQuarantiner(ctx context.Context, config *config.Config) (err error) {
	if !config.Actions.Quarantine {
		if h.Quarantiner != nil {
			if err = h.Quarantiner.Close(); err != nil {
				return
			}
			h.Quarantiner = nil
			h.qConf = quarantine.Config{}
		}
		return
	}

	qConfig := quarantineConfig(config)
	if h.Quarantiner != nil {
		if err = h.Quarantiner.Reconfigure(ctx, qConfig); err != nil {
			return
		}
	} else {
		quarantiner, newErr := quarantine.NewQuarantineHandler(ctx, qConfig)
		if newErr != nil {
			return newErr
		}
		h.Quarantiner = quarantiner
	}
	h.qConf = qConfig
	return
}

// warnZipPasswordPublic warns that the quarantine password is recoverable from
// ZipCrypto files: whoever deposited a file knows its plaintext.
func warnZipPasswordPublic() {
	const msg = "with the zip quarantine format, the quarantine password must be considered public: do not reuse it elsewhere, existing tar quarantine files of this directory are no longer confidential either"
	logger.Warn(msg)
	consoleLogger.Warn(msg)
}

func (h *Handler) OnNewFile(ctx context.Context) OnNewFileFunc {
	return func(file string, id scanner.FileIdentity) (bool, error) {
		return h.Conn.SubmitFile(ctx, file, id)
	}
}

func (h *Handler) Start(ctx context.Context) (err error) {
	logger.Debug("received Start action from connector-manager")
	defer func() {
		if err != nil {
			logger.Error("Start action failed", slog.String("error", err.Error()))
			return
		}
		logger.Debug("Start action completed")
	}()
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.startLocked(ctx, "starting")
}

func (h *Handler) startLocked(ctx context.Context, phase string) (err error) {
	logger := logger.With(slog.String("phase", phase))

	h.wantStopped = false
	if !h.stopped {
		return nil
	}
	if h.needSetup || h.Conn == nil || h.monitor == nil {
		logger.Info("setting up connector configuration ...") // info level because start is an important phase and not frequent
		if err = h.apply(ctx, h.conf, true); err != nil {
			return
		}
		logger.Info("connector configuration completed successfully")
	} else if err = h.activate(ctx); err != nil {
		return
	}
	if e := eventHandler.NotifyResolution(ctx, "host connector started successfully", HostConfigError, HostStartError, events.GMalwareConfigError); e != nil {
		logger.Error("could not push console error", slog.String("error", e.Error()))
	}
	logger.Info("monitoring successfully completed. phase successful")
	return
}

// activate starts a connector that is built but not running.
func (h *Handler) activate(ctx context.Context) (err error) {
	if err = addWatches(h.monitor, h.conf.Paths); err != nil {
		h.failSetup(ctx, err)
		return
	}
	if err = startConnector(h.Conn); err != nil {
		err = fmt.Errorf("could not start host connector workers, error: %w", err)
		if e := eventHandler.NotifyError(ctx, HostStartError, err); e != nil {
			logger.Warn("could not push console error", slog.String("error", e.Error()))
		}
		h.failSetup(ctx, err)
		return
	}
	h.startMonitor(h.monitor)
	h.stopped = false
	return
}

// Stop is the order of the console: it is bounded by the shutdown_timeout of
// the running configuration, counted from now (see stopBounds). It stops
// watching: files written while stopped are found only by prescan or period.
func (h *Handler) Stop(ctx context.Context) (err error) {
	start := time.Now()
	logStopReceived()
	h.mu.Lock()
	defer h.mu.Unlock()
	drain, closing, cancel := h.stopBounds(ctx)
	defer cancel()
	_, err = h.shutdownLocked(drain, closing, start)
	h.dropHandoff()
	return err
}

// stopBounds returns the two bounds of a stop the console orders (a
// reconfiguration, the Stop action), counted from now from the shutdown_timeout
// of h.conf: drain also ends with ctx, so that a signal cuts it at once; closing
// is detached from ctx and has a real deadline, which the plugins anchor their
// fallbacks on. cancel releases both.
func (h *Handler) stopBounds(ctx context.Context) (drain, closing context.Context, cancel context.CancelFunc) {
	var conf config.Config
	if h.conf != nil {
		conf.ShutdownTimeout = h.conf.ShutdownTimeout
	}
	total, drainFor, err := conf.ShutdownDurations()
	if err != nil {
		// Commands that cmd/cli does not validate can build a Handler.
		logger.Warn("invalid shutdown_timeout, the stop uses the default", slog.String("error", err.Error()), slog.Duration("default", config.DefaultShutdownTimeout))
		total, drainFor, _ = new(config.Config).ShutdownDurations()
	}
	drain, cancelDrain := context.WithTimeout(ctx, drainFor)
	closing, cancelClosing := context.WithTimeout(context.WithoutCancel(ctx), total)
	return drain, closing, func() {
		cancelDrain()
		cancelClosing()
	}
}

func logStopReceived() {
	logger.Debug("received Stop action from connector-manager", slog.String("phase", "stopping"))
}

// Shutdown stops the connector: files accepted may finish until drain ends,
// then the plugins are closed and the work directory removed within closing.
// See scanner.Connector.Shutdown. It waits for the lock of the handler without
// a bound: a stop or a configuration already in progress delays it, and only the
// guard of the process (cmd/cli) bounds the whole. It logs a WARN when the stop
// leaves files that nothing will resume at the next start.
func (h *Handler) Shutdown(drain, closing context.Context) (summary scanner.ShutdownSummary, err error) {
	start := time.Now()
	logStopReceived()
	h.mu.Lock()
	defer h.mu.Unlock()
	summary, err = h.shutdownLocked(drain, closing, start)
	// Before the warning, which counts the paths the bridge noted too.
	h.dropHandoff()
	h.warnUnresumable()
	return summary, err
}

// warnUnresumable logs the files a stop on a signal left unfinished when
// nothing will find them again at the next start. The console Stop does not
// call it: its files are resumed by the next Start of the same process.
func (h *Handler) warnUnresumable() {
	if h.conf == nil || len(h.carried) == 0 || h.conf.Monitoring.PreScan || time.Duration(h.conf.Monitoring.Period) != 0 {
		return
	}
	logger.Warn("files left unfinished by the stop are not remembered: they are analyzed again only when they are written to again; enable prescan or a period to analyze them at the next start",
		slog.Int("files", len(h.carried)),
		slog.Int("max_bytes", maxCarriedBytes))
}

// shutdownLocked is Shutdown with h.mu held; start is when the order came.
func (h *Handler) shutdownLocked(drain, closing context.Context, start time.Time) (summary scanner.ShutdownSummary, err error) {
	logger := logger.With(slog.String("phase", "stopping"))
	defer func() {
		if err != nil {
			logger.Error("Stop action failed", slog.String("error", err.Error()), slog.Duration("duration", time.Since(start)))
			return
		}
		logger.Debug("Stop action completed")
	}()

	h.wantStopped = true
	if h.stopped && h.Quarantiner == nil {
		// A failed application may have left the store open.
		h.closeState()
		return
	}
	h.stopped = true
	h.needSetup = true
	logger.Info("stopping, waiting for ongoing analyses to complete, this may take a while ...") // info level because stop is an important phase and not frequent
	summary = h.shutdownRunning(drain, closing)
	h.closeState()
	if h.Quarantiner != nil {
		err = h.Quarantiner.Close()
		if err != nil {
			return
		}
		h.Quarantiner = nil
		h.qConf = quarantine.Config{}
	}
	logger.Info("connector stopped", slog.Duration("duration", time.Since(start)))
	return
}

// Configure applies a configuration of the console. Closing the running
// connector is bounded by the local shutdown_timeout (see stopBounds), which a
// value sent by the console does not replace.
func (h *Handler) Configure(ctx context.Context, rawConfig json.RawMessage) (err error) {
	start := time.Now()
	logger.Info("received Configure action from connector-manager")
	defer func() {
		if err != nil {
			logger.Error("Configure action failed", slog.String("error", err.Error()), slog.Duration("duration", time.Since(start)))
			return
		}
		logger.Info("Configure action completed", slog.Duration("duration", time.Since(start)))
	}()
	h.mu.Lock()
	defer h.mu.Unlock()

	conf := new(config.Config)
	if err = json.Unmarshal(rawConfig, conf); err != nil {
		h.notifyRejected(ctx, fmt.Errorf("undecodable configuration: %w", err), h.consequence())
		return
	}
	if h.conf != nil {
		conf.ShutdownTimeout = h.conf.ShutdownTimeout
	}

	if err = h.apply(ctx, conf, !h.wantStopped); err != nil {
		err = fmt.Errorf("failed to setup host connector: %w", err)
		return
	}
	h.resolveRejected(ctx)
	h.reportUnknownKeys(ctx, unknownKeys(rawConfig))
	return
}

// Restore restores a quarantined file. The console events about what the
// restoration left (registry, container) are raised before the answer; a file
// restored whose container could not be removed is a success, with a warning and
// the event quarantine-restore-lock-kept.
func (h *Handler) Restore(ctx context.Context, restoreInfo sdk.RestoreActionContent) (err error) {
	logger.Debug("received Restore action from connector-manager")
	defer func() {
		if err != nil {
			logger.Error("Restore action failed", slog.String("error", err.Error()))
			return
		}
		logger.Debug("Restore action completed")
	}()
	h.mu.RLock()
	quarantiner := h.Quarantiner
	h.mu.RUnlock()
	if quarantiner == nil {
		err = errors.New("quarantine is disabled, cannot restore files")
		return
	}
	err = quarantiner.Restore(ctx, restoreInfo.ID)
	notifyRestoreRegistry(ctx, restoreInfo.ID, err)
	if restoredButContainerKept(err) {
		logger.Warn("the file was restored but its container could not be removed: remove it by hand", slog.String("id", restoreInfo.ID), slog.String("error", err.Error()))
		err = nil
	}
	return
}

func (h *Handler) Status() (status sdk.ConnectorStatus) {
	h.mu.RLock()
	defer h.mu.RUnlock()

	if h.stopped {
		return sdk.Stopped
	}
	return sdk.Started
}

// Close ends what outlives Stop: the reminder of a rejected configuration.
func (h *Handler) Close() { h.stopRejectReminder() }
