package cli

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/connector-integration/sdk/events"
	"github.com/glimps-re/host-connector/pkg/config"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/handler"
	"github.com/glimps-re/host-connector/pkg/quarantine"
	"github.com/glimps-re/host-connector/pkg/scanner"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

var hostConfig = &config.Config{
	Config:          config.DefaultConfigPath,
	ShutdownTimeout: sdk.Duration(config.DefaultShutdownTimeout),
	GMalwareTimeout: config.DefaultTimeout,
	Workers:         config.DefaultWorkers,
	MaxFileSize:     config.DefaultMaxFileSize,
	ExtractMinSize:  config.DefaultExtractMinSize,
	Actions: sdk.HostActionsConfig{
		Delete:     true,
		Quarantine: true,
		Print:      true,
		Log:        true,
	},
	Monitoring: sdk.HostMonitoringConfig{
		ModificationDelay: config.DefaultModificationDelay,
	},
	Quarantine: sdk.HostQuarantineConfig{
		Password: "infected",
	},
}

// errConfigFile is set when the configuration file exists but cannot be used:
// every command that starts the connector refuses to run, instead of starting
// with defaults nobody wrote.
var errConfigFile error

func initConfig() {
	errConfigFile = nil
	if hostConfig.Config == "" {
		conf, err := config.GetConfigFile()
		if err != nil {
			logger.Error("could not create config file", slog.String("location", conf), slog.String("error", err.Error()))
		}
		hostConfig.Config = conf
	}
	if err := config.LoadFile(hostConfig.Config, hostConfig, rootCmd.PersistentFlags().Changed("config")); err != nil {
		errConfigFile = err
		logger.Error("invalid configuration file", slog.String("error", err.Error()))
	}
}

func initRoot(rootCmd *cobra.Command) {
	cobra.OnInitialize(initConfig)

	rootCmd.PersistentFlags().StringVar(&hostConfig.Config, "config", config.DefaultConfigPath, "config file")
	rootCmd.PersistentFlags().Var(&hostConfig.ShutdownTimeout, "shutdown-timeout", "Time allowed to stop on SIGTERM or SIGINT (at least 2s): keep it under the delay of the orchestrator")
	rootCmd.PersistentFlags().StringVar(&hostConfig.GMalwareAPIToken, "gmalware-token", os.Getenv("GMALWARE_TOKEN"), "GLIMPS Malware Detect token")
	rootCmd.PersistentFlags().StringVar(&hostConfig.GMalwareAPIURL, "gmalware-url", os.Getenv("GMALWARE_URL"), "GLIMPS Malware Detect url (E.g https://gmalware.ggp.glimps.re)")
	rootCmd.PersistentFlags().BoolVar(&hostConfig.GMalwareSyndetect, "gmalware-syndetect", hostConfig.GMalwareSyndetect, "Use syndetect API to analyze files")

	rootCmd.PersistentFlags().Var(&hostConfig.GMalwareTimeout, "timeout", "Time allowed to analyze each file")
	rootCmd.PersistentFlags().IntVar(&hostConfig.Workers, "workers", config.DefaultWorkers, "Number of concurrent workers for file analysis (default: 4, affects CPU usage)")
	rootCmd.PersistentFlags().IntVar(&hostConfig.ExtractWorkers, "extract-workers", config.DefaultExtractWorkers, "Number of concurrent workers for archive extraction (default: 2, used when extract is enabled)")
	rootCmd.PersistentFlags().StringVar(&hostConfig.Quarantine.Registry, "quarantine-registry", hostConfig.Quarantine.Registry, "Path to the database that store quarantined and restored file entry (leave empty for in-memory store, lost on restart)")
	rootCmd.PersistentFlags().StringVar(&hostConfig.Quarantine.Location, "quarantine", config.DefaultQuarantineLocation, "Directory path where quarantined files are stored (files are encrypted with .lock extension)")
	rootCmd.PersistentFlags().StringVar(&hostConfig.MaxFileSize, "max-file-size", config.DefaultMaxFileSize, "Maximum file size to scan directly (e.g., '100MB'). Files exceeding this are extracted if 'extract' is enabled, otherwise rejected")
	rootCmd.PersistentFlags().StringVar(&hostConfig.ExtractMinSize, "extract-min-size", config.DefaultExtractMinSize, "Minimum file size to attempt extraction (e.g., '8KB'). Files at or below this size are sent for analysis instead of being extracted (default: 8KB)")
	rootCmd.PersistentFlags().BoolVarP(&hostConfig.Debug, "debug", "d", hostConfig.Debug, "print debug strings")
	rootCmd.PersistentFlags().BoolVarP(&hostConfig.Print.Verbose, "verbose", "v", hostConfig.Print.Verbose, "Report all scanned files, including clean files (not just malware detections)")
	rootCmd.PersistentFlags().BoolVar(&hostConfig.Extract, "extract", hostConfig.Extract, "Enable archive extraction for files exceeding max_file_size (archives are unpacked and contents scanned)")
	rootCmd.PersistentFlags().IntVar(&hostConfig.RecursiveExtractMaxDepth, "recursive-extract-max-depth", config.DefaultRecursiveExtractMaxDepth, "Maximum depth for recursive archive extraction (default: 10)")
	rootCmd.PersistentFlags().StringVar(&hostConfig.RecursiveExtractMaxSize, "recursive-extract-max-size", config.DefaultRecursiveExtractMaxSize, "Maximum total size for recursive archive extraction (default: 5GB)")
	rootCmd.PersistentFlags().IntVar(&hostConfig.RecursiveExtractMaxFiles, "recursive-extract-max-files", config.DefaultRecursiveExtractMaxFiles, "Maximum total number of files for recursive archive extraction (default: 10000)")
	rootCmd.PersistentFlags().BoolVar(&hostConfig.GMalwareNoCertCheck, "insecure", hostConfig.GMalwareNoCertCheck, "do not check certificates")
	rootCmd.PersistentFlags().StringVar(&hostConfig.Move.Source, "move-source", "", "Source directory filter (only clean files within this path are moved to destination)")
	rootCmd.PersistentFlags().StringVar(&hostConfig.Move.Destination, "move-destination", "", "Target directory for moving clean files (preserves subdirectory structure)")
	rootCmd.PersistentFlags().StringVar(&hostConfig.Print.Location, "print-location", "", "File path for scan reports (leave empty to print to stdout)")
	rootCmd.PersistentFlags().BoolVar(&hostConfig.FollowSymlinks, "follow-symlinks", false, "Analyze symbolic links to files; a link to a folder found while walking is never entered (if disabled, all links are skipped)")

	monitoringCmd.PersistentFlags().BoolVar(&hostConfig.Monitoring.PreScan, "pre-scan", false, "Immediately scan all existing files in monitored paths when monitoring starts")
	monitoringCmd.PersistentFlags().Var(&hostConfig.Monitoring.Period, "scan-period", "If set enable periodic rescan. Time interval between periodic re-scans (e.g., '1h', '30m')")
	monitoringCmd.PersistentFlags().BoolVar(&hostConfig.Monitoring.DisableFSWatcher, "disable-fs-watcher", hostConfig.Monitoring.DisableFSWatcher, "Do not watch filesystem events, only pre-scan and periodic rescan (requires --scan-period)")
	monitoringCmd.PersistentFlags().Var(&hostConfig.Monitoring.ModificationDelay, "mod-delay", "Wait time after file modification before scanning (e.g., '30s', prevents scanning incomplete writes; under 1s logs a warning)")
	monitoringCmd.PersistentFlags().StringVar(&hostConfig.Monitoring.StateDB, "monitor-state", hostConfig.Monitoring.StateDB, "Database file where the monitor remembers the files already analyzed, so that they are not analyzed again after a restart (absolute path on a local disk, private to the connector user, outside the monitored paths; default: empty, memory only; Linux only)")
	monitoringCmd.PersistentFlags().Var(&hostConfig.Monitoring.ReanalyzePeriod, "reanalyze-period", "Analyze again a file left in the monitored paths once its last analysis is older than this period, even if unchanged (e.g., '168h'; requires --scan-period and must not be shorter; default: 0, never)")

	agentCmd.PersistentFlags().StringVar(&hostConfig.Console.URL, "console-url", "", "connector manager url")
	agentCmd.PersistentFlags().StringVar(&hostConfig.Console.APIKey, "console-api-key", "", "connector manager API key")
	agentCmd.PersistentFlags().BoolVar(&hostConfig.Console.Insecure, "console-insecure", false, "if set, skip certificate check")

	scanCmd.PersistentFlags().BoolVar(&hostConfig.Gui, "gui", hostConfig.Gui, "gui")
}

var rootCmd = &cobra.Command{
	Use:               "GMHost",
	SilenceErrors:     true,
	PersistentPreRunE: resolveShutdownTimes,
	Short:             "GLIMPS Malware Host connector is a tool to scan files with GLIMPS Malware Detect",
	RunE: func(cmd *cobra.Command, args []string) (err error) {
		err = yaml.NewEncoder(cmd.OutOrStdout()).Encode(redactedConfig(hostConfig))
		if err != nil {
			logger.Error("error encode yaml conf", slog.String("err", err.Error()))
			return
		}
		if err = cmd.Usage(); err != nil {
			return
		}
		return
	},
}

func initHandlerNoConsole(cmd *cobra.Command, _ []string) (err error) {
	if errConfigFile != nil {
		return errConfigFile
	}
	if hostConfig.Debug {
		LogLevel.Set(slog.LevelDebug)
		scanner.LogLevel.Set(slog.LevelDebug)
		quarantine.LogLevel.Set(slog.LevelDebug)
		handler.LogLevel.Set(slog.LevelDebug)
		datamodel.LogLevel.Set(slog.LevelDebug)
		logger.Debug("debug activated")
	}
	hostHandler, err = handler.NewHandler(cmd.Context(), hostConfig, nil, nil)
	if err != nil {
		logger.Error("could not init host connector properly", slog.String("error", err.Error()))
		return
	}
	return nil
}

func initHandler(cmd *cobra.Command, _ []string, consoleClient *sdk.ConnectorManagerClient, unresolvedErrors map[events.ErrorEventType]string) (err error) {
	if errConfigFile != nil {
		return errConfigFile
	}
	if hostConfig.Debug {
		LogLevel.Set(slog.LevelDebug)
		scanner.LogLevel.Set(slog.LevelDebug)
		quarantine.LogLevel.Set(slog.LevelDebug)
		handler.LogLevel.Set(slog.LevelDebug)
		datamodel.LogLevel.Set(slog.LevelDebug)
		logger.Debug("debug activated")
	}
	hostHandler, err = handler.NewHandler(cmd.Context(), hostConfig, consoleClient, unresolvedErrors)
	if err != nil {
		err = fmt.Errorf("could not init host connector properly: %w", err)
		return
	}
	return
}

func checkFiles(cmd *cobra.Command, args []string) error {
	pathsToScan := args
	pathsToScan = append(pathsToScan, hostConfig.Paths...)
	if len(pathsToScan) < 1 {
		return errors.New("at least one file is mandatory")
	}
	for _, path := range pathsToScan {
		if _, err := os.Stat(filepath.Clean(path)); err != nil {
			return fmt.Errorf("could not check file %s: %w", path, err)
		}
	}
	return nil
}
