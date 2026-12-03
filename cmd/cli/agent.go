package cli

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/pkg/config"
	"github.com/spf13/cobra"
)

var agentCmd = &cobra.Command{
	Use:   "agent",
	Short: "Start monitoring location with GLIMPS Malware host under Connector manager control\n Global config will not be used.",
	RunE: func(cmd *cobra.Command, args []string) (err error) {
		if errConfigFile != nil {
			return errConfigFile
		}
		logger.Debug("config", slog.Any("config", hostConfig))
		console := sdk.NewConnectorManagerClient(context.Background(), hostConfig.Console)
		managedConfig := &sdk.HostConfig{}
		info := &sdk.RegistrationInfo{
			Config: managedConfig,
		}

		registerCtx, registerCancel := context.WithTimeout(cmd.Context(), 30*time.Second)
		defer registerCancel()
		err = console.Register(registerCtx, config.Version, info)
		if err != nil {
			err = fmt.Errorf("could not register to connector manager: %w", err)
			return
		}
		hostConfig.HostConfig = *managedConfig

		if hostConfig.Debug {
			LogLevel.Set(slog.LevelDebug)
		}
		err = initHandler(cmd, args, &console, info.UnresolvedErrors)
		if err != nil {
			logger.Error("error setting up host connector, wait for a reconfigure from connector manager...", slog.String("error", err.Error()))
		}

		if !info.Stopped && err == nil {
			err = hostHandler.Start(cmd.Context())
			if err != nil {
				logger.Error("error starting host connector, wait for a reconfigure from connector manager...", slog.String("error", err.Error()))
			}
		}
		consoleDone := make(chan struct{})
		defer func() {
			deadline := consoleDeadline()
			runStop(cmd.Context(), stopHandler)
			if !waitConsole(consoleDone, deadline) {
				logger.Warn("the console loop did not end in time: tasks it fetched may be left to the console's timeout")
			}
		}()
		go func() {
			defer close(consoleDone)
			superviseConsole(cmd.Context(), func(ctx context.Context) {
				console.Start(ctx, hostHandler)
			}, defaultConsoleBackoff(), func(refused bool) {
				if refused {
					hostHandler.Pause()
				} else {
					hostHandler.Resume()
				}
			})
		}()
		<-cmd.Context().Done()
		return
	},
}
