package handler

import (
	"context"
	"log/slog"
	"strconv"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/pkg/config"
)

const unresumableMsg = "files left unfinished by the stop are not remembered: they are analyzed again only when they are written to again; enable prescan or a period to analyze them at the next start"

func checkUnresumableWarn(t *testing.T, logs *attrCapture, want bool) {
	t.Helper()
	logs.mu.Lock()
	defer logs.mu.Unlock()
	var warns []attrLog
	for _, r := range logs.rows {
		if r.level == slog.LevelWarn && r.msg == unresumableMsg {
			warns = append(warns, r)
		}
	}
	if len(warns) != btoi(want) {
		t.Fatalf("%d unresumable warnings, want %v: %+v", len(warns), want, warns)
	}
	if want && (warns[0].vals["files"] != "1" || warns[0].vals["max_bytes"] != strconv.Itoa(maxCarriedBytes)) {
		t.Errorf("warning attributes = %v, want files=1 and max_bytes=%d", warns[0].vals, maxCarriedBytes)
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestHandler_stopWarnsOfFilesNobodyResumes(t *testing.T) {
	carried := []carriedFile{{path: "/in/a"}}
	tests := []struct {
		name     string
		carried  []carriedFile
		prescan  bool
		period   time.Duration
		console  bool
		noConf   bool
		wantWarn bool
	}{
		{name: "signal, no prescan, no period", carried: carried, wantWarn: true},
		{name: "signal with prescan", carried: carried, prescan: true},
		{name: "signal with period", carried: carried, period: time.Minute},
		{name: "signal, nothing carried"},
		{name: "console stop", carried: carried, console: true},
		{name: "signal without configuration", carried: carried, noConf: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureAttrs(t)
			h := &Handler{carried: tt.carried}
			if !tt.noConf {
				h.conf = &config.Config{}
				h.conf.Monitoring.PreScan = tt.prescan
				h.conf.Monitoring.Period = sdk.Duration(tt.period)
			}
			if tt.console {
				if err := h.Stop(t.Context()); err != nil {
					t.Fatalf("Stop() error = %v", err)
				}
			} else if _, err := h.Shutdown(t.Context(), t.Context()); err != nil {
				t.Fatalf("Shutdown() error = %v", err)
			}
			checkUnresumableWarn(t, logs, tt.wantWarn)
		})
	}
}

func TestHandler_stopWarnsOfTheFilesTheStopCut(t *testing.T) {
	tests := []struct {
		name        string
		prescan     bool
		consoleStop bool
		wantWarn    bool
	}{
		{name: "signal", wantWarn: true},
		{name: "signal with prescan", prescan: true},
		{name: "signal after a console stop", consoleStop: true, wantWarn: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureAttrs(t)
			watched := t.TempDir()
			conf := boundedConf(t, watched)
			conf.Monitoring.PreScan = tt.prescan
			conf.Monitoring.Period = 0
			h := newRunningHandler(t, conf)
			a := cutAllAnalyses(t, h)
			deposit(t, watched, 1)
			a.waitStart(t)
			if tt.consoleStop {
				within(t, consoleStopBound, func() error { return h.Stop(t.Context()) })
			}
			logs.mu.Lock()
			logs.rows = nil
			logs.mu.Unlock()
			signalStop(t, h)
			checkUnresumableWarn(t, logs, tt.wantWarn)
		})
	}
}

func signalStop(t *testing.T, h *Handler) {
	t.Helper()
	drained, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Shutdown(drained, t.Context()); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
}
