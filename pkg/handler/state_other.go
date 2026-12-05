//go:build !linux

package handler

import (
	"context"
	"sync"

	"github.com/glimps-re/host-connector/internal/monitorstate"
	"github.com/glimps-re/host-connector/pkg/config"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

var warnStateIgnored sync.Once

// checkStateLocation accepts any monitoring.state_db: it is ignored on this
// system.
func checkStateLocation(*config.Config) error { return nil }

// openState ignores monitoring.state_db: without an inode and a change time,
// the identity of a file is its size and modification time, which a depositor
// can reproduce to make a replaced content look analyzed. A console
// may push the same configuration to Linux hosts, so it is not refused.
func (h *Handler) openState(_ context.Context, conf *config.Config, _ []scanner.PluginConfig) (*monitorstate.Binding, error) {
	if conf.Monitoring.StateDB != "" {
		warnStateIgnored.Do(func() {
			warnConfig("monitoring.state_db", "monitoring.state_db is ignored on this system (Linux only): processed files are remembered in memory only")
		})
	}
	return nil, nil
}
