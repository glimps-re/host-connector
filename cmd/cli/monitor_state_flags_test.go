package cli

import (
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

var registerFlags sync.Once

func TestMonitoringFlags_state(t *testing.T) {
	registerFlags.Do(func() { initRoot(&cobra.Command{Use: "test"}) })
	prev := *hostConfig
	flags := monitoringCmd.PersistentFlags()
	t.Cleanup(func() {
		for _, name := range []string{"monitor-state", "reanalyze-period"} {
			if err := flags.Set(name, flags.Lookup(name).DefValue); err != nil {
				t.Error(err)
			}
		}
		*hostConfig = prev
	})
	if err := flags.Parse([]string{"--monitor-state", "/var/lib/gmhost/monitor.db", "--reanalyze-period", "168h"}); err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if got := hostConfig.Monitoring.StateDB; got != "/var/lib/gmhost/monitor.db" {
		t.Errorf("state_db = %q", got)
	}
	if got := time.Duration(hostConfig.Monitoring.ReanalyzePeriod); got != 168*time.Hour {
		t.Errorf("reanalyze_period = %v, want 168h", got)
	}
	if err := flags.Parse([]string{"--reanalyze-period", "soon"}); err == nil {
		t.Error("Parse() accepted an invalid duration")
	}
}
