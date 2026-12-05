//go:build linux

package handler

import (
	"path/filepath"
	"testing"

	"github.com/glimps-re/host-connector/pkg/config"
)

func extraResumeModes() map[string]resumeMode {
	return map[string]resumeMode{
		"state_db": {
			conf: func(t *testing.T, watched string) func(prescan bool) *config.Config {
				workDir := t.TempDir()
				db := filepath.Join(privateDir(t), "monitor.db")
				return func(prescan bool) *config.Config {
					conf := boundedConf(t, watched)
					conf.WorkDir = workDir
					conf.Monitoring.StateDB = db
					conf.Monitoring.PreScan = prescan
					return conf
				}
			},
		},
	}
}
