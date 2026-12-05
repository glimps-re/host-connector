//go:build !linux

package handler

import (
	"path/filepath"
	"testing"
)

func TestOpenState_ignoredOutsideLinux(t *testing.T) {
	conf := validConf(t, t.TempDir())
	conf.Monitoring.StateDB = filepath.Join(t.TempDir(), "monitor.db")
	if err := checkStateLocation(conf); err != nil {
		t.Fatalf("checkStateLocation() = %v, want the setting accepted and ignored", err)
	}
	h := new(Handler)
	for range 2 {
		b, err := h.openState(t.Context(), conf, nil)
		if err != nil || b != nil || h.state.store != nil {
			t.Fatalf("openState() = %v, %v, state %v; want memory mode", b, err, h.state.store)
		}
	}
}
