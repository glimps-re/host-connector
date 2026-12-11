package handler

import (
	"testing"

	"github.com/glimps-re/host-connector/pkg/config"
)

func TestReportExtractErrorPolicy(t *testing.T) {
	tests := []struct {
		name        string
		policy      string
		wantWarning bool
	}{
		{"as_file", "as_file", true},
		{"error", "error", false},
		{"default", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := recordEvents(t)
			logs := captureHandlerLogs(t)
			conf := &config.Config{}
			conf.UnanalyzablePolicy.ExtractError = tt.policy
			h := new(Handler)
			h.reportExtractErrorPolicy(t.Context(), conf)
			h.reportExtractErrorPolicy(t.Context(), conf)
			errs := rec.find("error", HostExtractErrorAsFile)
			resolved := rec.find("resolution", HostExtractErrorAsFile)
			if len(errs) != 0 || len(resolved) != 2 {
				t.Errorf("errors %d, resolutions %d, want no error and the event resolved at each application", len(errs), len(resolved))
			}
			if got := logs.Len() > 0; got != tt.wantWarning {
				t.Errorf("warning logged = %t, want %t: %s", got, tt.wantWarning, logs)
			}
		})
	}
}
