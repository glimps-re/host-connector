//go:build linux && (e2e || e2e_core)

package core

import (
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

// unanalyzable_policy decides what becomes of a file that cannot be fully
// analyzed: error keeps it in INPUT, skip leaves it there unreported, mitigate
// quarantines it as a malware, pass delivers it marked not analyzed. A
// detection always wins over an analysis error. The control file, always
// delivered, shows the connector has seen the files.
func TestE2E_unanalyzablePolicy(t *testing.T) {
	t.Parallel()
	big := harness.File{Path: "big.bin", Content: make([]byte, 2<<20)}
	empty := harness.File{Path: "empty.txt"}
	broken := harness.File{Path: "broken.txt", Content: []byte("a file whose analysis fails"), Verdict: harness.AnalysisError}
	detected := harness.File{Path: "detected.txt", Content: []byte("a malware whose analysis also fails"), Verdict: harness.MaliciousWithError}
	detectedWant := harness.Outcome{In: harness.Quarantine, Malware: datamodel.MalwareDetected, Error: "could not be analyzed"}
	for _, tt := range []struct {
		policy      string
		value       string
		file        harness.File
		want        harness.Outcome
		mitigations []string
	}{
		{policy: "too_big", value: "error", file: big, want: harness.Outcome{In: harness.Input, Error: "file is too big to be analyzed", ServiceVerdict: harness.NotGiven}},
		{policy: "too_big", value: "mitigate", file: big, want: harness.Outcome{In: harness.Quarantine, Malware: datamodel.TooBig, ServiceVerdict: harness.NotGiven}, mitigations: []string{"toobig"}},
		{policy: "too_big", value: "pass", file: big, want: harness.Outcome{In: harness.Output, NotAnalyzed: datamodel.NotAnalyzedTooBig, ServiceVerdict: harness.NotGiven}},
		{policy: "empty", value: "pass", file: empty, want: harness.Outcome{In: harness.Output, NotAnalyzed: datamodel.NotAnalyzedEmpty, ServiceVerdict: harness.NotGiven}},
		{policy: "empty", value: "skip", file: empty, want: harness.Outcome{In: harness.Input, NoReport: true}},
		{policy: "empty", value: "mitigate", file: empty, want: harness.Outcome{In: harness.Quarantine, Malware: datamodel.Empty}, mitigations: []string{"invalid"}},
		{policy: "analysis_error", value: "error", file: broken, want: harness.Outcome{In: harness.Input, Error: "could not be analyzed"}},
		{policy: "analysis_error", value: "mitigate", file: broken, want: harness.Outcome{In: harness.Quarantine, Malware: datamodel.AnalysisError, Error: "could not be analyzed"}, mitigations: []string{"error"}},
		{policy: "analysis_error", value: "pass", file: broken, want: harness.Outcome{In: harness.Output, NotAnalyzed: datamodel.NotAnalyzedAnalysisError}},
		{policy: "analysis_error", value: "error", file: detected, want: detectedWant, mitigations: []string{"malware"}},
		{policy: "analysis_error", value: "mitigate", file: detected, want: detectedWant, mitigations: []string{"malware"}},
		{policy: "analysis_error", value: "pass", file: detected, want: detectedWant, mitigations: []string{"malware"}},
	} {
		t.Run(tt.policy+"_"+tt.value, func(t *testing.T) {
			harness.Run(t, harness.Scenario{
				Agent: true,
				Config: map[string]any{
					"max_file_size":       "1MiB",
					"unanalyzable_policy": map[string]any{tt.policy: tt.value},
				},
				Files: []harness.File{tt.file, {Path: "control.txt", Content: []byte("control")}},
				Want: map[string]harness.Outcome{
					tt.file.Path:  tt.want,
					"control.txt": {In: harness.Output},
				},
				WantMitigations: tt.mitigations,
			})
		})
	}
}
