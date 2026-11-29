package scanner

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/glimps-re/connector-integration/sdk/events"
	"github.com/glimps-re/host-connector/pkg/datamodel"
)

type mitigationCall struct {
	action events.MitigationAction
	id     string
	info   events.FileInfos
}

type mitigationIDRecorder struct {
	events.NoopEventHandler
	mu    sync.Mutex
	calls []mitigationCall
}

func (m *mitigationIDRecorder) NotifyFileMitigation(_ context.Context, action events.MitigationAction, id string, _ events.MitigationReason, info events.FileInfos) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, mitigationCall{action: action, id: id, info: info})
	return nil
}

func (m *mitigationIDRecorder) snapshot() []mitigationCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.calls)
}

func recordMitigationIDs(t *testing.T) *mitigationIDRecorder {
	t.Helper()
	rec := &mitigationIDRecorder{}
	prev := EventHandler
	EventHandler = rec
	t.Cleanup(func() { EventHandler = prev })
	return rec
}

func newLogAction() *LogAction {
	return &LogAction{logger: slog.New(slog.DiscardHandler)}
}

func logMitigationFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(p, []byte("malware"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLogAction_setsMitigationIDToSHA256(t *testing.T) {
	subfiles := map[string]datamodel.Result{"inner.exe": {SHA256: "inner-sha", Malwares: []string{"m"}}}
	type testCase struct {
		name   string
		srcSHA string
		result datamodel.Result
		report datamodel.Report
		wantID string
	}
	tests := []testCase{
		{name: "malware", result: datamodel.Result{Malware: true, SHA256: "abc"}, wantID: "abc"},
		{name: "malware with malicious subfiles", result: datamodel.Result{Malware: true, SHA256: "abc", MaliciousSubfiles: subfiles}, wantID: "abc"},
		{name: "source hash wins over a replaced result hash", srcSHA: "src", result: datamodel.Result{Malware: true, SHA256: "plugin"}, wantID: "src"},
		{name: "source hash wins with malicious subfiles", srcSHA: "src", result: datamodel.Result{Malware: true, SHA256: "plugin", MaliciousSubfiles: subfiles}, wantID: "src"},
		{name: "source hash used when the result has none", srcSHA: "src", result: datamodel.Result{Malware: true}, wantID: "src"},
		{name: "existing identifier is kept", srcSHA: "src", result: datamodel.Result{Malware: true, SHA256: "abc"}, report: datamodel.Report{MitigationID: "q-1"}, wantID: "q-1"},
		{name: "existing identifier is kept with subfiles", result: datamodel.Result{Malware: true, SHA256: "abc", MaliciousSubfiles: subfiles}, report: datamodel.Report{MitigationID: "q-1"}, wantID: "q-1"},
		{name: "no hash at all gives an empty identifier", result: datamodel.Result{Malware: true}},
		{name: "clean file leaves the report untouched", srcSHA: "src", result: datamodel.Result{SHA256: "abc"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := tt.report
			if err := newLogAction().Handle(t.Context(), Source{Path: "/x", SHA256: tt.srcSHA}, tt.result, &report); err != nil {
				t.Fatalf("Handle() error = %v", err)
			}
			if report.MitigationID != tt.wantID {
				t.Errorf("MitigationID = %q, want %q", report.MitigationID, tt.wantID)
			}
			wantAction := datamodel.Logged
			if !tt.result.Malware {
				wantAction = ""
			}
			if report.Action != wantAction {
				t.Errorf("Action = %q, want %q", report.Action, wantAction)
			}
		})
	}
}

func TestMultiAction_logOnlyReportsSHA256AsMitigationID(t *testing.T) {
	rec := recordMitigationIDs(t)
	var report datamodel.Report
	multi := NewMultiAction(&ReportAction{}, newLogAction())
	err := multi.Handle(t.Context(), Source{Path: "/in/a.exe"}, datamodel.Result{Malware: true, SHA256: "sha-a"}, &report)
	if err != nil {
		t.Fatalf("Handle() error = %v", err)
	}
	calls := rec.snapshot()
	if len(calls) != 1 {
		t.Fatalf("mitigation events = %d, want 1", len(calls))
	}
	got := calls[0]
	if got.action != events.ActionLog || got.id != "sha-a" || got.info.SHA256 != "sha-a" {
		t.Errorf("event = action %v, id %q, sha %q; want log, sha-a, sha-a", got.action, got.id, got.info.SHA256)
	}
	if report.MitigationID != "sha-a" {
		t.Errorf("report.MitigationID = %q, want sha-a", report.MitigationID)
	}
}

func TestMultiAction_logAndQuarantineKeepTheQuarantineIdentifier(t *testing.T) {
	orders := []struct {
		name  string
		build func() *MultiAction
	}{
		{name: "log then quarantine", build: func() *MultiAction {
			return NewMultiAction(&ReportAction{}, newLogAction(), quarantineSucceeds())
		}},
	}
	for _, o := range orders {
		t.Run(o.name, func(t *testing.T) {
			rec := recordMitigationIDs(t)
			var report datamodel.Report
			err := o.build().Handle(t.Context(), testSource(t, logMitigationFile(t)), datamodel.Result{Malware: true, SHA256: "sha-q"}, &report)
			if err != nil {
				t.Fatalf("Handle() error = %v", err)
			}
			if report.MitigationID != "id-1" {
				t.Errorf("report.MitigationID = %q, want id-1", report.MitigationID)
			}
			calls := rec.snapshot()
			if len(calls) != 1 || calls[0].id != "id-1" {
				t.Fatalf("events = %+v, want one with id id-1", calls)
			}
			if calls[0].info.QuarantineLocation != "/q/x.lock" {
				t.Errorf("QuarantineLocation = %q, want /q/x.lock", calls[0].info.QuarantineLocation)
			}
		})
	}
}

func TestMultiAction_logAndDeleteReportTheSHA256(t *testing.T) {
	orders := []struct {
		name  string
		build func() *MultiAction
	}{
		{name: "log then delete", build: func() *MultiAction {
			return NewMultiAction(&ReportAction{}, newLogAction(), &RemoveFileAction{})
		}},
	}
	for _, o := range orders {
		t.Run(o.name, func(t *testing.T) {
			rec := recordMitigationIDs(t)
			path := logMitigationFile(t)
			var report datamodel.Report
			err := o.build().Handle(t.Context(), testSource(t, path), datamodel.Result{Malware: true, SHA256: "sha-d"}, &report)
			if err != nil {
				t.Fatalf("Handle() error = %v", err)
			}
			if _, statErr := os.Lstat(path); !errors.Is(statErr, fs.ErrNotExist) {
				t.Errorf("file still present after delete: %v", statErr)
			}
			if report.MitigationID != "sha-d" {
				t.Errorf("report.MitigationID = %q, want sha-d", report.MitigationID)
			}
			calls := rec.snapshot()
			if len(calls) != 1 || calls[0].id != "sha-d" {
				t.Fatalf("events = %+v, want one with id sha-d", calls)
			}
		})
	}
}

func TestMultiAction_cleanFileSendsNoMitigation(t *testing.T) {
	rec := recordMitigationIDs(t)
	var report datamodel.Report
	multi := NewMultiAction(&ReportAction{}, newLogAction(), quarantineSucceeds(), &RemoveFileAction{})
	err := multi.Handle(t.Context(), testSource(t, logMitigationFile(t)), datamodel.Result{Malware: false, SHA256: "sha-c"}, &report)
	if err != nil {
		t.Fatalf("Handle() error = %v", err)
	}
	calls := rec.snapshot()
	if len(calls) != 0 {
		t.Errorf("mitigation events = %+v, want none", calls)
	}
	if report.Action != "" || report.MitigationID != "" {
		t.Errorf("report action %q, id %q; want both empty", report.Action, report.MitigationID)
	}
}

func TestMultiAction_logOnlyWithEmptySHA256(t *testing.T) {
	rec := recordMitigationIDs(t)
	var report datamodel.Report
	err := NewMultiAction(&ReportAction{}, newLogAction()).Handle(t.Context(), Source{Path: "/in/b.exe"}, datamodel.Result{Malware: true}, &report)
	if err != nil {
		t.Fatalf("Handle() error = %v", err)
	}
	calls := rec.snapshot()
	if len(calls) != 1 || calls[0].id != "" || calls[0].action != events.ActionLog {
		t.Errorf("events = %+v, want one log event with an empty identifier", calls)
	}
}
