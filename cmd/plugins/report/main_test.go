//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
	"github.com/glimps-re/host-connector/pkg/plugins/mock"
)

func TestMergeArgsIntoSlice(t *testing.T) {
	tests := []struct {
		name string
		args []any
		want []any
	}{
		{
			name: "empty args",
			args: []any{},
			want: []any{},
		},
		{
			name: "single arg",
			args: []any{"test"},
			want: []any{"test"},
		},
		{
			name: "multiple args",
			args: []any{"test", 123, true},
			want: []any{"test", 123, true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mergeArgsIntoSlice(tt.args...)
			if len(got) != len(tt.want) {
				t.Errorf("mergeArgsIntoSlice() length = %v, want %v", len(got), len(tt.want))
			}
			for i, v := range got {
				if v != tt.want[i] {
					t.Errorf("mergeArgsIntoSlice()[%d] = %v, want %v", i, v, tt.want[i])
				}
			}
		})
	}
}

func TestFormatDuration(t *testing.T) {
	tests := []struct {
		name     string
		duration time.Duration
		want     string
	}{
		{
			name:     "zero duration",
			duration: 0,
			want:     "0s",
		},
		{
			name:     "only seconds",
			duration: 45 * time.Second,
			want:     "45s",
		},
		{
			name:     "only minutes",
			duration: 3 * time.Minute,
			want:     "3m0s",
		},
		{
			name:     "minutes and seconds",
			duration: 2*time.Minute + 30*time.Second,
			want:     "2m30s",
		},
		{
			name:     "more than 60 minutes",
			duration: 75*time.Minute + 45*time.Second,
			want:     "75m45s",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := formatDuration(tt.duration)
			if got != tt.want {
				t.Errorf("formatDuration() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestReportPlugin_Init(t *testing.T) {
	tests := []struct {
		name    string
		config  any
		wantErr bool
	}{
		{
			name:    "init with default template",
			config:  &Config{},
			wantErr: false,
		},
		{
			name: "init with invalid template path",
			config: &Config{
				TemplatePath: "/invalid/path/template.html",
			},
			wantErr: true,
		},
		{
			name:    "init with bad config",
			config:  struct{}{},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &ReportPlugin{}
			mockContext := mock.NewMockHCContext()

			err := p.Init(tt.config, mockContext)
			if (err != nil) != tt.wantErr {
				t.Errorf("ReportPlugin.Init() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if !tt.wantErr {
				if p.templ == nil {
					t.Error("ReportPlugin.Init() template should not be nil after successful init")
				}
				if mockContext.GenerateReportFunc == nil {
					t.Error("ReportPlugin.Init() should register GenerateReport function")
				}
			}
		})
	}
}

func TestReportPlugin_Close(t *testing.T) {
	p := &ReportPlugin{}
	err := p.Close(t.Context())
	if err != nil {
		t.Errorf("ReportPlugin.Close() error = %v, want nil", err)
	}
}

func TestReportPlugin_scanResToReportData(t *testing.T) {
	startTime := time.Date(2023, 1, 1, 12, 0, 0, 0, time.UTC)
	endTime := startTime.Add(2*time.Minute + 30*time.Second)

	reportContext := datamodel.ScanContext{
		Start:  startTime,
		End:    endTime,
		ScanID: "scan1",
	}

	reports := []datamodel.Report{
		{
			Filename:  "clean_file.txt",
			SHA256:    "abc123",
			Malicious: false,
			Malwares:  []string{},
			// AnalyzedFileCount: 1,
		},
		{
			Filename:  "malware_file.exe",
			SHA256:    "def456",
			Malicious: true,
			Malwares:  []string{"Trojan.Win32.Test", "Backdoor.Generic"},
			// AnalyzedFileCount: 1,
		},
		{
			Filename:  "another_clean.pdf",
			SHA256:    "ghi789",
			Malicious: false,
			Malwares:  []string{},
			// AnalyzedFileCount: 1,
		},
	}

	reportData := mustReportData(t, reportContext, reports)

	// Check basic fields
	if reportData.NbFileSubmitted != 3 {
		t.Errorf("ReportPlugin.scanResToReportData() NbFileSubmitted = %v, want 3", reportData.NbFileSubmitted)
	}

	if reportData.NbFileAnalyzed != 3 {
		t.Errorf("ReportPlugin.scanResToReportData() NbFileAnalyzed = %v, want 3", reportData.NbFileAnalyzed)
	}

	if reportData.ScanStartTime != startTime.Format(time.RFC3339) {
		t.Errorf("ReportPlugin.scanResToReportData() ScanStartTime = %v, want %v",
			reportData.ScanStartTime, startTime.Format(time.RFC3339))
	}

	if reportData.ScanID != reportContext.ScanID {
		t.Errorf("ReportPlugin.scanResToReportData() ScanID = %v, want %v",
			reportData.ScanID, reportContext.ScanID)
	}

	expectedDuration := endTime.Sub(startTime).String()
	if reportData.Duration != expectedDuration {
		t.Errorf("ReportPlugin.scanResToReportData() Duration = %v, want %v",
			reportData.Duration, expectedDuration)
	}

	// Check file categorization
	if len(reportData.MitigatedFiles) != 1 {
		t.Errorf("ReportPlugin.scanResToReportData() FilesMalware length = %v, want 1", len(reportData.MitigatedFiles))
	} else {
		malwareFile := reportData.MitigatedFiles[0]
		if malwareFile.Name != "malware_file.exe" {
			t.Errorf("ReportPlugin.scanResToReportData() malware file name = %v, want malware_file.exe", malwareFile.Name)
		}
		if malwareFile.SHA256 != "def456" {
			t.Errorf("ReportPlugin.scanResToReportData() malware file sha256 = %v, want def456", malwareFile.SHA256)
		}
		if len(malwareFile.Malwares) != 2 {
			t.Errorf("ReportPlugin.scanResToReportData() malware count = %v, want 2", len(malwareFile.Malwares))
		}
	}
}

func TestReportPlugin_GenerateHTMLReport(t *testing.T) {
	p := &ReportPlugin{}

	// Initialize with default template
	mockContext := mock.NewMockHCContext()
	err := p.Init(p.GetDefaultConfig(), mockContext)
	if err != nil {
		t.Fatalf("Failed to initialize plugin: %v", err)
	}

	testData := ReportData{
		ScanID:          "20230101-120000",
		NbFileSubmitted: 2,
		NbFileAnalyzed:  2,
		AnalyzedVolume:  "1.5MB",
		MitigatedFiles: []FileReportData{
			{Name: "virus.exe", SHA256: "def456", Size: "500B", Malwares: []string{"Trojan.Test"}},
		},
		ScanStartTime: "2023-01-01T12:00:00Z",
		Duration:      "2m30s",
	}

	htmlBuf, err := p.generateHTMLReport(testData)
	if err != nil {
		t.Errorf("ReportPlugin.GenerateHTMLReport() error = %v", err)
		return
	}

	if htmlBuf == nil {
		t.Error("ReportPlugin.GenerateHTMLReport() returned nil buffer")
		return
	}

	htmlContent := htmlBuf.String()
	if htmlContent == "" {
		t.Error("ReportPlugin.GenerateHTMLReport() returned empty HTML content")
	}

	// Check that the HTML contains some expected content
	if !strings.Contains(htmlContent, "<!DOCTYPE html>") {
		t.Error("ReportPlugin.GenerateHTMLReport() HTML should contain DOCTYPE declaration")
	}

	if !strings.Contains(htmlContent, "virus.exe") {
		t.Error("ReportPlugin.GenerateHTMLReport() HTML should contain malware file name")
	}
}

func TestReportPlugin_conclusionSaysWhetherFilesNotAnalyzedWereDelivered(t *testing.T) {
	const (
		onlyClean     = "Seuls les fichiers analysés comme sains ont pu être déplacés par l'application sur le support de destination."
		withUnchecked = "Les fichiers analysés comme sains, ainsi que les fichiers non analysés listés ci-dessous (contenu non vérifié), ont pu être déplacés par l'application sur le support de destination."
	)
	members := []datamodel.NotAnalyzedFile{{FileName: "big.bin", Reason: datamodel.NotAnalyzedExtractLimit}}
	tests := []struct {
		name    string
		reports []datamodel.Report
		want    string
	}{
		{name: "no file not analyzed", reports: []datamodel.Report{{Filename: "/in/ok.txt", MovedTo: "/out/ok.txt"}}, want: onlyClean},
		{name: "a file passed without analysis", reports: []datamodel.Report{{Filename: "/in/big.bin", NotAnalyzedReason: datamodel.NotAnalyzedTooBig, MovedTo: "/out/big.bin"}}, want: withUnchecked},
		{name: "a file not analyzed whose move failed", reports: []datamodel.Report{{Filename: "/in/big.bin", NotAnalyzedReason: datamodel.NotAnalyzedTooBig, Error: "the file could not be moved"}}, want: onlyClean},
		{name: "a file not analyzed then blocked by a plugin", reports: []datamodel.Report{{Filename: "/in/big.bin", NotAnalyzedReason: datamodel.NotAnalyzedSkippedType, Malicious: true, MalwareReason: datamodel.MalwareDetected}}, want: onlyClean},
		{name: "an archive delivered with members not analyzed", reports: []datamodel.Report{{Filename: "/in/a.zip", NotAnalyzedExtractedFiles: members, NotAnalyzedExtractedCount: 1, MovedTo: "/out/a.zip"}}, want: withUnchecked},
		{name: "an archive blocked with members not analyzed", reports: []datamodel.Report{{Filename: "/in/a.zip", NotAnalyzedExtractedFiles: members, NotAnalyzedExtractedCount: 1, Malicious: true, MalwareReason: datamodel.TooBig}}, want: onlyClean},
	}
	p := newTestPlugin(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf, err := p.generateHTMLReport(mustReportData(t, datamodel.ScanContext{ScanID: "s"}, tt.reports))
			if err != nil {
				t.Fatal(err)
			}
			html := buf.String()
			if !strings.Contains(html, tt.want) {
				t.Errorf("HTML does not conclude with %q", tt.want)
			}
			for _, other := range []string{onlyClean, withUnchecked} {
				if other != tt.want && strings.Contains(html, other) {
					t.Errorf("HTML also concludes with %q", other)
				}
			}
		})
	}
}

func TestReportPlugin_GenerateReport(t *testing.T) {
	p := &ReportPlugin{}

	// Initialize with default template
	mockContext := mock.NewMockHCContext()
	err := p.Init(p.GetDefaultConfig(), mockContext)
	if err != nil {
		t.Fatalf("Failed to initialize plugin: %v", err)
	}

	reportContext := datamodel.ScanContext{
		ScanID: "test-scan-123",
		Start:  time.Date(2023, 1, 1, 12, 0, 0, 0, time.UTC),
		End:    time.Date(2023, 1, 1, 12, 2, 30, 0, time.UTC),
	}

	reports := []datamodel.Report{
		{
			Filename:  "test_file.txt",
			SHA256:    "abc123def456",
			Malicious: false,
			Malwares:  []string{},
		},
		{
			Filename:  "malware_file.exe",
			SHA256:    "def456abc789",
			Malicious: true,
			Malwares:  []string{"Trojan.Test", "Backdoor.Generic"},
		},
	}

	result, err := p.GenerateReport(t.Context(), reportContext, datamodel.ReportsSeq(reports))
	if err != nil {
		t.Fatalf("GenerateReport() error = %v", err)
	}
	if result.Extension != ".pdf" {
		t.Errorf("Extension = %q, want .pdf", result.Extension)
	}
	head := make([]byte, len(pdfMagic))
	if _, err := io.ReadFull(result.Content, head); err != nil {
		t.Fatalf("reading the generated report: %v", err)
	}
	if string(head) != pdfMagic {
		t.Errorf("report starts with %q, want %q", head, pdfMagic)
	}
}

func TestReportPlugin_Interface(t *testing.T) {
	// Test that ReportPlugin implements the Plugin interface
	var _ plugins.Plugin = &ReportPlugin{}
}

// The reports are read in one pass, and one that cannot be read ends the
// generation with its error.
func TestReportPlugin_aFailingSequenceEndsTheGeneration(t *testing.T) {
	boom := errors.New("spool unreadable")
	calls := 0
	seq := func(yield func(datamodel.Report, error) bool) {
		calls++
		if !yield(datamodel.Report{Filename: "a"}, nil) {
			return
		}
		yield(datamodel.Report{}, boom)
	}
	if _, err := reportDataFrom(context.Background(), datamodel.ScanContext{}, seq); !errors.Is(err, boom) {
		t.Errorf("reportDataFrom() error = %v, want the error of the sequence", err)
	}
	p := &ReportPlugin{consoleLogger: slog.New(slog.DiscardHandler)}
	if _, err := p.GenerateReport(t.Context(), datamodel.ScanContext{}, seq); !errors.Is(err, boom) {
		t.Errorf("GenerateReport() error = %v, want the error of the sequence", err)
	}
	if calls != 2 {
		t.Errorf("the sequence was read %d times for 2 generations, want once each", calls)
	}
}

func mustReportData(t testing.TB, reportContext datamodel.ScanContext, reports []datamodel.Report) ReportData {
	t.Helper()
	data, err := reportDataFrom(context.Background(), reportContext, datamodel.ReportsSeq(reports))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestReportDataFrom_stopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	read := 0
	seq := func(yield func(datamodel.Report, error) bool) {
		for i := range 100 {
			read++
			if i == 2 {
				cancel()
			}
			if !yield(datamodel.Report{Filename: "f"}, nil) {
				return
			}
		}
	}
	if _, err := reportDataFrom(ctx, datamodel.ScanContext{}, seq); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if read != 3 {
		t.Errorf("read %d reports, want 3: the pass must stop at the cancellation", read)
	}
}

func newTestPlugin(tb testing.TB) *ReportPlugin {
	tb.Helper()
	hcc := mock.NewMockHCContext()
	hcc.Logger = slog.New(slog.DiscardHandler)
	p := &ReportPlugin{}
	if err := p.Init(p.GetDefaultConfig(), hcc); err != nil {
		tb.Fatal(err)
	}
	return p
}

func TestReportDataFrom_countsAsMalwareOnlyDetectedContent(t *testing.T) {
	detected := datamodel.Report{Filename: "/in/virus.exe", Malicious: true, Malwares: []string{"evil"}, MalwareReason: datamodel.MalwareDetected}
	byPath := datamodel.Report{Filename: "/in/a.lnk", Malicious: true, Malwares: []string{"forbidden_files"}, MalwareReason: datamodel.FilteredFilePath}
	byType := datamodel.Report{Filename: "/in/b.dll", Malicious: true, Malwares: []string{"forbidden_files"}, MalwareReason: datamodel.FilteredFileType}
	maliciousMember := datamodel.Report{
		Filename:                "/in/archive.zip",
		Malicious:               true,
		MalwareReason:           datamodel.MalwareDetected,
		MaliciousExtractedFiles: []datamodel.ExtractedFile{{FileName: "inner.exe", Malicious: true, Malwares: []string{"evil"}}},
	}
	forbiddenMember := datamodel.Report{
		Filename:                "/in/other.zip",
		Malicious:               true,
		MalwareReason:           datamodel.FilteredFilePath,
		MaliciousExtractedFiles: []datamodel.ExtractedFile{{FileName: "inner.lnk", Malicious: true, Malwares: []string{"forbidden_files"}}},
	}

	tests := []struct {
		name          string
		reports       []datamodel.Report
		wantMitigated int
		wantMalware   int
	}{
		{name: "detected malware", reports: []datamodel.Report{detected}, wantMitigated: 1, wantMalware: 1},
		{name: "blocked by path", reports: []datamodel.Report{byPath}, wantMitigated: 1},
		{name: "blocked by type", reports: []datamodel.Report{byType}, wantMitigated: 1},
		{name: "malicious archive member", reports: []datamodel.Report{maliciousMember}, wantMitigated: 1, wantMalware: 1},
		{name: "archive blocked for a forbidden member", reports: []datamodel.Report{forbiddenMember}, wantMitigated: 1},
		{name: "too big", reports: []datamodel.Report{{Filename: "/in/big.bin", Malicious: true, MalwareReason: datamodel.TooBig}}, wantMitigated: 1},
		{name: "encrypted", reports: []datamodel.Report{{Filename: "/in/enc.zip", Malicious: true, MalwareReason: datamodel.Encrypted}}, wantMitigated: 1},
		{name: "empty", reports: []datamodel.Report{{Filename: "/in/empty", Malicious: true, MalwareReason: datamodel.Empty}}, wantMitigated: 1},
		{name: "analysis error", reports: []datamodel.Report{{Filename: "/in/err.bin", Malicious: true, MalwareReason: datamodel.AnalysisError}}, wantMitigated: 1},
		{name: "threat names without a reason", reports: []datamodel.Report{{Filename: "/in/old.exe", Malicious: true, Malwares: []string{"evil"}}}, wantMitigated: 1},
		{name: "clean file", reports: []datamodel.Report{{Filename: "/in/ok.txt"}}},
		{name: "path, type and detection", reports: []datamodel.Report{byPath, byType, detected}, wantMitigated: 3, wantMalware: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := mustReportData(t, datamodel.ScanContext{ScanID: "s"}, tt.reports)
			if data.TotalMitigated != tt.wantMitigated {
				t.Errorf("TotalMitigated = %d, want %d", data.TotalMitigated, tt.wantMitigated)
			}
			if data.TotalMalware != tt.wantMalware {
				t.Errorf("TotalMalware = %d, want %d", data.TotalMalware, tt.wantMalware)
			}
		})
	}
}

// tileHTML is coupled to the markup of the summary tiles in report.html.tmpl: it
// ties a label to its value, which a plain substring search cannot.
func tileHTML(label string, n int) *regexp.Regexp {
	return regexp.MustCompile(`<div class="tile[^"]*">\s*<p class="n">` + strconv.Itoa(n) + `</p>\s*<p class="l">` + regexp.QuoteMeta(label) + `</p>\s*</div>`)
}

func TestReportPlugin_summaryShowsBlockedAndMalwareInTheirOwnTiles(t *testing.T) {
	p := newTestPlugin(t)
	buf, err := p.generateHTMLReport(ReportData{TotalMitigated: 3, TotalMalware: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, tile := range []struct {
		label string
		n     int
	}{{"Bloqués", 3}, {"Fichiers malveillants", 1}} {
		t.Run(tile.label, func(t *testing.T) {
			if !tileHTML(tile.label, tile.n).MatchString(buf.String()) {
				t.Errorf("HTML has no tile %q with the value %d", tile.label, tile.n)
			}
		})
	}
}

func TestScanStartTimeDisplay_zeroStartShowsADash(t *testing.T) {
	reportData := mustReportData(t, datamodel.ScanContext{ScanID: "id"}, nil)
	if reportData.ScanStartTimeDisplay != "–" {
		t.Errorf("ScanStartTimeDisplay = %q, want a dash", reportData.ScanStartTimeDisplay)
	}
}

func TestScanStartTimeOffsets(t *testing.T) {
	tests := []struct {
		name string
		zone *time.Location
		want string
		iso  string
	}{
		{"plus one hour", time.FixedZone("", 3600), "28/11/2026 09:42:17 (UTC+01:00)", "2026-11-28T09:42:17+01:00"},
		{"utc", time.UTC, "28/11/2026 09:42:17 (UTC+00:00)", "2026-11-28T09:42:17Z"},
		{"minus five thirty", time.FixedZone("", -(5*3600 + 30*60)), "28/11/2026 09:42:17 (UTC-05:30)", "2026-11-28T09:42:17-05:30"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start := time.Date(2026, time.November, 28, 9, 42, 17, 0, tt.zone)
			reportContext := datamodel.ScanContext{ScanID: "id", Start: start, End: start.Add(time.Second)}
			reportData := mustReportData(t, reportContext, nil)
			if reportData.ScanStartTimeDisplay != tt.want {
				t.Errorf("ScanStartTimeDisplay = %q, want %q", reportData.ScanStartTimeDisplay, tt.want)
			}
			if reportData.ScanStartTime != tt.iso {
				t.Errorf("ScanStartTime = %q, want %q", reportData.ScanStartTime, tt.iso)
			}
		})
	}
}
