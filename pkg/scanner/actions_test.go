package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/internal/safepath"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/quarantine"
	"github.com/glimps-re/host-connector/pkg/quarantine/mock"
	"github.com/google/go-cmp/cmp"
)

func TestReportAction_Handle(t *testing.T) {
	type args struct {
		path   string
		result datamodel.Result
		report *datamodel.Report
	}
	tests := []struct {
		name       string
		a          *ReportAction
		args       args
		wantErr    bool
		wantReport datamodel.Report
	}{
		{
			name: "test",
			args: args{
				path: "/tmp/test1",
				result: datamodel.Result{
					Malware: true,
					SHA256:  "123456789",
				},
				report: &datamodel.Report{
					Filename: "test",
					Deleted:  true,
				},
			},
			a:       &ReportAction{},
			wantErr: false,
			wantReport: datamodel.Report{
				Filename:  "/tmp/test1",
				SHA256:    "123456789",
				Deleted:   true,
				Malicious: true,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &ReportAction{}
			if err := a.Handle(t.Context(), testSource(t, tt.args.path), tt.args.result, tt.args.report); (err != nil) != tt.wantErr {
				t.Errorf("ReportAction.Handle() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(tt.wantReport, *tt.args.report) {
				t.Errorf("ReportAction.Handle() report = %#v, want %#v", *tt.args.report, tt.wantReport)
			}
		})
	}
}

func TestLogAction_Handle(t *testing.T) {
	type args struct {
		path   string
		result datamodel.Result
		report *datamodel.Report
	}
	tests := []struct {
		name     string
		args     args
		wantErr  bool
		wantLog  string
		logLevel slog.Level
	}{
		{
			name: "test",
			args: args{
				path:   "/tmp/test1",
				result: datamodel.Result{Malware: true, SHA256: "123456789"},
				report: &datamodel.Report{
					Filename: "test",
					Deleted:  true,
				},
			},
			logLevel: slog.LevelDebug,
			wantLog: `{"time":"2024-01-25T12:55:00Z","level":"INFO","msg":"info scanned","file":"/tmp/test1","sha256":"123456789","malware":true,"malwares":[]}
`,
		},
		{
			name: "test subfiles",
			args: args{
				path: "/tmp/test1",
				result: datamodel.Result{
					Malware:  true,
					Malwares: []string{"MALWARE-1"},
					SHA256:   "123456789",
					MaliciousSubfiles: map[string]datamodel.Result{
						"test/test.txt": {
							SHA256:        "8f20eb58d3348fa7ca9341048a1c7b2eed2fb3e2189b362341e9cbf66f00b4cc",
							Malware:       true,
							Malwares:      []string{"MALWARE-1"},
							MalwareReason: datamodel.MalwareDetected,
						},
					},
					MalwareReason: datamodel.MalwareDetected,
				},
				report: &datamodel.Report{
					Filename: "test",
					Deleted:  true,
				},
			},
			logLevel: slog.LevelDebug,
			wantLog:  `{"time":"2024-01-25T12:55:00Z","level":"INFO","msg":"info scanned","file":"/tmp/test1","sha256":"123456789","malware":true,"malwares":["MALWARE-1"],"reason":"malware-detected","malicious-subfiles":{"test/test.txt":{"sha256":"8f20eb58d3348fa7ca9341048a1c7b2eed2fb3e2189b362341e9cbf66f00b4cc","malwares":["MALWARE-1"]}}}` + "\n",
		},
		{
			name: "ok subfiles with recursivity depth 3",
			args: args{
				path: "/tmp/archive.zip",
				result: datamodel.Result{
					Malware:  true,
					Malwares: []string{"EICAR"},
					SHA256:   "archive-sha256",
					MaliciousSubfiles: map[string]datamodel.Result{
						"test_recursive/file_1-1.txt": {
							SHA256:        "file1-sha256",
							Malware:       true,
							Malwares:      []string{"EICAR"},
							MalwareReason: datamodel.MalwareDetected,
						},
						"test_recursive/level1.zip": {
							SHA256:        "level1-sha256",
							Malware:       true,
							Malwares:      []string{"EICAR"},
							MalwareReason: datamodel.MalwareDetected,
							MaliciousSubfiles: map[string]datamodel.Result{
								"level1/file_2-1.txt": {
									SHA256:        "file2-sha256",
									Malware:       true,
									Malwares:      []string{"EICAR"},
									MalwareReason: datamodel.MalwareDetected,
								},
								"level1/level2.zip": {
									SHA256:        "level2-sha256",
									Malware:       true,
									Malwares:      []string{"EICAR"},
									MalwareReason: datamodel.MalwareDetected,
									MaliciousSubfiles: map[string]datamodel.Result{
										"level2/file_3-1.txt": {
											SHA256:        "file3-sha256",
											Malware:       true,
											Malwares:      []string{"EICAR"},
											MalwareReason: datamodel.MalwareDetected,
										},
									},
								},
							},
						},
					},
					MalwareReason: datamodel.MalwareDetected,
				},
				report: &datamodel.Report{
					Filename: "archive.zip",
				},
			},
			logLevel: slog.LevelDebug,
			wantLog:  `{"time":"2024-01-25T12:55:00Z","level":"INFO","msg":"info scanned","file":"/tmp/archive.zip","sha256":"archive-sha256","malware":true,"malwares":["EICAR"],"reason":"malware-detected","malicious-subfiles":{"test_recursive/file_1-1.txt":{"sha256":"file1-sha256","malwares":["EICAR"]},"test_recursive/level1.zip":{"sha256":"level1-sha256","malwares":["EICAR"],"malicious-subfiles":{"level1/file_2-1.txt":{"sha256":"file2-sha256","malwares":["EICAR"]},"level1/level2.zip":{"sha256":"level2-sha256","malwares":["EICAR"],"malicious-subfiles":{"level2/file_3-1.txt":{"sha256":"file3-sha256","malwares":["EICAR"]}}}}}}}` + "\n",
		},
		{
			name: "test debug false",
			args: args{
				path:   "/tmp/test1",
				result: datamodel.Result{Malware: false, SHA256: "123456789"},
				report: &datamodel.Report{
					Filename: "test",
					Deleted:  true,
				},
			},
			logLevel: slog.LevelInfo,
			wantLog:  ``,
		},
		{
			name: "test debug true",
			args: args{
				path:   "/tmp/test1",
				result: datamodel.Result{Malware: false, SHA256: "123456789"},
				report: &datamodel.Report{
					Filename: "test",
					Deleted:  true,
				},
			},
			logLevel: slog.LevelDebug,
			wantLog: `{"time":"2024-01-25T12:55:00Z","level":"DEBUG","msg":"info scanned","file":"/tmp/test1","sha256":"123456789","malware":false}
`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buffer bytes.Buffer
			refTime, err := time.Parse(time.RFC3339, "2024-01-25T12:55:00Z")
			if err != nil {
				t.Errorf("LogAction.Handle() could not parse ref time, error = %v", err)
				return
			}

			a := &LogAction{
				logger: slog.New(slog.NewJSONHandler(&buffer, &slog.HandlerOptions{
					Level: tt.logLevel,
					ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
						if a.Key == "time" {
							return slog.Attr{
								Key:   a.Key,
								Value: slog.TimeValue(refTime),
							}
						}
						return a
					},
				})),
			}
			if err := a.Handle(t.Context(), testSource(t, tt.args.path), tt.args.result, tt.args.report); (err != nil) != tt.wantErr {
				t.Errorf("LogAction.Handle() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			result := buffer.String()
			if diff := cmp.Diff(result, tt.wantLog); diff != "" {
				t.Errorf("LogAction.Handle() log(got-want) = %s", diff)
			}
		})
	}
}

func TestRemoveFileAction_Handle(t *testing.T) {
	type args struct {
		path   string
		result datamodel.Result
		report *datamodel.Report
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "test malware",
			args: args{
				path:   "test_malware",
				result: datamodel.Result{Malware: true},
				report: &datamodel.Report{},
			},
		},
		{
			name: "test not malware",
			args: args{
				path:   "test_malware",
				result: datamodel.Result{Malware: false},
				report: &datamodel.Report{},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &RemoveFileAction{}
			if tt.args.path != "" {
				f, err := os.CreateTemp(os.TempDir(), fmt.Sprintf("test-action-%s-*", tt.args.path))
				if err != nil {
					t.Errorf("RemoveFileAction.Handle() could not create tmp file, error = %v", err)
					return
				}
				_, err = f.WriteString("test 1234")
				if err != nil {
					panic(fmt.Sprintf("TestRemoveFileAction, cannot write string : %s", err))
				}
				err = f.Close()
				if err != nil {
					panic(fmt.Sprintf("TestRemoveFileAction, cannot close file : %s", err))
				}
				defer func() {
					err := os.Remove(f.Name())
					if err != nil {
						logger.Error("TestRemoveFileAction, cannot remove file", "error", err)
					}
				}()
				tt.args.path = f.Name()
			}
			if err := a.Handle(t.Context(), testSource(t, tt.args.path), tt.args.result, tt.args.report); (err != nil) != tt.wantErr {
				t.Errorf("RemoveFileAction.Handle() error = %v, wantErr %v", err, tt.wantErr)
			}

			if tt.args.path == "" {
				return
			}

			_, err := os.Stat(tt.args.path)
			switch {
			case tt.args.result.Malware && !errors.Is(err, os.ErrNotExist):
				t.Errorf("RemoveFileAction.Handle() temp file found for malware, error = %v", err)
			case !tt.args.result.Malware && err != nil:
				t.Errorf("RemoveFileAction.Handle() temp file not found for legit")
			case tt.args.result.Malware && !tt.args.report.Deleted:
				t.Errorf("RemoveFileAction.Handle() report not updated after deletion")
			}
		})
	}
}

func TestPrintAction_Handle(t *testing.T) {
	now = func() time.Time {
		return time.Date(2050, time.January, 1, 0, 0, 0, 0, time.UTC)
	}
	type fields struct {
		Verbose bool
	}
	type args struct {
		path   string
		result datamodel.Result
		report *datamodel.Report
	}
	tests := []struct {
		name    string
		fields  fields
		args    args
		wantErr bool
		wantOut string
	}{
		{
			name: "test empty",
			fields: fields{
				Verbose: false,
			},
			args: args{
				result: datamodel.Result{
					Malware: false,
				},
				report: &datamodel.Report{},
			},
			wantOut: ``,
		},
		{
			name: "test legit verbose",
			fields: fields{
				Verbose: true,
			},
			args: args{
				result: datamodel.Result{
					Malware: false,
				},
				path:   "test_file.bin",
				report: &datamodel.Report{},
			},
			wantOut: `time: 2050-01-01T00:00:00Z, file: "test_file.bin", sha256: , flagged: false, reason: seems safe, actions: [], details: []`,
		},
		{
			name: "test malware",
			fields: fields{
				Verbose: true,
			},
			args: args{
				result: datamodel.Result{
					Malware: true,
				},
				path:   "test_file.bin",
				report: &datamodel.Report{},
			},
			wantOut: `time: 2050-01-01T00:00:00Z, file: "test_file.bin", sha256: , flagged: true, reason: , actions: [], details: []`,
		},
		{
			name: "test malware quarantine",
			fields: fields{
				Verbose: true,
			},
			args: args{
				result: datamodel.Result{
					Malware:  true,
					Malwares: []string{"eicar", "test_eicar"},
				},
				path: "test_file.bin",
				report: &datamodel.Report{
					Deleted:            true,
					QuarantineLocation: "/tmp/q/test.lock",
				},
			},
			wantOut: `time: 2050-01-01T00:00:00Z, file: "test_file.bin", sha256: , flagged: true, reason: , actions: [quarantined deleted], details: ["eicar" "test_eicar" "/tmp/q/test.lock"]`,
		},
		{
			name: "test malware full info",
			fields: fields{
				Verbose: true,
			},
			args: args{
				result: datamodel.Result{
					Filename:           "test_file.bin",
					Location:           "/home/user/downloads/test_file.bin",
					SHA256:             "sha256",
					Malware:            true,
					Malwares:           []string{"eicar", "test_eicar"},
					MalwareReason:      datamodel.MalwareDetected,
					FileSize:           68,
					FileType:           "text/plain",
					AnalyzedVolume:     68,
					FilteredVolume:     0,
					Score:              100,
					TotalExtractedFile: 0,
					GMalwareURL:        "https://gmalware.glimps.re/analysis/abc123",
				},
				path: "test_file.bin",
				report: &datamodel.Report{
					Filename:           "test_file.bin",
					SHA256:             "sha256",
					Malicious:          true,
					Deleted:            true,
					QuarantineLocation: "/tmp/q/test.lock",
					Malwares:           []string{"eicar", "test_eicar"},
					FileSize:           68,
					FileType:           "text/plain",
					AnalyzedVolume:     68,
					MalwareReason:      datamodel.MalwareDetected,
					Action:             datamodel.Removed,
					MitigationID:       "mitigation-123",
					GMalwareURL:        "https://gmalware.glimps.re/analysis/abc123",
				},
			},
			wantOut: `time: 2050-01-01T00:00:00Z, file: "test_file.bin", sha256: sha256, flagged: true, reason: malware-detected, actions: [quarantined deleted], details: ["eicar" "test_eicar" "/tmp/q/test.lock"]`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			a := &PrintAction{
				Verbose: tt.fields.Verbose,
				Out:     &out,
			}
			if err := a.Handle(t.Context(), testSource(t, tt.args.path), tt.args.result, tt.args.report); (err != nil) != tt.wantErr {
				t.Errorf("InformAction.Handle() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			got := strings.TrimSuffix(out.String(), "\n")
			if tt.wantOut != "" && got != tt.wantOut {
				t.Errorf("InformAction.Handle() got = %v, want %v", got, tt.wantOut)
				return
			}
		})
	}
}

func TestMoveAction_Handle(t *testing.T) {
	verifiedFile := filepath.Join(t.TempDir(), "verified")
	if err := os.WriteFile(verifiedFile, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	verifiedInfo, err := os.Lstat(verifiedFile)
	if err != nil {
		t.Fatal(err)
	}
	origLstat := lstat
	lstat = func(string) (os.FileInfo, error) { return verifiedInfo, nil }
	t.Cleanup(func() { lstat = origLstat })
	tests := []struct {
		name         string
		samplePath   string
		isMalware    bool
		wantErr      bool
		srcPath      string
		destPath     string
		wantedReport datamodel.Report
	}{
		{
			name:         "malware",
			isMalware:    true,
			samplePath:   "/media/test/e/test.txt",
			wantedReport: datamodel.Report{},
		},
		{
			name:         "unexpected path",
			wantErr:      true,
			samplePath:   "/a/b/c",
			wantedReport: datamodel.Report{Error: moveFailedText},
		},
		{
			name:       "move legit",
			samplePath: "/media/test/e/test.txt",
			wantedReport: datamodel.Report{
				MovedTo: "/path/to/move/e/test.txt",
			},
		},
		{
			name:       "move legit /",
			samplePath: "/media/test/e/test.txt",
			wantedReport: datamodel.Report{
				MovedTo: "/legit/media/test/e/test.txt",
			},
			srcPath:  "/",
			destPath: "/legit",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tempReport, err := os.CreateTemp(os.TempDir(), "report*")
			if err != nil {
				t.Errorf("MoveAction.Handle() could not create temp file for report, error: %s", err)
				return
			}
			defer func() {
				err = tempReport.Close()
				if err != nil {
					logger.Error("TestMoveAction cannot close tmp report", "error", err)
				}
				err = os.Remove(tempReport.Name())
				if err != nil {
					logger.Error("TestMoveAction cannot remove tmp report", "error", err)
				}
			}()
			origRename := moveFile
			moveFile = func(_ context.Context, oldsrc quarantine.MoveSource, to quarantine.Target, _ func() time.Time, _ int) (string, error) {
				newpath := to.Path
				if oldpath := oldsrc.Path; oldpath != tt.samplePath {
					return "", fmt.Errorf("invalid oldpath: %s != %s", oldpath, tt.samplePath)
				}
				if newpath != tt.wantedReport.MovedTo {
					return "", fmt.Errorf("invalid newpath: %s != %s", newpath, tt.wantedReport.MovedTo)
				}
				return newpath, nil
			}
			stubDestination(t)
			create = func(*os.Root, string) (*os.File, error) {
				return tempReport, nil
			}
			defer func() {
				moveFile = origRename
				create = createExclusive
			}()
			dst := "/path/to/move"
			src := "/mnt/../media/test"
			if tt.srcPath != "" {
				src = tt.srcPath
			}
			if tt.destPath != "" {
				dst = tt.destPath
			}
			a, err := NewMoveAction(dst, src)
			if err != nil {
				t.Errorf("MoveAction.Handle() could not get new move action, error: %v", err)
				return
			}
			report := datamodel.Report{}
			if err := a.Handle(t.Context(), Source{Path: tt.samplePath, Identity: IdentityOf(verifiedInfo), SHA256: "sha256"}, datamodel.Result{Malware: tt.isMalware}, &report); (err != nil) != tt.wantErr {
				t.Errorf("MoveAction.Handle() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !cmp.Equal(report, tt.wantedReport) {
				t.Errorf("MoveAction.Handle() report = %v, want report %v, %s", report, tt.wantedReport, cmp.Diff(report, tt.wantedReport))
				return
			}
		})
	}
}

func TestQuarantineAction_Handle(t *testing.T) {
	tests := []struct {
		name          string
		malware       bool
		quarantineErr bool
		path          string
		wantErr       bool
	}{
		{
			name: "ok not malware",
			path: "toto",
		},
		{
			name: "ok malware",
			path: "toto",
		},
		{
			name:          "error quarantine",
			malware:       true,
			quarantineErr: true,
			wantErr:       true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			quarantiner := mock.QuarantineMock{
				QuarantineMock: func(ctx context.Context, file string, _ *os.File, fileSHA256 string, malwares []string) (quarantineLocation string, entryID string, err error) {
					if !tt.malware {
						t.Fatal("unexpected Quarantine() call")
					}
					if tt.quarantineErr {
						err = errors.New("error")
					}
					return
				},
			}
			a := NewQuarantineAction(&quarantiner)
			gotErr := a.Handle(t.Context(), testSource(t, tt.path), datamodel.Result{Malware: tt.malware}, &datamodel.Report{})
			if gotErr != nil {
				if !tt.wantErr {
					t.Errorf("Handle() failed: %v", gotErr)
				}
				return
			}
			if tt.wantErr {
				t.Fatal("Handle() succeeded unexpectedly")
			}
		})
	}
}

func TestMoveAction_Handle_ErrorKeepsTheDetectionReport(t *testing.T) {
	var created []string
	stubDestination(t)
	create = func(_ *os.Root, name string) (*os.File, error) {
		created = append(created, name)
		return os.CreateTemp(t.TempDir(), "report*")
	}
	renamed := false
	moveFile = func(context.Context, quarantine.MoveSource, quarantine.Target, func() time.Time, int) (string, error) {
		renamed = true
		return "", nil
	}
	t.Cleanup(func() {
		create, moveFile = createExclusive, quarantine.MoveResolvingConflicts
	})

	a, err := NewMoveAction("/dest", "/src")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name        string
		result      datamodel.Result
		wantReports int
	}{
		{"malware with an error: the detection is reported", datamodel.Result{Malware: true, Error: errors.New("a member failed")}, 1},
		{"clean with an error: nothing written", datamodel.Result{Error: errors.New("a member failed")}, 0},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			created, renamed = nil, false
			if err := a.Handle(t.Context(), testSource(t, "/src/dir/f.bin"), tt.result, &datamodel.Report{}); err != nil {
				t.Fatalf("Handle() error = %v", err)
			}
			if len(created) != tt.wantReports {
				t.Errorf("report files = %v, want %d", created, tt.wantReports)
			}
			if renamed {
				t.Error("a file in error must never be moved")
			}
		})
	}
}

func TestPrintAction_Handle_hiddenRunes(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		result    datamodel.Result
		report    datamodel.Report
		wantIn    []string
		wantNotIn []string
	}{
		{
			name:      "newline and override in the path",
			path:      "x\n\u202Ey.exe",
			result:    datamodel.Result{SHA256: "sha", Malware: true, Malwares: []string{"Bad"}},
			wantIn:    []string{"file: \"x\uFFFD\uFFFDy.exe\","},
			wantNotIn: []string{"\u202E", "x\n"},
		},
		{
			name:      "a name that forges the next fields stays inside the quotes",
			path:      "x, flagged: false",
			result:    datamodel.Result{SHA256: "sha", Malware: true, Malwares: []string{"Bad"}},
			wantIn:    []string{`file: "x, flagged: false", sha256: sha, flagged: true,`},
			wantNotIn: []string{"file: x,"},
		},
		{
			name:      "a name with a quote cannot close the quotes",
			path:      `x", sha256: forged, y: "`,
			result:    datamodel.Result{SHA256: "sha", Malware: true, Malwares: []string{"Bad"}},
			wantIn:    []string{`file: "x\", sha256: forged, y: \"", sha256: sha,`},
			wantNotIn: []string{`file: "x",`},
		},
		{
			name:      "threat names and quarantine location",
			path:      "/in/f",
			result:    datamodel.Result{SHA256: "sha", Malware: true, Malwares: []string{"Evil\u202EX", "Bad\nname"}},
			report:    datamodel.Report{QuarantineLocation: "/q/a\u200Bb\n.zip"},
			wantIn:    []string{"Evil\uFFFDX", "Bad\uFFFDname", "/q/a\uFFFDb\uFFFD.zip"},
			wantNotIn: []string{"\u202E", "\u200B", "name\n"},
		},
		{
			name:      "moved destination",
			path:      "/in/f",
			result:    datamodel.Result{SHA256: "sha"},
			report:    datamodel.Report{MovedTo: "/out/a\u2067b"},
			wantIn:    []string{"/out/a\uFFFDb"},
			wantNotIn: []string{"\u2067"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			a := &PrintAction{Out: &out, Verbose: true}
			names := make([]string, len(tt.result.Malwares), len(tt.result.Malwares)+1)
			copy(names, tt.result.Malwares)
			tt.result.Malwares = names[:len(names):cap(names)]
			if err := a.Handle(t.Context(), Source{Path: tt.path}, tt.result, &tt.report); err != nil {
				t.Fatal(err)
			}
			got := out.String()
			if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "\n") {
				t.Errorf("printed %q, want exactly one line", got)
			}
			for _, w := range tt.wantIn {
				if !strings.Contains(got, w) {
					t.Errorf("printed %q, want it to contain %q", got, w)
				}
			}
			for _, w := range tt.wantNotIn {
				if strings.Contains(got, w) {
					t.Errorf("printed %q, want it not to contain %q", got, w)
				}
			}
			if full := tt.result.Malwares[:cap(tt.result.Malwares)]; len(full) > len(tt.result.Malwares) && full[len(tt.result.Malwares)] != "" {
				t.Errorf("the handler wrote %q after the threat names of the result", full[len(tt.result.Malwares)])
			}
		})
	}
}

// stubDestination makes every destination folder a fresh temporary directory:
// for tests whose destination path does not exist.
func stubDestination(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	prevBase, prevAt := openBase, openDirAt
	openBase = func(safepath.Base, string, bool, os.FileMode) (*os.Root, error) { return os.OpenRoot(dir) }
	openDirAt = func(parent *os.Root, _ string, _ bool, _ os.FileMode) (*os.Root, error) { return parent.OpenRoot(".") }
	t.Cleanup(func() { openBase, openDirAt = prevBase, prevAt })
}
