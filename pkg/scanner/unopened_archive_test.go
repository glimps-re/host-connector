package scanner

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

func refusedWrapped(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
	return plugins.Extraction{}, fmt.Errorf("7z: %w", plugins.ErrUnsupportedFormat)
}

func gzipBytes(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := io.WriteString(zw, "a payload that a gzip stream holds"); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type unopenedKind struct {
	name    string
	file    string
	content func(t *testing.T) []byte
	noType  bool
}

func unopenedKinds() []unopenedKind {
	return []unopenedKind{
		{name: "zip", file: "a.zip", content: realZip},
		{name: "gzip", file: "a.gz", content: gzipBytes},
		{name: "dmg", file: "a.dmg", content: func(t *testing.T) []byte { return realDMG(t) }},
		{name: "type that cannot be read", file: "a.zip", content: realZip, noType: true},
	}
}

func failTypeRead(t *testing.T) {
	t.Helper()
	prev := readProbe
	readProbe = func(io.ReaderAt, []byte) (int, error) { return 0, errors.New("injected read error") }
	t.Cleanup(func() { readProbe = prev })
}

// scanSized deposits content under name with a MaxFileSize of limit, and returns
// once its processing ended.
func scanSized(t *testing.T, name string, content []byte, limit int64, policy Unanalyzable, extract plugins.ExtractFile) (run *anomalyRun, deposited string) {
	t.Helper()
	noOpenInputs(t)
	run = &anomalyRun{done: &outcomes{}}
	run.extractorFixture = newExtractorFixture(t, func(src, out string, l plugins.ExtractLimits) (plugins.Extraction, error) {
		run.attempts.Add(1)
		return extract(src, out, l)
	}, func(c *Config) {
		c.Unanalyzable = policy
		c.MaxFileSize = limit
		c.OnFileDone = run.done.add
	})
	run.conn.RegisterOnReport(func(r *datamodel.Report) {
		run.mu.Lock()
		run.reports = append(run.reports, r)
		run.mu.Unlock()
	})
	deposited = filepath.Join(run.src, name)
	if err := os.WriteFile(deposited, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run.conn.ScanFile(t.Context(), deposited); err != nil {
		t.Fatalf("ScanFile() error = %v", err)
	}
	t.Cleanup(func() { run.conn.Close(context.WithoutCancel(t.Context())) })
	waitUntil(t, "the processing to end", func() bool { return len(run.done.get()) == 1 })
	return run, deposited
}

func assertAnalyzedWhole(t *testing.T, run *anomalyRun, name string) {
	t.Helper()
	if got := run.submitted.Load(); got != 1 {
		t.Errorf("submissions = %d, want the file once, whole", got)
	}
	if got := run.attempts.Load(); got != 1 {
		t.Errorf("extraction attempts = %d, want 1: a refusal is not retried", got)
	}
	if _, err := os.Stat(filepath.Join(run.dst, name)); err != nil {
		t.Errorf("the file is not in OUTPUT: %v", err)
	}
	reports := run.reportList()
	if len(reports) != 1 {
		t.Fatalf("reports = %+v, want one", reports)
	}
	if r := reports[0]; r.Error != "" || r.NotAnalyzedReason != "" || len(r.ErrorExtractedFiles) != 0 || len(r.NotAnalyzedExtractedFiles) != 0 {
		t.Errorf("report = %+v, want an ordinary one: nothing is marked", r)
	}
	if out := run.done.get(); out[0].Kind != OutcomeFinal {
		t.Errorf("outcome = %v, want OutcomeFinal", out[0].Kind)
	}
}

func TestUnopenedArchive_underTheLimitIsAnalyzedWhole(t *testing.T) {
	for _, k := range unopenedKinds() {
		for _, delta := range []int64{0, 1000} {
			t.Run(fmt.Sprintf("%s/limit+%d", k.name, delta), func(t *testing.T) {
				if k.noType {
					failTypeRead(t)
				}
				content := k.content(t)
				run, _ := scanSized(t, k.file, content, int64(len(content))+delta, Unanalyzable{}, refusedWrapped)
				assertAnalyzedWhole(t, run, k.file)
			})
		}
	}
}

func TestUnopenedArchive_aboveTheLimitIsAnExtractErrorWhateverThePolicy(t *testing.T) {
	policies := []struct {
		name   string
		policy Unanalyzable
		check  func(t *testing.T, r *datamodel.Report)
	}{
		{"default", Unanalyzable{}, func(t *testing.T, r *datamodel.Report) {
			if r.Error != errExtractAnomaly.Error() {
				t.Errorf("report error = %q, want %q", r.Error, errExtractAnomaly.Error())
			}
		}},
		{"error", Unanalyzable{ExtractError: PolicyError}, func(t *testing.T, r *datamodel.Report) {
			if r.Error != errExtractAnomaly.Error() {
				t.Errorf("report error = %q, want %q", r.Error, errExtractAnomaly.Error())
			}
		}},
		{"as_file, encrypted error", Unanalyzable{ExtractError: PolicyAsFile}, func(t *testing.T, r *datamodel.Report) {
			if r.Error != errEncryptedOrDamaged.Error() {
				t.Errorf("report error = %q, want %q", r.Error, errEncryptedOrDamaged.Error())
			}
		}},
		{"as_file, encrypted pass", Unanalyzable{Encrypted: PolicyPass, ExtractError: PolicyAsFile}, func(t *testing.T, r *datamodel.Report) {
			if r.NotAnalyzedReason != datamodel.NotAnalyzedEncrypted {
				t.Errorf("report = %+v, want the file marked encrypted", r)
			}
		}},
	}
	for _, k := range unopenedKinds() {
		for _, p := range policies {
			t.Run(k.name+"/"+p.name, func(t *testing.T) {
				if k.noType {
					failTypeRead(t)
				}
				content := k.content(t)
				run, deposited := scanSized(t, k.file, content, int64(len(content))-1, p.policy, refusedWrapped)
				reports := run.reportList()
				if len(reports) != 1 {
					t.Fatalf("reports = %+v, want one", reports)
				}
				p.check(t, reports[0])
				if got := run.attempts.Load(); got != 1 {
					t.Errorf("extraction attempts = %d, want 1", got)
				}
				if p.policy.Encrypted == PolicyPass && p.policy.ExtractError == PolicyAsFile {
					return
				}
				if got := run.submitted.Load(); got != 0 {
					t.Errorf("submissions = %d, want none: the file is damaged, not a plain file", got)
				}
				run.assertLeftInPlace(t, deposited)
			})
		}
	}
}

// The boundary is the one of too_big: size > MaxFileSize.
func TestUnopenedArchive_theBoundaryIsExactlyMaxFileSize(t *testing.T) {
	content := realZip(t)
	size := int64(len(content))
	for _, tt := range []struct {
		limit     int64
		wantWhole bool
	}{{size + 1, true}, {size, true}, {size - 1, false}, {1, false}} {
		t.Run(fmt.Sprintf("size %d, limit %d", size, tt.limit), func(t *testing.T) {
			run, _ := scanSized(t, "a.zip", content, tt.limit, Unanalyzable{}, refusedWrapped)
			if got := run.submitted.Load() == 1; got != tt.wantWhole {
				t.Errorf("analyzed whole = %v, want %v", got, tt.wantWhole)
			}
		})
	}
}

func TestUnopenedArchive_aDocumentFollowsTheSameRule(t *testing.T) {
	doc := docxBytes(t)
	size := int64(len(doc))
	check := func(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
		return plugins.Extraction{}, plugins.ErrUnsupportedFormat
	}
	scan := func(t *testing.T, limit int64, policy Unanalyzable) *familyRun {
		t.Helper()
		run, _ := scanDocumentExtraction(t, policy, func() (plugins.Extraction, error) { return check("", "", plugins.ExtractLimits{}) },
			func(c *Connector) { c.config.MaxFileSize = limit })
		return run
	}
	for _, delta := range []int64{0, 5} {
		t.Run(fmt.Sprintf("under the limit+%d: whole, not marked", delta), func(t *testing.T) {
			run := scan(t, size+delta, Unanalyzable{})
			if run.submitted.Load() != 1 || run.checks.Load() != 1 || run.extractions.Load() != 0 {
				t.Errorf("submissions %d, checks %d, extractions %d, want 1, 1, 0", run.submitted.Load(), run.checks.Load(), run.extractions.Load())
			}
			if _, err := os.Stat(filepath.Join(run.dst, "report.docx")); err != nil {
				t.Errorf("the document is not in OUTPUT: %v", err)
			}
			if reports := run.reportList(); len(reports) != 1 || reports[0].Error != "" || reports[0].NotAnalyzedReason != "" {
				t.Errorf("reports = %+v, want an ordinary one", reports)
			}
		})
	}
	t.Run("above the limit: extract_error, default", func(t *testing.T) {
		run := scan(t, size-1, Unanalyzable{})
		if run.submitted.Load() != 0 {
			t.Errorf("submissions = %d, want none", run.submitted.Load())
		}
		if reports := run.reportList(); len(reports) != 1 || reports[0].Error != errExtractAnomaly.Error() {
			t.Errorf("reports = %+v, want the extract_error failure", reports)
		}
	})
	t.Run("above the limit: as_file with encrypted pass", func(t *testing.T) {
		run := scan(t, size-1, Unanalyzable{Encrypted: PolicyPass, ExtractError: PolicyAsFile})
		if reports := run.reportList(); len(reports) != 1 || reports[0].NotAnalyzedReason != datamodel.NotAnalyzedEncrypted {
			t.Errorf("reports = %+v, want the document marked encrypted", reports)
		}
	})
}

func TestUnopenedArchive_aMemberFollowsTheSameRuleAtItsOwnSize(t *testing.T) {
	outer := realZip(t)
	inner := append(realZip(t), make([]byte, 100)...)
	nested := func(t *testing.T, limit int64, policy Unanalyzable) *anomalyRun {
		t.Helper()
		var calls atomic.Int32
		run, _ := scanSized(t, "a.zip", outer, limit, policy, func(_, outputDir string, _ plugins.ExtractLimits) (plugins.Extraction, error) {
			if calls.Add(1) > 1 {
				return plugins.Extraction{}, plugins.ErrUnsupportedFormat
			}
			p := filepath.Join(outputDir, "inner.zip")
			if err := os.WriteFile(p, inner, 0o600); err != nil {
				return plugins.Extraction{}, err
			}
			return plugins.Extraction{Size: uint64(len(inner)), Files: []string{p}}, nil
		})
		return run
	}
	t.Run("member at the limit: submitted whole", func(t *testing.T) {
		run := nested(t, int64(len(inner)), Unanalyzable{})
		if run.submitted.Load() != 1 {
			t.Errorf("submissions = %d, want the member once, whole", run.submitted.Load())
		}
		reports := run.reportList()
		if len(reports) != 1 || len(reports[0].ErrorExtractedFiles) != 0 || len(reports[0].NotAnalyzedExtractedFiles) != 0 {
			t.Errorf("reports = %+v, want the member neither in error nor marked", reports)
		}
	})
	t.Run("member over the limit: in error, default", func(t *testing.T) {
		run := nested(t, int64(len(inner))-1, Unanalyzable{})
		reports := run.reportList()
		if len(reports) != 1 || reports[0].ErrorExtractedFiles["inner.zip"] == "" {
			t.Fatalf("reports = %+v, want inner.zip in error", reports)
		}
		if run.submitted.Load() != 0 {
			t.Errorf("submissions = %d, want none", run.submitted.Load())
		}
	})
	t.Run("member over the limit: as_file with encrypted pass", func(t *testing.T) {
		run := nested(t, int64(len(inner))-1, Unanalyzable{Encrypted: PolicyPass, ExtractError: PolicyAsFile})
		reports := run.reportList()
		if len(reports) != 1 || len(reports[0].NotAnalyzedExtractedFiles) != 1 || reports[0].NotAnalyzedExtractedFiles[0].Reason != datamodel.NotAnalyzedEncrypted {
			t.Fatalf("reports = %+v, want inner.zip marked encrypted", reports)
		}
	})
}

// What an extractor opened and then found wrong, or could not open for lack of a
// password, is not what it could not open.
func TestUnopenedArchive_anomaliesAndEncryptionAreUnchangedUnderTheLimit(t *testing.T) {
	content := realZip(t)
	limit := int64(len(content))
	tests := []struct {
		name         string
		policy       Unanalyzable
		extract      plugins.ExtractFile
		check        func(t *testing.T, r *datamodel.Report)
		noSubmission bool
	}{
		{"trailing data", Unanalyzable{}, anomalyBy(errors.New("data after the end of the payload")), func(t *testing.T, r *datamodel.Report) {
			if r.Error != errExtractAnomaly.Error() {
				t.Errorf("report error = %q, want %q", r.Error, errExtractAnomaly.Error())
			}
		}, true},
		{"the tail of a disk image", Unanalyzable{}, func(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
			return plugins.Extraction{}, fmt.Errorf("7z: %w: %w: the tail of an image", plugins.ErrArchiveAnomaly, plugins.ErrEncryptionPossible)
		}, func(t *testing.T, r *datamodel.Report) {
			if r.Error == "" {
				t.Error("want a failure")
			}
		}, true},
		{"CRC failure, as_file with encrypted pass", Unanalyzable{Encrypted: PolicyPass, ExtractError: PolicyAsFile}, func(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
			return plugins.Extraction{}, fmt.Errorf("7z: %w: %w", plugins.ErrArchiveAnomaly, plugins.ErrEncryptionPossible)
		}, func(t *testing.T, r *datamodel.Report) {
			if r.NotAnalyzedReason != datamodel.NotAnalyzedEncrypted {
				t.Errorf("report = %+v, want the archive marked encrypted", r)
			}
		}, false},
		{"encrypted, pass", Unanalyzable{Encrypted: PolicyPass}, func(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
			return plugins.Extraction{}, fmt.Errorf("7z: %w", plugins.ErrEncrypted)
		}, func(t *testing.T, r *datamodel.Report) {
			if r.NotAnalyzedReason != datamodel.NotAnalyzedEncrypted {
				t.Errorf("report = %+v, want the archive marked encrypted", r)
			}
		}, false},
		{"encrypted, default", Unanalyzable{}, func(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
			return plugins.Extraction{}, fmt.Errorf("7z: %w", plugins.ErrEncrypted)
		}, func(t *testing.T, r *datamodel.Report) {
			if r.Error == "" {
				t.Errorf("report = %+v, want a failure", r)
			}
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run, _ := scanSized(t, "a.zip", content, limit, tt.policy, tt.extract)
			reports := run.reportList()
			if len(reports) != 1 {
				t.Fatalf("reports = %+v, want one", reports)
			}
			tt.check(t, reports[0])
			if got := run.attempts.Load(); got != 1 {
				t.Errorf("extraction attempts = %d, want 1", got)
			}
			if tt.noSubmission && run.submitted.Load() != 0 {
				t.Errorf("submissions = %d, want none: the archive is not a plain file", run.submitted.Load())
			}
		})
	}
}

// A file that is not typed as an archive stays a plain file at any size.
func TestUnopenedArchive_aFileNotTypedAsAnArchiveIsUnchanged(t *testing.T) {
	content := append([]byte{0x00, 0x01, 0x02}, make([]byte, 200)...)
	run, _ := scanSized(t, "notes.bin", content, int64(len(content)), Unanalyzable{}, refusedWrapped)
	assertAnalyzedWhole(t, run, "notes.bin")
}
