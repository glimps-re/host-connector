//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	byteorder "encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/glimps-re/go-gdetect/pkg/gdetect"
	gdetectMock "github.com/glimps-re/go-gdetect/pkg/gdetect/mock"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

const offsetCoreMaxFileSize = 8 << 20

type offsetCoreRun struct {
	analyzed map[string]int
	sent     map[string]int
	result   datamodel.Result
	reported bool
}

// runOffsetCore deposits the content as sample.bin and runs the real pipeline
// with the real extraction plugin and the real 7-Zip. It tells which contents
// were analyzed (by SHA-256), which files the extractor was given, and the
// result of the deposited file.
func runOffsetCore(t *testing.T, content []byte) offsetCoreRun {
	t.Helper()
	plugin := realPlugin(t)
	in := t.TempDir()
	deposit := filepath.Join(in, "sample.bin")
	if err := os.WriteFile(deposit, content, 0o600); err != nil {
		t.Fatal(err)
	}
	run := offsetCoreRun{analyzed: map[string]int{}, sent: map[string]int{}}
	var mu sync.Mutex
	record := func(b []byte) string {
		sum := sha256.Sum256(b)
		h := hex.EncodeToString(sum[:])
		mu.Lock()
		run.analyzed[h]++
		mu.Unlock()
		return h
	}
	var uuidMu sync.Mutex
	results := map[string]string{}
	submitter := &gdetectMock.MockGDetectSubmitter{
		ExtractExpertViewURLMock: func(*gdetect.Result) (string, error) { return "", nil },
		GetResultBySHA256Mock: func(context.Context, string) (gdetect.Result, error) {
			return gdetect.Result{}, gdetect.HTTPError{Code: 404}
		},
		WaitForFileMock: func(_ context.Context, path string, _ gdetect.WaitForOptions) (gdetect.Result, error) {
			b, err := os.ReadFile(filepath.Clean(path))
			if err != nil {
				return gdetect.Result{}, err
			}
			return gdetect.Result{SHA256: record(b)}, nil
		},
		SubmitReaderMock: func(_ context.Context, r io.Reader, _ gdetect.SubmitOptions) (string, error) {
			h := sha256.New()
			if _, err := io.Copy(h, r); err != nil {
				return "", err
			}
			sum := hex.EncodeToString(h.Sum(nil))
			mu.Lock()
			run.analyzed[sum]++
			mu.Unlock()
			uuidMu.Lock()
			defer uuidMu.Unlock()
			id := "uuid-" + sum
			results[id] = sum
			return id, nil
		},
		GetResultByUUIDWithWaitMock: func(_ context.Context, id string, _ int) (gdetect.Result, error) {
			uuidMu.Lock()
			defer uuidMu.Unlock()
			return gdetect.Result{SHA256: results[id], Done: true}, nil
		},
	}
	prev := scanner.ExtractFile
	t.Cleanup(func() { scanner.ExtractFile = prev })
	scanner.ExtractFile = func(path, out string, l plugins.ExtractLimits) (plugins.Extraction, error) {
		mu.Lock()
		run.sent[filepath.Base(path)]++
		mu.Unlock()
		return plugin.ExtractFile(path, out, l)
	}
	c, err := scanner.NewConnector(scanner.Config{
		Roots:                    []string{in},
		WorkDir:                  t.TempDir(),
		Workers:                  2,
		ExtractWorkers:           1,
		Extract:                  true,
		ExtractMinThreshold:      1,
		MaxFileSize:              offsetCoreMaxFileSize,
		Unanalyzable:             scanner.Unanalyzable{ExtractError: scanner.PolicyError, Encrypted: scanner.PolicyError, TooBig: scanner.PolicyError},
		RecursiveExtractMaxDepth: 3,
		RecursiveExtractMaxSize:  offsetCoreMaxFileSize,
		RecursiveExtractMaxFiles: 100,
	}, nil, submitter)
	if err != nil {
		t.Fatal(err)
	}
	var got bool
	var rmu sync.Mutex
	c.RegisterOnFileScanned(func(file, _ string, r datamodel.Result) *datamodel.Result {
		rmu.Lock()
		defer rmu.Unlock()
		if file == deposit {
			run.result, got = r, true
		}
		return nil
	})
	if err = c.Start(); err != nil {
		t.Fatal(err)
	}
	if err = c.ScanFile(t.Context(), deposit); err != nil {
		t.Fatal(err)
	}
	c.Close(t.Context())
	rmu.Lock()
	defer rmu.Unlock()
	run.reported = got
	return run
}

func requireAnalyzedWhole(t *testing.T, run offsetCoreRun, content []byte) {
	t.Helper()
	if !run.reported {
		t.Fatal("the deposited file was never reported to the plugins")
	}
	sum := sha256.Sum256(content)
	if run.analyzed[hex.EncodeToString(sum[:])] != 1 {
		t.Errorf("analyzed = %v, want the whole file (%x) once", run.analyzed, sum[:6])
	}
	if len(run.analyzed) != 1 {
		t.Errorf("analyzed %d distinct contents, want only the whole file: nothing may be taken out of the middle of it", len(run.analyzed))
	}
	if run.result.Error != nil || len(run.result.ErrorSubfiles) != 0 {
		t.Errorf("result = %+v, want no error: the file is a plain file, not a damaged archive", run.result)
	}
}

// 7-Zip opens these files at an offset: the extractor is given them (an
// opaque file, or a DMG typed by its trailer) and refuses them, so the core
// analyzes them whole, as it did before 7-Zip started to find streams in them
// (the .snb files).
func TestCore_aFileWhoseArchiveStartsAfterOtherDataIsAnalyzedWhole(t *testing.T) {
	bz2, err := os.ReadFile(fixture(t, "sample.bz2"))
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string][]byte{
		"4 KiB of noise then bzip2": append(offsetNoise(offsetPrefixSize), bz2...),
		"4 KiB of noise then a zip": append(offsetNoise(offsetPrefixSize), offsetZipBytes(t)...),
		"4 KiB of noise then a DMG": append(offsetNoise(offsetPrefixSize), offsetDMGBytes(t)...),
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			run := runOffsetCore(t, content)
			if run.sent["sample.bin"] == 0 {
				t.Errorf("extractor was given %v, want sample.bin: the refusal is what sends it whole to the analysis", run.sent)
			}
			requireAnalyzedWhole(t, run, content)
		})
	}
}

func offsetPE() []byte {
	b := make([]byte, 0x100)
	copy(b, "MZ")
	byteorder.LittleEndian.PutUint32(b[0x3c:], 0x80)
	copy(b[0x80:], "PE\x00\x00")
	return b
}

// A PE that holds a whole DMG stays a PE: it is never given to the
// extractor, so 7-Zip cannot open the DMG inside it.
func TestCore_aPEHoldingAFullDMGStaysAPEAndIsNeverSentToTheExtractor(t *testing.T) {
	content := append(offsetPE(), offsetDMGBytes(t)...)
	run := runOffsetCore(t, content)
	if n := run.sent["sample.bin"]; n != 0 {
		t.Errorf("extractor was given sample.bin %d time(s), want never: a PE is not an archive", n)
	}
	requireAnalyzedWhole(t, run, content)
}

// A zip that starts the file and is followed by bytes is damaged: it must not
// be analyzed whole as a plain file.
func TestCore_aZipFollowedByBytesIsStillAnExtractError(t *testing.T) {
	content := append(offsetZipBytes(t), offsetNoise(22)...)
	run := runOffsetCore(t, content)
	sum := sha256.Sum256(content)
	if run.analyzed[hex.EncodeToString(sum[:])] != 0 {
		t.Errorf("analyzed = %v: a damaged zip was analyzed whole as a plain file", run.analyzed)
	}
	if run.reported && run.result.Error == nil && len(run.result.ErrorSubfiles) == 0 {
		t.Errorf("result = %+v, want the extraction error of the anomaly, or no report", run.result)
	}
}
