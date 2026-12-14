//go:build linux

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/glimps-re/go-gdetect/pkg/gdetect"
	gdetectMock "github.com/glimps-re/go-gdetect/pkg/gdetect/mock"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
	"github.com/glimps-re/host-connector/pkg/scanner"
)

type tarMember struct {
	name, data, link string
}

func tarBytes(t *testing.T, members ...tarMember) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, m := range members {
		h := &tar.Header{Name: m.name, Mode: 0o644, Typeflag: tar.TypeReg, Size: int64(len(m.data))}
		if m.link != "" {
			h = &tar.Header{Name: m.name, Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: m.link}
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if m.link == "" {
			if _, err := tw.Write([]byte(m.data)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// pipelineOutcome is what the pipeline leaves of an archive, whatever the
// extractor.
type pipelineOutcome struct {
	submitted []string
	err       string
	reason    datamodel.NotAnalyzedReason
	skipped   []string
	links     []string
}

func (o pipelineOutcome) String() string {
	return fmt.Sprintf("submitted=%q err=%q reason=%q skipped=%q links=%q", o.submitted, o.err, o.reason, o.skipped, o.links)
}

// scanWith runs the whole pipeline on the tar with extract as the extractor
// and the policy of the files too big.
func scanWith(t *testing.T, extract plugins.ExtractFile, archive []byte, maxFiles int, maxSize int64, policy string) pipelineOutcome {
	t.Helper()
	in := t.TempDir()
	deposit := filepath.Join(in, "scenario.tar")
	if err := os.WriteFile(deposit, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var submitted []string
	read := func(r io.Reader) (gdetect.Result, error) {
		const limit = 1 << 20
		var buf bytes.Buffer
		_, err := io.Copy(&buf, io.LimitReader(r, limit+1))
		if err == nil && buf.Len() > limit {
			err = fmt.Errorf("a submission is over %d bytes", limit)
		}
		b := buf.Bytes()
		mu.Lock()
		submitted = append(submitted, string(b))
		mu.Unlock()
		sum := sha256.Sum256(b)
		return gdetect.Result{SHA256: hex.EncodeToString(sum[:])}, err
	}
	submitter := &gdetectMock.MockGDetectSubmitter{
		ExtractExpertViewURLMock: func(*gdetect.Result) (string, error) { return "", nil },
		WaitForFileMock: func(_ context.Context, path string, _ gdetect.WaitForOptions) (gdetect.Result, error) {
			f, err := os.Open(filepath.Clean(path))
			if err != nil {
				return gdetect.Result{}, err
			}
			defer func() { _ = f.Close() }()
			return read(f)
		},
		WaitForReaderMock: func(_ context.Context, r io.Reader, _ gdetect.WaitForOptions) (gdetect.Result, error) {
			return read(r)
		},
	}
	prev := scanner.ExtractFile
	t.Cleanup(func() { scanner.ExtractFile = prev })
	scanner.ExtractFile = extract
	c, err := scanner.NewConnector(scanner.Config{
		Roots: []string{in}, WorkDir: t.TempDir(), Workers: 2, ExtractWorkers: 1, Extract: true, ExtractMinThreshold: 1,
		MaxFileSize: 1 << 20, RecursiveExtractMaxDepth: 3, RecursiveExtractMaxSize: maxSize, RecursiveExtractMaxFiles: maxFiles,
		Unanalyzable: scanner.Unanalyzable{TooBig: policy},
	}, nil, submitter)
	if err != nil {
		t.Fatal(err)
	}
	var result *datamodel.Result
	var reportErrors []string
	c.RegisterOnReport(func(r *datamodel.Report) {
		mu.Lock()
		defer mu.Unlock()
		if r.Error != "" {
			reportErrors = append(reportErrors, r.Error)
		}
	})
	c.RegisterOnFileScanned(func(file, _ string, r datamodel.Result) *datamodel.Result {
		if file == deposit {
			mu.Lock()
			result = &r
			mu.Unlock()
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
	mu.Lock()
	defer mu.Unlock()
	out := pipelineOutcome{submitted: slices.Sorted(slices.Values(submitted)), err: strings.Join(slices.Sorted(slices.Values(reportErrors)), "|")}
	if result == nil {
		return out
	}
	out.reason = result.NotAnalyzedReason
	if result.Error != nil {
		out.err += " " + result.Error.Error()
	}
	for _, s := range result.NotAnalyzedSubfiles {
		if s.Reason == datamodel.NotAnalyzedSymlink {
			out.links = append(out.links, s.FileName)
			continue
		}
		out.skipped = append(out.skipped, string(s.Reason))
	}
	slices.Sort(out.links)
	return out
}

// The same tar goes through the real 7-Zip plugin and through the built-in
// extractor: the core judges what each left, with one logic (EXTRACT-SAME).
func TestCore_realSevenZipAndTheBuiltInExtractorEndTheSame(t *testing.T) {
	plugin := realPlugin(t)
	builtIn := scanner.ExtractFile
	ok := tarMember{name: "ok.bin", data: "an ordinary member"}
	damaged := "an extracted file cannot be analyzed: the archive is damaged or inconsistent and could not be extracted"
	tests := map[string]struct {
		archive  []byte
		maxFiles int
		maxSize  int64
		// budget compares the reasons of the skipped members only: after an
		// abandon the built-in extractor analyzes nothing.
		budget bool
		// differ judges the two outcomes instead of comparing them, for a
		// difference that comes from what the extractor itself can do.
		differ func(t *testing.T, viaPlugin, viaBuiltIn pipelineOutcome)
	}{
		"a link inside the archive": {
			archive: tarBytes(t, ok, tarMember{name: "inner", link: "ok.bin"}), maxFiles: 100, maxSize: 1 << 20,
		},
		// xtractr refuses a link to the host once a member was written; 7-Zip
		// extracts it and the core lists it. The host is read by neither.
		"a link to a file of the host": {
			archive: tarBytes(t, ok, tarMember{name: "leak", link: "/etc/passwd"}), maxFiles: 100, maxSize: 1 << 20,
			differ: func(t *testing.T, viaPlugin, viaBuiltIn pipelineOutcome) {
				if !slices.Equal(viaPlugin.links, []string{"leak"}) || viaPlugin.err != "" {
					t.Errorf("real 7-Zip: %s, want the link listed and no error", viaPlugin)
				}
				if viaBuiltIn.err != damaged || len(viaBuiltIn.links) != 0 {
					t.Errorf("built-in: %s, want a damaged archive", viaBuiltIn)
				}
				for _, o := range []pipelineOutcome{viaPlugin, viaBuiltIn} {
					if slices.ContainsFunc(o.submitted, func(c string) bool { return strings.Contains(c, "root:") }) {
						t.Errorf("a file of the host was submitted: %s", o)
					}
				}
			},
		},
		"over the budget in files": {
			archive:  tarBytes(t, ok, tarMember{name: "b.bin", data: "second"}, tarMember{name: "c.bin", data: "third"}),
			maxFiles: 2, maxSize: 1 << 20, budget: true,
		},
		"over the budget in bytes": {
			archive:  tarBytes(t, ok, tarMember{name: "b.bin", data: strings.Repeat("b", 5000)}),
			maxFiles: 100, maxSize: 4000, budget: true,
		},
		// 7-Zip renames the second member and both are analyzed: nothing is
		// missing, so the plugin sees no anomaly where the core, given xtractr's
		// list, does.
		"twin members": {
			archive: tarBytes(t, tarMember{name: "a.bin", data: "one"}, tarMember{name: "a.bin", data: "two"}), maxFiles: 100, maxSize: 1 << 20,
			differ: func(t *testing.T, viaPlugin, viaBuiltIn pipelineOutcome) {
				if !slices.Equal(viaPlugin.submitted, []string{"one", "two"}) || viaPlugin.err != "" {
					t.Errorf("real 7-Zip: %s, want both twins analyzed", viaPlugin)
				}
				if viaBuiltIn.err != damaged {
					t.Errorf("built-in: %s, want a damaged archive", viaBuiltIn)
				}
			},
		},
	}
	for name, tt := range tests {
		for _, policy := range []string{scanner.PolicyError, scanner.PolicyPass, scanner.PolicyMitigate} {
			t.Run(name+"/too_big="+policy, func(t *testing.T) {
				viaPlugin := scanWith(t, plugin.ExtractFile, tt.archive, tt.maxFiles, tt.maxSize, policy)
				viaBuiltIn := scanWith(t, builtIn, tt.archive, tt.maxFiles, tt.maxSize, policy)
				if tt.differ != nil {
					tt.differ(t, viaPlugin, viaBuiltIn)
					return
				}
				if tt.budget {
					viaPlugin.submitted, viaBuiltIn.submitted = nil, nil
					// The detail of the limits differs: totals for 7-Zip, budget left for the built-in extractor.
					viaPlugin.err, _, _ = strings.Cut(viaPlugin.err, " (")
					viaBuiltIn.err, _, _ = strings.Cut(viaBuiltIn.err, " (")
				}
				if viaPlugin.String() != viaBuiltIn.String() {
					t.Errorf("real 7-Zip: %s\nbuilt-in:    %s", viaPlugin, viaBuiltIn)
				}
				switch {
				case tt.budget && policy == scanner.PolicyError && viaPlugin.err == "":
					t.Errorf("real 7-Zip: %s, want the archive failed: members were left out by the limits", viaPlugin)
				case tt.budget && policy == scanner.PolicyPass && (viaPlugin.err != "" || !slices.Equal(viaPlugin.skipped, []string{"extract-limit"})):
					t.Errorf("real 7-Zip: %s, want the skipped members listed and no error", viaPlugin)
				}
			})
		}
	}
}
