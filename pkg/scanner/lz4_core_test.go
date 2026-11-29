package scanner

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/glimps-re/connector-integration/sdk/events"
	"github.com/glimps-re/go-gdetect/pkg/gdetect"
	"github.com/pierrec/lz4/v4"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

var lz4Magic = []byte{0x04, 0x22, 0x4D, 0x18}

// incompressible returns n pseudo-random bytes, so that LZ4 stores them as they are.
func incompressible(t *testing.T, n int) []byte {
	t.Helper()
	out := make([]byte, n)
	if _, err := rand.Read(out); err != nil {
		t.Fatal(err)
	}
	return out
}

func lz4Bytes(t *testing.T, content []byte, options ...lz4.Option) []byte {
	t.Helper()
	var out bytes.Buffer
	w := lz4.NewWriter(&out)
	if err := w.Apply(options...); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// lz4OfSize returns a valid LZ4 file of exactly size bytes and the content it holds.
func lz4OfSize(t *testing.T, size int) (file, content []byte) {
	t.Helper()
	overhead := len(lz4Bytes(t, incompressible(t, 1000))) - 1000
	content = incompressible(t, size-overhead)
	file = lz4Bytes(t, content)
	if len(file) != size {
		t.Fatalf("built an LZ4 file of %d bytes, want %d", len(file), size)
	}
	return file, content
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hasLZ4Head(path string) bool {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	var head [4]byte
	n, _ := f.ReadAt(head[:], 0)
	return n == len(head) && bytes.Equal(head[:], lz4Magic)
}

// noLZ4 wraps next so that the test fails if it receives a file with the LZ4
// magic: the core extracts an LZ4 itself, neither a plugin nor xtractr sees it.
func noLZ4(t *testing.T, calls *atomic.Int32, next plugins.ExtractFile) plugins.ExtractFile {
	t.Helper()
	return func(source, outputDir string, limits plugins.ExtractLimits) (plugins.Extraction, error) {
		calls.Add(1)
		if hasLZ4Head(source) {
			t.Errorf("ExtractFile received an LZ4 file (%s)", filepath.Base(source))
		}
		return next(source, outputDir, limits)
	}
}

// pluginRefusing stands for a configured plugin that opens nothing.
func pluginRefusing(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
	return plugins.Extraction{}, plugins.ErrUnsupportedFormat
}

// pluginDown stands for a plugin whose extractor cannot start.
func pluginDown(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
	return plugins.Extraction{}, fmt.Errorf("7zzs: %w", plugins.ErrExtractorUnavailable)
}

// extractorModes runs a test with a configured plugin, then with the builtin xtractr.
func extractorModes(t *testing.T, plugin plugins.ExtractFile, run func(t *testing.T, wrap func(*atomic.Int32) plugins.ExtractFile)) {
	t.Helper()
	t.Run("with plugin", func(t *testing.T) {
		run(t, func(calls *atomic.Int32) plugins.ExtractFile { return noLZ4(t, calls, plugin) })
	})
	t.Run("without plugin", func(t *testing.T) {
		builtin := ExtractFile
		run(t, func(calls *atomic.Int32) plugins.ExtractFile { return noLZ4(t, calls, builtin) })
	})
}

// submissions records the SHA-256 of every content sent for analysis.
type submissions struct {
	mu   sync.Mutex
	shas []string
}

func (s *submissions) add(sha string) {
	s.mu.Lock()
	s.shas = append(s.shas, sha)
	s.mu.Unlock()
}

func (s *submissions) get() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.shas)
}

// extractorEventLog counts the console events of the extractor state only.
type extractorEventLog struct {
	events.NoopEventHandler
	raised, resolved atomic.Int32
}

func (l *extractorEventLog) NotifyError(_ context.Context, kind events.ErrorEventType, _ error) error {
	if kind == extractorEvent {
		l.raised.Add(1)
	}
	return nil
}

func (l *extractorEventLog) NotifyResolution(_ context.Context, _ string, kinds ...events.ErrorEventType) error {
	if slices.Contains(kinds, extractorEvent) {
		l.resolved.Add(1)
	}
	return nil
}

func watchExtractorEvents(t *testing.T) *extractorEventLog {
	t.Helper()
	log := &extractorEventLog{}
	prev := EventHandler
	EventHandler = log
	t.Cleanup(func() { EventHandler = prev })
	return log
}

// lz4Run is a connector that moves clean files from in to out and records what it submits.
type lz4Run struct {
	*extractorFixture
	sent    *submissions
	done    *outcomes
	events  *extractorEventLog
	mu      sync.Mutex
	reports []*datamodel.Report
}

func (r *lz4Run) reportList() []*datamodel.Report {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.reports)
}

func recordSubmissions(c *Connector, sent *submissions) {
	submitter := archiveCleanSubmitter()
	file := submitter.WaitForFileMock
	submitter.WaitForFileMock = func(ctx context.Context, path string, opts gdetect.WaitForOptions) (gdetect.Result, error) {
		sha, err := getFileSHA256(path)
		if err != nil {
			return gdetect.Result{}, err
		}
		sent.add(sha)
		return file(ctx, path, opts)
	}
	reader := submitter.WaitForReaderMock
	submitter.WaitForReaderMock = func(ctx context.Context, r io.Reader, opts gdetect.WaitForOptions) (gdetect.Result, error) {
		h := sha256.New()
		res, err := reader(ctx, io.TeeReader(r, h), opts)
		sent.add(hex.EncodeToString(h.Sum(nil)))
		return res, err
	}
	c.submitter = submitter
}

// scanDeposit deposits content as name in INPUT, scans it and waits for the end of its processing.
func scanDeposit(t *testing.T, name string, content []byte, extract plugins.ExtractFile, opts ...func(*Config)) (*lz4Run, string) {
	t.Helper()
	noOpenInputs(t)
	r := &lz4Run{sent: &submissions{}, done: &outcomes{}}
	r.extractorFixture = newExtractorFixture(t, extract, append([]func(*Config){func(c *Config) { c.OnFileDone = r.done.add }}, opts...)...)
	recordSubmissions(r.conn, r.sent)
	r.events = watchExtractorEvents(t)
	r.conn.RegisterOnReport(func(rep *datamodel.Report) {
		r.mu.Lock()
		r.reports = append(r.reports, rep)
		r.mu.Unlock()
	})
	root, err := os.OpenRoot(r.src)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err = root.WriteFile(name, content, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(r.src, name)
	if err := r.conn.ScanFile(t.Context(), path); err != nil {
		t.Fatalf("ScanFile() error = %v", err)
	}
	r.conn.Close(context.WithoutCancel(t.Context()))
	return r, path
}

func TestLZ4Core_isExtractedWithoutReachingExtractFile(t *testing.T) {
	file, content := lz4OfSize(t, 20000)
	extractorModes(t, pluginRefusing, func(t *testing.T, wrap func(*atomic.Int32) plugins.ExtractFile) {
		var calls atomic.Int32
		r, _ := scanDeposit(t, "sample.lz4", file, wrap(&calls))
		if got := r.sent.get(); len(got) != 1 || got[0] != sha256Hex(content) {
			t.Fatalf("submitted %v, want the one member %s", got, sha256Hex(content))
		}
		if out := r.done.get(); len(out) != 1 || out[0].Kind != OutcomeFinal {
			t.Errorf("outcomes = %+v, want one OutcomeFinal", out)
		}
	})
}

func TestLZ4Core_pluginDownDoesNotStopAnLZ4(t *testing.T) {
	content := bytes.Repeat([]byte("plain text member\n"), 500)
	file := lz4Bytes(t, content)
	var calls atomic.Int32
	r, _ := scanDeposit(t, "sample.lz4", file, noLZ4(t, &calls, pluginDown))
	if got := r.sent.get(); len(got) != 1 || got[0] != sha256Hex(content) {
		t.Fatalf("submitted %v, want the one member %s", got, sha256Hex(content))
	}
	if n := r.events.raised.Load(); n != 0 {
		t.Errorf("%d extractor error event(s): an LZ4 does not need the plugin", n)
	}
}

func TestLZ4Core_nestedLZ4InsideLZ4(t *testing.T) {
	file, content := lz4OfSize(t, 3000)
	outer := lz4Bytes(t, file)
	extractorModes(t, pluginRefusing, func(t *testing.T, wrap func(*atomic.Int32) plugins.ExtractFile) {
		var calls atomic.Int32
		r, _ := scanDeposit(t, "outer.lz4", outer, wrap(&calls), func(c *Config) { c.RecursiveExtractMaxDepth = 3 })
		if got := r.sent.get(); len(got) != 1 || got[0] != sha256Hex(content) {
			t.Fatalf("submitted %v, want only the innermost content %s", got, sha256Hex(content))
		}
	})
}

// A member of an archive is typed by its content: a small LZ4 inside a zip is
// extracted by the core whatever its size, the archive by the extractor.
func TestLZ4Core_nestedLZ4InsideAnotherArchive(t *testing.T) {
	small, content := lz4OfSize(t, 500)
	zipPath, _ := createArchiveWithRawFiles(t, map[string][]byte{"inner.lz4": small, "note.txt": []byte("plain member")})
	zipBytes, err := os.ReadFile(filepath.Clean(zipPath))
	if err != nil {
		t.Fatal(err)
	}
	zipper := func(source, outputDir string, _ plugins.ExtractLimits) (plugins.Extraction, error) {
		if !bytes.HasPrefix(headOf(source), []byte("PK")) {
			return plugins.Extraction{}, plugins.ErrUnsupportedFormat
		}
		var files []string
		for name, data := range map[string][]byte{"inner.lz4": small, "note.txt": []byte("plain member")} {
			p := filepath.Join(outputDir, name)
			if err := os.WriteFile(p, data, 0o600); err != nil {
				return plugins.Extraction{}, err
			}
			files = append(files, p)
		}
		return plugins.Extraction{Size: uint64(len(small)) + 12, Files: files}, nil
	}
	for _, mode := range []struct {
		name   string
		plugin plugins.ExtractFile
	}{
		{"with plugin", zipper},
		{"without plugin", ExtractFile},
	} {
		t.Run(mode.name, func(t *testing.T) {
			var calls atomic.Int32
			r, _ := scanDeposit(t, "outer.zip", zipBytes, noLZ4(t, &calls, mode.plugin), func(c *Config) { c.RecursiveExtractMaxDepth = 3 })
			got := r.sent.get()
			if !slices.Contains(got, sha256Hex(content)) {
				t.Errorf("submitted %v, want the content of the LZ4 member %s", got, sha256Hex(content))
			}
			if slices.Contains(got, sha256Hex(small)) {
				t.Errorf("the LZ4 member itself was submitted: it must be extracted")
			}
		})
	}
}

func TestLZ4Core_successSaysNothingOfThePluginState(t *testing.T) {
	file := lz4Bytes(t, bytes.Repeat([]byte("plain text member\n"), 500))
	t.Run("an LZ4 does not resolve a down extractor", func(t *testing.T) {
		var calls atomic.Int32
		noOpenInputs(t)
		sent := &submissions{}
		f := newExtractorFixture(t, noLZ4(t, &calls, pluginDown))
		recordSubmissions(f.conn, sent)
		events := watchExtractorEvents(t)
		f.conn.extractorDown.Store(true)
		path := filepath.Join(f.src, "sample.lz4")
		if err := os.WriteFile(path, file, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := f.conn.ScanFile(t.Context(), path); err != nil {
			t.Fatal(err)
		}
		f.conn.Close(context.WithoutCancel(t.Context()))
		if len(sent.get()) != 1 {
			t.Fatalf("submitted %v, want the member once", sent.get())
		}
		if n := events.resolved.Load(); n != 0 {
			t.Errorf("%d extractor resolution event(s): a successful LZ4 says nothing of the extractor", n)
		}
		if !f.conn.extractorDown.Load() {
			t.Error("the extractor was marked available by an LZ4")
		}
	})
	t.Run("control: an archive the extractor opens does resolve it", func(t *testing.T) {
		noOpenInputs(t)
		f := newExtractorFixture(t, func(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
			return plugins.Extraction{}, nil
		})
		events := watchExtractorEvents(t)
		f.conn.extractorDown.Store(true)
		archive := f.deposit(t, "a.zip")
		if err := f.conn.ScanFile(t.Context(), archive); err != nil {
			t.Fatal(err)
		}
		f.conn.Close(context.WithoutCancel(t.Context()))
		if n := events.resolved.Load(); n != 1 {
			t.Errorf("%d extractor resolution event(s), want 1", n)
		}
	})
}

func TestLZ4Core_anomalyIsAnExtractErrorWithoutEncryption(t *testing.T) {
	file, _ := lz4OfSize(t, 20000)
	damaged := file[:len(file)/2]
	t.Run("default policy: definitive, left in INPUT", func(t *testing.T) {
		var calls atomic.Int32
		r, path := scanDeposit(t, "sample.lz4", damaged, noLZ4(t, &calls, pluginRefusing))
		reports := r.reportList()
		if len(reports) != 1 || reports[0].Error != errExtractAnomaly.Error() {
			t.Fatalf("reports = %+v, want one with the error %q", reports, errExtractAnomaly)
		}
		if out := r.done.get(); len(out) != 1 || out[0].Kind != OutcomeFinal {
			t.Errorf("outcomes = %+v, want one OutcomeFinal", out)
		}
		if got := r.sent.get(); len(got) != 0 {
			t.Errorf("submitted %v: a damaged LZ4 is not a plain file", got)
		}
		r.assertLeftInPlace(t, path)
	})
	t.Run("as_file with encrypted pass: marked extract-error, never encrypted", func(t *testing.T) {
		var calls atomic.Int32
		r, _ := scanDeposit(t, "sample.lz4", damaged, noLZ4(t, &calls, pluginRefusing), func(c *Config) {
			c.Unanalyzable = Unanalyzable{Encrypted: PolicyPass, ExtractError: PolicyAsFile}
		})
		reports := r.reportList()
		if len(reports) != 1 || reports[0].NotAnalyzedReason != datamodel.NotAnalyzedExtractError || reports[0].Error != "" {
			t.Fatalf("reports = %+v, want one marked extract-error without error (LZ4 holds no encryption)", reports)
		}
		if got := r.sent.get(); len(got) != 1 || got[0] != sha256Hex(damaged) {
			t.Errorf("submitted %v, want the container once, as a plain file", got)
		}
	})
}

// Over the extraction budget an LZ4 gives one extract-limit entry and no error, as
// in T91: the member is left out and the default too_big policy fails the file.
func TestLZ4Core_overBudgetLeavesTheMemberOut(t *testing.T) {
	file := lz4Bytes(t, make([]byte, 100000))
	var calls atomic.Int32
	r, path := scanDeposit(t, "sample.lz4", file, noLZ4(t, &calls, pluginRefusing), func(c *Config) {
		c.RecursiveExtractMaxSize = 1000
		c.MaxFileSize = 1 << 20
	})
	reports := r.reportList()
	if len(reports) != 1 || !strings.Contains(reports[0].Error, "1 members were left out by the limits of the extraction") {
		t.Fatalf("reports = %+v, want one failed by the member left out by the limits", reports)
	}
	if got := r.sent.get(); len(got) != 0 {
		t.Errorf("submitted %v: nothing may be analysed over budget", got)
	}
	r.assertLeftInPlace(t, path)
}

func headOf(path string) []byte {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var head [4]byte
	n, _ := f.ReadAt(head[:], 0)
	return head[:n]
}
