package scanner

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) lines(t *testing.T) []map[string]any {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	for l := range strings.SplitSeq(strings.TrimSpace(b.buf.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Errorf("log line %q is not JSON: %v", l, err)
			continue
		}
		out = append(out, m)
	}
	return out
}

func captureLogger(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev := logger
	logger = slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	t.Cleanup(func() { logger = prev })
	return buf
}

func scannedNotAnalyzed(lines []map[string]any, name string) []map[string]any {
	var out []map[string]any
	for _, m := range lines {
		if m["msg"] != "info scanned" || m["analyzed"] != false {
			continue
		}
		if f, _ := m["file"].(string); strings.HasSuffix(f, "/"+name) {
			out = append(out, m)
		}
	}
	return out
}

// A file refused for good (a typed archive the extractor cannot open, over the
// limit) is told from a file never seen: one "info scanned" line, analyzed=false.
func TestReportExtractFailure_aRefusedFileLogsOneInfoScannedLineNotAnalyzed(t *testing.T) {
	buf := captureLogger(t)
	content := zipOf(t, accMax)
	runAcc(t, accSetup{
		policy: Unanalyzable{ExtractError: PolicyError, Encrypted: PolicyError, TooBig: PolicyError},
		files:  map[string]string{"refused.zip": content},
		extract: func(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
			return plugins.Extraction{}, plugins.ErrUnsupportedFormat
		},
	})
	got := scannedNotAnalyzed(buf.lines(t), "refused.zip")
	if len(got) != 1 {
		t.Fatalf("%d \"info scanned\" analyzed=false line(s) for the file, want 1", len(got))
	}
	line := got[0]
	sum := sha256.Sum256([]byte(content))
	if line["level"] != "INFO" {
		t.Errorf("level = %v, want INFO", line["level"])
	}
	if line["sha256"] != hex.EncodeToString(sum[:]) {
		t.Errorf("sha256 = %v, want %x", line["sha256"], sum)
	}
	if msg, _ := line["error"].(string); msg == "" {
		t.Errorf("error = %v, want the text of the refusal", line["error"])
	}
	if _, has := line["malware"]; has {
		t.Errorf("line = %v: nothing was analyzed, so no malware verdict", line)
	}
}

// A file analyzed whole (an archive the extractor cannot open, under the
// limit) is analyzed: it must not say it was not.
func TestReportExtractFailure_aFileAnalyzedWholeLogsNoNotAnalyzedLine(t *testing.T) {
	buf := captureLogger(t)
	runAcc(t, accSetup{
		policy: Unanalyzable{ExtractError: PolicyError, Encrypted: PolicyError, TooBig: PolicyError},
		files:  map[string]string{"small.zip": zipOf(t, 10)},
		extract: func(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
			return plugins.Extraction{}, plugins.ErrUnsupportedFormat
		},
	})
	if got := scannedNotAnalyzed(buf.lines(t), "small.zip"); len(got) != 0 {
		t.Errorf("%d \"info scanned\" analyzed=false line(s) for a file analyzed whole: %v", len(got), got)
	}
}
