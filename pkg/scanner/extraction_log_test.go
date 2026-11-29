package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
)

func newDebugLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func decodeLog(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("log %q: %v", buf.String(), err)
	}
	return m
}

func extractedList(t *testing.T, m map[string]any) string {
	t.Helper()
	got, ok := m["extracted files"].(string)
	if !ok {
		t.Fatalf("extracted files = %#v, want a string", m["extracted files"])
	}
	return got
}

func TestLogExtractionSuccess(t *testing.T) {
	t.Run("lists the members as [a b c]", func(t *testing.T) {
		var buf bytes.Buffer
		logExtractionSuccess(newDebugLogger(&buf), []string{"/o/a", "/o/b", "/o/c"})
		m := decodeLog(t, &buf)
		if m["msg"] != "archive extraction successful" || extractedList(t, m) != "[/o/a /o/b /o/c]" {
			t.Errorf("log = %v", m)
		}
		if _, ok := m["extracted files count"]; ok {
			t.Errorf("count present without truncation: %v", m)
		}
	})
	t.Run("empty list", func(t *testing.T) {
		var buf bytes.Buffer
		logExtractionSuccess(newDebugLogger(&buf), nil)
		if got := extractedList(t, decodeLog(t, &buf)); got != "[]" {
			t.Errorf("list = %q", got)
		}
	})
	t.Run("bounded with the total count", func(t *testing.T) {
		var buf bytes.Buffer
		files := make([]string, datamodel.MaxListedSubfiles+5)
		for i := range files {
			files[i] = fmt.Sprintf("f%d", i)
		}
		logExtractionSuccess(newDebugLogger(&buf), files)
		m := decodeLog(t, &buf)
		got := extractedList(t, m)
		if n := len(strings.Fields(strings.Trim(got, "[]"))); n != datamodel.MaxListedSubfiles {
			t.Errorf("%d entries, want %d", n, datamodel.MaxListedSubfiles)
		}
		if last := fmt.Sprintf(" f%d]", datamodel.MaxListedSubfiles-1); !strings.HasPrefix(got, "[f0 f1 ") || !strings.HasSuffix(got, last) {
			t.Errorf("format = %.40s…", got)
		}
		if m["extracted files count"] != float64(len(files)) {
			t.Errorf("count = %v, want %d", m["extracted files count"], len(files))
		}
	})
	t.Run("exactly at the bound is not truncated", func(t *testing.T) {
		var buf bytes.Buffer
		logExtractionSuccess(newDebugLogger(&buf), make([]string, datamodel.MaxListedSubfiles))
		if m := decodeLog(t, &buf); m["extracted files count"] != nil {
			t.Errorf("unexpected count: %v", m)
		}
	})
	t.Run("nothing is formatted when Debug is off", func(t *testing.T) {
		var buf bytes.Buffer
		l := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
		files := make([]string, 1000)
		logExtractionSuccess(l, files)
		if buf.Len() != 0 {
			t.Errorf("logged %q", buf.String())
		}
		if raceEnabled {
			return
		}
		if allocs := testing.AllocsPerRun(10, func() { logExtractionSuccess(l, files) }); allocs != 0 {
			t.Errorf("%v allocs", allocs)
		}
	})
	t.Run("byte budget cuts on a whole entry", func(t *testing.T) {
		var buf bytes.Buffer
		name := strings.Repeat("n", 200)
		files := make([]string, 1000)
		for i := range files {
			files[i] = name
		}
		logExtractionSuccess(newDebugLogger(&buf), files)
		m := decodeLog(t, &buf)
		got := extractedList(t, m)
		if len(got) > maxLoggedExtractedBytes || !strings.HasPrefix(got, "[") || !strings.HasSuffix(got, "]") {
			t.Fatalf("list of %d bytes, budget %d", len(got), maxLoggedExtractedBytes)
		}
		entries := strings.Fields(strings.Trim(got, "[]"))
		if len(entries) == 0 || len(entries) >= len(files) {
			t.Fatalf("%d entries", len(entries))
		}
		for _, e := range entries {
			if e != name {
				t.Fatalf("cut entry of %d bytes", len(e))
			}
		}
		if m["extracted files count"] != float64(len(files)) {
			t.Errorf("count = %v", m["extracted files count"])
		}
	})
	t.Run("a first entry over the budget gives an empty list", func(t *testing.T) {
		var buf bytes.Buffer
		logExtractionSuccess(newDebugLogger(&buf), []string{strings.Repeat("n", maxLoggedExtractedBytes), "b"})
		m := decodeLog(t, &buf)
		if got := extractedList(t, m); got != "[]" {
			t.Errorf("list of %d bytes, want []", len(got))
		}
		if m["extracted files count"] != float64(2) {
			t.Errorf("count = %v, want 2", m["extracted files count"])
		}
	})
	t.Run("hostile names stay on one line", func(t *testing.T) {
		files := []string{"a\nINJECTED level=ERROR", `b"quote`}
		opts := &slog.HandlerOptions{Level: slog.LevelDebug}
		handlers := map[string]func(*bytes.Buffer) slog.Handler{
			"text": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, opts) },
			"json": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, opts) },
		}
		for name, h := range handlers {
			var buf bytes.Buffer
			logExtractionSuccess(slog.New(h(&buf)), files)
			if n := strings.Count(buf.String(), "\n"); n != 1 || !strings.HasSuffix(buf.String(), "\n") {
				t.Errorf("%s: %d newlines in %q", name, n, buf.String())
			}
		}
	})
}
