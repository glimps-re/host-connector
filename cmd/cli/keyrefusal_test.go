package cli

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/glimps-re/connector-integration/sdk"
	"github.com/glimps-re/host-connector/pkg/handler"
)

type fakePauser struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakePauser) Pause()  { f.record("pause") }
func (f *fakePauser) Resume() { f.record("resume") }

func (f *fakePauser) record(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakePauser) got() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, ",")
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func captureLogger(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev := logger
	logger = slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	t.Cleanup(func() { logger = prev })
	return buf
}

func TestKeyRefusal(t *testing.T) {
	tests := []struct {
		name      string
		before    []bool
		after     []bool
		wantCalls string
		wantWarns int
	}{
		{name: "refused before attach is applied by attach", before: []bool{true}, wantCalls: "pause", wantWarns: 1},
		{name: "refused then accepted before attach calls nothing", before: []bool{true, false}, wantWarns: 1},
		{name: "accepted only calls nothing and stays silent", before: []bool{false}},
		{name: "accepted after a refusal before attach resumes", before: []bool{true}, after: []bool{false}, wantCalls: "pause,resume", wantWarns: 1},
		{name: "transitions after attach alternate", after: []bool{true, false, true, false}, wantCalls: "pause,resume,pause,resume", wantWarns: 2},
		{name: "repeated verdict is ignored", after: []bool{false, true, true}, wantCalls: "pause", wantWarns: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := captureLogger(t)
			k := &keyRefusal{}
			p := &fakePauser{}
			for _, v := range tt.before {
				k.set(v)
			}
			if got := p.got(); got != "" {
				t.Fatalf("calls before attach = %q, want none", got)
			}
			k.attach(p)
			for _, v := range tt.after {
				k.set(v)
			}
			if got := p.got(); got != tt.wantCalls {
				t.Fatalf("calls = %q, want %q", got, tt.wantCalls)
			}
			out := buf.String()
			if n := strings.Count(out, keyRefusedLog); n != tt.wantWarns {
				t.Fatalf("WARN count = %d, want %d: %s", n, tt.wantWarns, out)
			}
			if tt.wantWarns > 0 && !strings.Contains(out, `"level":"WARN"`) {
				t.Fatalf("level is not WARN: %s", out)
			}
		})
	}
}

func TestKeyRefusalNilHandler(t *testing.T) {
	captureLogger(t)
	k := &keyRefusal{}
	k.set(true)
	var h *handler.Handler
	k.attach(h)
	k.set(false)
}

func TestKeyRefusalConcurrent(t *testing.T) {
	captureLogger(t)
	k := &keyRefusal{}
	p := &fakePauser{}
	var wg sync.WaitGroup
	wg.Go(func() { k.attach(p) })
	for i := range 8 {
		wg.Go(func() {
			for j := range 50 {
				k.set((i+j)%2 == 0)
			}
		})
	}
	wg.Wait()

	calls := strings.Split(p.got(), ",")
	k.mu.Lock()
	refused := k.refused
	k.mu.Unlock()
	last := calls[len(calls)-1]
	if refused && last != "pause" {
		t.Fatalf("verdict refused but last call is %q", last)
	}
	if !refused && last != "" && last != "resume" {
		t.Fatalf("verdict accepted but last call is %q", last)
	}
}

func TestLogRegisterRefusal(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		wantMsg string
	}{
		{
			name:    "revoked",
			err:     fmt.Errorf("register: %w", sdk.ErrRevokedAPIKey),
			wantMsg: "The API key has been revoked.",
		},
		{
			name:    "invalid",
			err:     errors.Join(sdk.ErrInvalidAPIKey, errors.New("http 401")),
			wantMsg: "The API key is invalid. The connector may have been started with the wrong API key or has been deleted from the manager.",
		},
		{
			name:    "unauthorized",
			err:     sdk.ErrUnauthorizedConnector,
			wantMsg: "Could not connect to connector manager, unauthorized",
		},
		{name: "other error", err: errors.New("connection refused")},
		{name: "nil", err: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := captureLogger(t)
			logRegisterRefusal(tt.err)
			out := buf.String()
			if tt.wantMsg == "" {
				if out != "" {
					t.Fatalf("unexpected log: %s", out)
				}
				return
			}
			if n := strings.Count(out, "\n"); n != 1 {
				t.Fatalf("log lines = %d, want 1: %s", n, out)
			}
			if !strings.Contains(out, `"level":"ERROR"`) {
				t.Fatalf("level is not ERROR: %s", out)
			}
			if !strings.Contains(out, fmt.Sprintf("%q", tt.wantMsg)) {
				t.Fatalf("message %q not found in %s", tt.wantMsg, out)
			}
		})
	}
}
