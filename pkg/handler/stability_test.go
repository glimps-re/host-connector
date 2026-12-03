package handler

import (
	"math"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/scanner"
)

func TestStabilityDeadline(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	delay := 30 * time.Second
	age := func(d time.Duration) scanner.FileIdentity {
		return scanner.FileIdentity{ChangeTime: now.Add(-d)}
	}
	tests := []struct {
		name  string
		id    scanner.FileIdentity
		delay time.Duration
		want  time.Time
	}{
		{"old change time", age(delay + ctimeSkewMargin), delay, now},
		{"just too recent", age(delay + ctimeSkewMargin - time.Nanosecond), delay, now.Add(delay)},
		{"fresh", age(time.Second), delay, now.Add(delay)},
		{"future", age(-time.Hour), delay, now.Add(delay)},
		{"zero change time", scanner.FileIdentity{}, delay, now.Add(delay)},
		{"zero delay, fresh", age(0), 0, now},
		{"one second over the bound", age(delay + ctimeSkewMargin + time.Second), delay, now},
		{"one second under the bound", age(delay + ctimeSkewMargin - time.Second), delay, now.Add(delay)},
		{"very old", age(24 * 365 * time.Hour), delay, now},
		{"negative delay, fresh", age(0), -time.Second, now},
		{"huge delay", age(time.Hour), time.Duration(math.MaxInt64), now.Add(time.Duration(math.MaxInt64))},
		{"delay of a second, old by the margin", age(time.Second + ctimeSkewMargin), time.Second, now},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := stabilityDeadline(tt.id, now, tt.delay); !got.Equal(tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
