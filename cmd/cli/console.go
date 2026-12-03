package cli

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"log/slog"
	"time"
)

// The console marks a connector Unavailable after 5 minutes without a poll:
// consoleRetryMax stays well under it so the connector is back within about a
// minute once the console accepts it again.
const (
	consoleRetryMin   = 5 * time.Second
	consoleRetryMax   = 60 * time.Second
	consoleHealthyRun = 2 * time.Minute
	consoleAccepted   = 10 * time.Second
	consoleJitter     = 0.2
)

// consoleBackoff sets how superviseConsole starts the console loop again. A
// zero field, duration or function, takes its default.
type consoleBackoff struct {
	min, max time.Duration
	// healthy is the run time after which the delay goes back to min.
	healthy time.Duration
	// accepted is how long a run started again must last to prove the console
	// accepts the API key again: a refused key makes start return within a
	// second, an accepted one blocks on the 30 s long poll of /tasks.
	accepted time.Duration

	now    func() time.Time
	after  func(time.Duration) <-chan time.Time
	wait   func(ctx context.Context, d time.Duration) bool
	jitter func(time.Duration) time.Duration
}

func defaultConsoleBackoff() consoleBackoff {
	return consoleBackoff{
		min: consoleRetryMin, max: consoleRetryMax, healthy: consoleHealthyRun, accepted: consoleAccepted,
		now: time.Now, after: time.After, wait: waitContext, jitter: jitterDelay,
	}
}

func (b consoleBackoff) withDefaults() consoleBackoff {
	d := defaultConsoleBackoff()
	if b.min <= 0 {
		b.min = d.min
	}
	if b.max <= 0 {
		b.max = d.max
	}
	if b.max < b.min {
		b.max = b.min
	}
	if b.healthy <= 0 {
		b.healthy = d.healthy
	}
	if b.accepted <= 0 {
		b.accepted = d.accepted
	}
	if b.now == nil {
		b.now = d.now
	}
	if b.after == nil {
		b.after = d.after
	}
	if b.wait == nil {
		b.wait = d.wait
	}
	if b.jitter == nil {
		b.jitter = d.jitter
	}
	return b
}

// superviseConsole runs start until ctx is done, starting it again after a
// backoff whenever it returns early. An early return means the console refused
// the API key: refused(true) is called; refused(false) once a new run has lasted
// b.accepted. refused is called on transitions only, from this goroutine; nil
// means no one listens.
func superviseConsole(ctx context.Context, start func(context.Context), b consoleBackoff, refused func(bool)) {
	b = b.withDefaults()
	if refused == nil {
		refused = func(bool) {}
	}
	delay := b.min
	isRefused := false
	for {
		began := b.now()
		isRefused = runConsole(ctx, start, b, isRefused, refused)
		if ctx.Err() != nil {
			return
		}
		if b.now().Sub(began) >= b.healthy {
			delay = b.min
		}
		retryIn := b.jitter(delay)
		// The SDK logs why it stopped; one WARN per refusal keeps a long
		// revocation from flooding the log, the pause itself is the ERROR.
		if !isRefused {
			logger.Warn("the console refuses the API key (revoked or invalid), polling it again with backoff", slog.Duration("retry_in", retryIn))
			isRefused = true
			refused(true)
		} else {
			logger.Debug("the console still refuses the API key, polling it again", slog.Duration("retry_in", retryIn))
		}
		if !b.wait(ctx, retryIn) {
			return
		}
		delay = min(delay*2, b.max)
	}
}

// runConsole runs start once and returns whether the key is still refused
// when it returns. start runs in its own goroutine so that a run lasting
// b.accepted can be reported while it goes on.
func runConsole(ctx context.Context, start func(context.Context), b consoleBackoff, isRefused bool, refused func(bool)) bool {
	done := make(chan struct{})
	go func() {
		defer close(done)
		start(ctx)
	}()
	if isRefused {
		select {
		case <-done:
			return true
		case <-b.after(b.accepted):
			if ctx.Err() == nil {
				refused(false)
				isRefused = false
			}
		}
	}
	<-done
	return isRefused
}

// waitContext waits d and reports false if ctx ended first.
func waitContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// jitterDelay spreads d by ±consoleJitter so connectors refused together do
// not poll the console in step. crypto/rand rather than math/rand keeps gosec
// quiet without a nolint; it never fails since Go 1.24.
func jitterDelay(d time.Duration) time.Duration {
	var b [8]byte
	_, _ = rand.Read(b[:])
	unit := float64(binary.LittleEndian.Uint64(b[:])>>11) / (1 << 53)
	return time.Duration(float64(d) * (1 - consoleJitter + 2*consoleJitter*unit))
}
