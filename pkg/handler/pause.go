package handler

import (
	"log/slog"
	"sync"
	"time"
)

// pauseRemindEvery spaces the ERROR reminders logged while the analysis is
// paused: a pause has no end of its own, the operator must not miss it.
const pauseRemindEvery = 10 * time.Minute

const (
	pausedMsg  = "analysis paused: files are no longer handed to analysis and wait in their folder until it resumes"
	resumedMsg = "analysis resumed: waiting files are handed to analysis again"
)

// pauseGate tells whether files may be handed to analysis. It is shared by the
// Handler and every Monitor it builds, so a pause survives a reconfiguration.
// The zero value is open.
type pauseGate struct {
	mu         sync.Mutex
	paused     bool
	since      time.Time
	resumedAt  time.Time
	lastRemind time.Time
	resumed    chan struct{} // made at the pause, closed at the resume
}

// set pauses or resumes the gate. It reports whether the state changed and,
// at a resume, since when the gate was paused.
func (g *pauseGate) set(paused bool, now time.Time) (changed bool, since time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.paused == paused {
		return false, time.Time{}
	}
	g.paused = paused
	if paused {
		g.since, g.lastRemind = now, now
		g.resumed = make(chan struct{})
		return true, now
	}
	since = g.since
	g.resumedAt = now
	close(g.resumed)
	g.resumed = nil
	return true, since
}

// waitCh returns a channel closed at the next resume, nil when not paused.
func (g *pauseGate) waitCh() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.paused {
		return nil
	}
	return g.resumed
}

// lastResume returns the time of the last resume, zero if none.
func (g *pauseGate) lastResume() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.resumedAt
}

// remindDue reports whether a reminder of the pause is due at now, and since
// when the gate is paused; a due reminder is counted as given.
func (g *pauseGate) remindDue(now time.Time) (due bool, since time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.paused || now.Sub(g.lastRemind) < pauseRemindEvery {
		return false, time.Time{}
	}
	g.lastRemind = now
	return true, g.since
}

// Pause stops handing files to analysis: files keep being tracked and stay
// where they are, analyses already handed over finish. It lasts until Resume,
// across reconfigurations, stops and starts. Idempotent and safe for
// concurrent use; a nil Handler does nothing.
func (h *Handler) Pause() {
	if h == nil {
		return
	}
	if changed, _ := h.pause.set(true, time.Now()); changed {
		logger.Error(pausedMsg)
	}
}

// Resume hands waiting files to analysis again, at the rate of the workers.
// Idempotent and safe for concurrent use; a nil Handler does nothing.
func (h *Handler) Resume() {
	if h == nil {
		return
	}
	now := time.Now()
	changed, since := h.pause.set(false, now)
	if !changed {
		return
	}
	paused := now.Sub(since).Round(time.Second)
	logger.Info(resumedMsg, slog.Duration("paused_for", paused))
	consoleLogger.Info(resumedMsg + " after a pause of " + paused.String())
}
