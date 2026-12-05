//go:build linux

package main

import "sync/atomic"

// eventGate tells whether a console event may be raised: clear (the zero value)
// when it is not, armed at Init when unknown after a restart, raised after a
// failure. raise and resolve each return true when the console must be told.
type eventGate struct{ state atomic.Int32 }

const (
	gateClear int32 = iota
	gateUnknown
	gateRaised
)

func (g *eventGate) arm() { g.state.Store(gateUnknown) }

func (g *eventGate) pending() bool { return g.state.Load() != gateClear }

func (g *eventGate) raise() bool { return g.state.Swap(gateRaised) != gateRaised }

func (g *eventGate) resolve() bool { return g.state.Swap(gateClear) != gateClear }
