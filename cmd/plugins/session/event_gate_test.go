//go:build linux

package main

import (
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

func TestEventGate(t *testing.T) {
	tests := []struct {
		name  string
		steps func(g *eventGate) []bool
		want  []bool
	}{
		{name: "zero value is clear", steps: func(g *eventGate) []bool { return []bool{g.pending(), g.resolve()} }, want: []bool{false, false}},
		{name: "armed resolves once", steps: func(g *eventGate) []bool {
			g.arm()
			return []bool{g.pending(), g.resolve(), g.resolve(), g.pending()}
		}, want: []bool{true, true, false, false}},
		{name: "armed raise is sent once", steps: func(g *eventGate) []bool {
			g.arm()
			return []bool{g.raise(), g.raise(), g.pending(), g.resolve(), g.raise()}
		}, want: []bool{true, false, true, true, true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var g eventGate
			got := tt.steps(&g)
			if !slices.Equal(got, tt.want) {
				t.Errorf("steps = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestEventGate_concurrentResolveSendsOnce(t *testing.T) {
	var g eventGate
	g.arm()
	var sent atomic.Int32
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			if g.resolve() {
				sent.Add(1)
			}
		})
	}
	wg.Wait()
	if got := sent.Load(); got != 1 {
		t.Errorf("resolve returned true %d times, want once", got)
	}
}
