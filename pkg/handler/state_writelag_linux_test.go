//go:build linux

package handler

import (
	"testing"
)

// A done entry the table evicts to make room has to be found again in the
// store: its row may still be waiting in the queue of the writer, which
// commits a batch within a second.
func TestStateRestart_doneEntryEvictedBeforeItsRowIsWrittenIsNotAnalyzedAgain(t *testing.T) {
	r := newStateRig(t)
	fp := stateFingerprint(validConf(t, r.root), nil, "1.0.0")
	paths := r.writeN(2)
	r.maxBytes = fileCost(paths[0]) + ownerCost(r.owner)
	r.start(fp, 0)
	for range 4 {
		r.round()
	}
	r.assertCounts(1, paths...)
}
