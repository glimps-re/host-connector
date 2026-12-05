//go:build linux

package handler

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/internal/monitorstate"
	"github.com/glimps-re/host-connector/pkg/config"
)

const sqlitePage = 4096

// fillStore writes rows with long paths, enough to span many pages, and waits
// until the writer has stored the last one.
func fillStore(t *testing.T, b *monitorstate.Binding, n int) {
	t.Helper()
	rec := monitorstate.Record{Ino: 1, Size: 1, ModTime: 1, ChangeTime: 1, Analyzed: 1}
	pad := strings.Repeat("x", 3000)
	last := ""
	for i := range n {
		last = fmt.Sprintf("/filler/%s/%06d", pad, i)
		b.Put(last, rec)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, found, err := b.Lookup(t.Context(), last)
		if err == nil && found {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the filler rows were not written: found %t, error %v", found, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func damage(t *testing.T, path string, from, to int) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) < to {
		t.Fatalf("database of %d bytes, want at least %d", len(data), to)
	}
	for i := from; i < to; i++ {
		data[i] = 0xA5
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := root.WriteFile(filepath.Base(path), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return data
}

func corruptConf(t *testing.T, rig *stateRig) *config.Config {
	t.Helper()
	return stateConfAt(t, rig.root, rig.db)
}

func TestStateCorrupt_atOpeningTheFileIsSetAsideAndTheOperatorTold(t *testing.T) {
	rig := newStateRig(t)
	rec := rig.events
	conf := corruptConf(t, rig)
	h := new(Handler)
	t.Cleanup(h.closeState)
	b, err := h.openState(t.Context(), conf, nil)
	if err != nil || b == nil {
		t.Fatalf("openState() = %v, %v", b, err)
	}
	fillStore(t, b, 200)
	h.closeState()
	if n := len(rec.find("error", HostMonitorStateError)); n != 0 {
		t.Fatalf("setup: %d state errors", n)
	}
	size, err := os.Stat(rig.db)
	if err != nil {
		t.Fatal(err)
	}
	damaged := damage(t, rig.db, 100, int(min(size.Size(), sqlitePage)))

	resolvedBefore := len(rec.find("resolution", HostMonitorStateError))
	b, err = h.openState(t.Context(), conf, nil)
	if err != nil || b == nil {
		t.Fatalf("openState() = %v, %v; a corrupt file must be replaced, not refuse the configuration", b, err)
	}
	if n := len(rec.find("resolution", HostMonitorStateError)) - resolvedBefore; n != 0 {
		t.Errorf("%d resolutions at the opening that found the file corrupt, want 0", n)
	}
	kept, err := os.ReadFile(filepath.Clean(rig.db + ".corrupt"))
	if err != nil {
		t.Fatalf("the corrupt file was not kept: %v", err)
	}
	if !bytes.Equal(kept, damaged) {
		t.Error("the file set aside is not the corrupt file as it was")
	}
	events := rec.find("error", HostMonitorStateError)
	if len(events) != 1 || !strings.Contains(events[0].msg, rig.db+".corrupt") {
		t.Fatalf("state errors = %+v, want one naming the .corrupt file", events)
	}
	if _, found, err := b.Lookup(t.Context(), "/filler/"); err != nil || found {
		t.Errorf("the new base is not empty: found %t, error %v", found, err)
	}

	resolved := len(rec.find("resolution", HostMonitorStateError))
	if _, err = h.openState(t.Context(), conf, nil); err != nil {
		t.Fatal(err)
	}
	if n := len(rec.find("resolution", HostMonitorStateError)) - resolved; n != 1 {
		t.Errorf("%d resolutions after a clean opening, want 1", n)
	}
	if n := len(rec.find("error", HostMonitorStateError)); n != 1 {
		t.Errorf("%d state errors after a clean opening, want still 1", n)
	}
}

func TestStateCorrupt_whileRunningFilesAreAnalyzedAgainOneEventThenARebuiltBase(t *testing.T) {
	rig := newStateRig(t)
	rec := rig.events
	conf := corruptConf(t, rig)
	fp := stateFingerprint(conf, nil, config.Version)
	h := new(Handler)
	t.Cleanup(h.closeState)
	ctx := context.Background()

	b, err := h.openState(ctx, conf, nil)
	if err != nil || b == nil {
		t.Fatalf("openState() = %v, %v", b, err)
	}
	paths := rig.writeN(4)
	rig.external = b
	rig.start(fp, 0)
	rig.round()
	rig.assertCounts(1, paths...)
	rig.waitStored(paths...)
	fillStore(t, b, 300)
	rig.stop()
	h.closeState()
	damage(t, rig.db, 2*sqlitePage, int(fileSize(t, rig.db)))

	b, err = h.openState(ctx, conf, nil)
	if err != nil || b == nil {
		t.Fatalf("openState() = %v, %v", b, err)
	}
	if h.state.store.Recovered() != "" {
		t.Fatal("setup: the damage was found at opening, the test needs damage that only shows while running")
	}
	rig.external = b
	rig.start(fp, 0)
	for range 4 {
		rig.round()
	}
	rig.assertCounts(2, paths...)
	if n := len(rec.find("error", HostMonitorStateError)); n != 1 {
		t.Errorf("%d state errors over 4 rescans, want 1", n)
	}
	resolved := len(rec.find("resolution", HostMonitorStateError))
	rig.stop()
	if n := len(rec.find("resolution", HostMonitorStateError)) - resolved; n != 1 {
		t.Errorf("%d resolutions when the monitor closed, want 1", n)
	}

	b, err = h.openState(ctx, conf, nil)
	if err != nil || b == nil {
		t.Fatalf("applying the same configuration again: openState() = %v, %v", b, err)
	}
	if _, err := os.Stat(rig.db + ".corrupt"); err != nil {
		t.Errorf("the corrupt base was not kept: %v", err)
	}
	rig.external = b
	rig.start(fp, 0)
	rig.round()
	rig.assertCounts(3, paths...)
	rig.waitStored(paths...)
	rig.stop()
	h.closeState()

	b, err = h.openState(ctx, conf, nil)
	if err != nil || b == nil {
		t.Fatalf("restart: openState() = %v, %v", b, err)
	}
	rig.external = b
	rig.start(fp, 0)
	rig.round()
	rig.assertCounts(3, paths...)
}

func fileSize(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Size()
}
