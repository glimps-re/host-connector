package handler

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/scanner"
)

func stallTestTime() time.Time { return time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC) }

func TestFileTable_stallStartsAtTheFirstRefusal(t *testing.T) {
	now := stallTestTime()
	tab := newTestTable(1000, 25)
	if got := tab.Stall(); got.Waiting != 0 || !got.StarvedSince.IsZero() || !got.NextDeadline.IsZero() {
		t.Fatalf("empty table: Stall() = %+v, want zero values", got)
	}
	if !tab.Track(tp("a", 1), scanner.FileIdentity{}, now, now.Add(time.Hour)) {
		t.Fatal("setup: the first entry must be admitted")
	}
	huge := "/in/a/" + strings.Repeat("x", 2000)
	if tab.Track(huge, scanner.FileIdentity{}, now, now) {
		t.Fatal("an entry larger than the table must be refused")
	}
	if got := tab.Stall().StarvedSince; !got.Equal(now) {
		t.Fatalf("StarvedSince = %v, want the instant of the refusal %v", got, now)
	}
	later := now.Add(10 * time.Second)
	tab.Track(huge+"x", scanner.FileIdentity{}, later, later)
	if got := tab.Stall().StarvedSince; !got.Equal(now) {
		t.Errorf("StarvedSince = %v after a second refusal, want the first one %v", got, now)
	}
}

func TestFileTable_stallIgnoresARefusalWhileNothingWaits(t *testing.T) {
	now := stallTestTime()
	tab := newTestTable(1000, 25)
	huge := "/in/a/" + strings.Repeat("x", 2000)
	if tab.Track(huge, scanner.FileIdentity{}, now, now) {
		t.Fatal("an entry larger than the table must be refused")
	}
	if got := tab.Stall().StarvedSince; !got.IsZero() {
		t.Fatalf("StarvedSince = %v after a refusal with no waiting entry, want zero", got)
	}
	later := now.Add(time.Hour)
	if !tab.Track(tp("a", 1), scanner.FileIdentity{}, later, later.Add(time.Minute)) {
		t.Fatal("the entry must be admitted")
	}
	if got := tab.Stall().StarvedSince; !got.IsZero() {
		t.Errorf("StarvedSince = %v for a file tracked long after a refusal, want zero", got)
	}
}

func TestFileTable_stallEndsWhenTheLastWaitingEntryLeaves(t *testing.T) {
	now := stallTestTime()
	tab := newTestTable(1<<20, 25)
	tab.Track(tp("a", 1), scanner.FileIdentity{}, now, now.Add(time.Hour))
	tab.Track(tp("a", 2), scanner.FileIdentity{}, now, now.Add(time.Hour))
	tab.refuse("a", now)
	if tab.Stall().StarvedSince.IsZero() {
		t.Fatal("setup: a refusal with waiting entries must set StarvedSince")
	}
	tab.Forget(tp("a", 1))
	if got := tab.Stall().StarvedSince; !got.Equal(now) {
		t.Errorf("StarvedSince = %v while a file still waits, want %v", got, now)
	}
	tab.Forget(tp("a", 2))
	if got := tab.Stall(); got.Waiting != 0 || !got.StarvedSince.IsZero() {
		t.Errorf("Stall() = %+v once nothing waits, want zero StarvedSince", got)
	}
	later := now.Add(time.Hour)
	tab.Track(tp("a", 3), scanner.FileIdentity{}, later, later.Add(time.Hour))
	if got := tab.Stall().StarvedSince; !got.IsZero() {
		t.Errorf("StarvedSince = %v for a file tracked after the end of the starvation, want zero", got)
	}
}

func TestFileTable_stallIgnoresSubmittedAndDoneEntries(t *testing.T) {
	now := stallTestTime()
	tab := newTestTable(1<<20, 25)
	tab.Track(tp("a", 1), scanner.FileIdentity{}, now, now)
	tab.Track(tp("a", 2), scanner.FileIdentity{}, now, now)
	tab.refuse("a", now)
	if _, _, ok := tab.PopDue(now); !ok {
		t.Fatal("an entry is due")
	}
	if _, _, ok := tab.PopDue(now); !ok {
		t.Fatal("an entry is due")
	}
	tab.refuse("a", now.Add(time.Minute))
	if got := tab.Stall(); got.Waiting != 0 || !got.StarvedSince.IsZero() {
		t.Errorf("Stall() = %+v with every entry submitted, want no waiting and zero StarvedSince", got)
	}
}

func TestFileTable_stallReportsWaitingAndNextDeadline(t *testing.T) {
	now := stallTestTime()
	tab := newTestTable(1<<20, 25)
	tab.Track(tp("a", 1), scanner.FileIdentity{}, now, now.Add(30*time.Second))
	tab.Track(tp("a", 2), scanner.FileIdentity{}, now, now.Add(10*time.Second))
	tab.Track(tp("b", 1), scanner.FileIdentity{}, now, now.Add(20*time.Second))
	got := tab.Stall()
	if got.Waiting != 3 {
		t.Errorf("Waiting = %d, want 3", got.Waiting)
	}
	if !got.NextDeadline.Equal(now.Add(10 * time.Second)) {
		t.Errorf("NextDeadline = %v, want the earliest deadline %v", got.NextDeadline, now.Add(10*time.Second))
	}
	if !got.StarvedSince.IsZero() {
		t.Errorf("StarvedSince = %v without any refusal, want zero", got.StarvedSince)
	}
	if _, _, ok := tab.PopDue(now.Add(15 * time.Second)); !ok {
		t.Fatal("an entry is due")
	}
	got = tab.Stall()
	if got.Waiting != 2 || !got.NextDeadline.Equal(now.Add(20*time.Second)) {
		t.Errorf("after a submission: Stall() = %+v, want 2 waiting and next deadline %v", got, now.Add(20*time.Second))
	}
}

func TestFileTable_stallIsResetByASubmission(t *testing.T) {
	now := stallTestTime()
	tab := newTestTable(1<<20, 25)
	tab.Track(tp("a", 1), scanner.FileIdentity{}, now, now.Add(time.Second))
	tab.Track(tp("a", 2), scanner.FileIdentity{}, now, now.Add(time.Hour))
	tab.refuse("a", now)
	if tab.Stall().StarvedSince.IsZero() {
		t.Fatal("setup: a refusal must set StarvedSince")
	}
	if _, _, ok := tab.PopDue(now); ok {
		t.Fatal("nothing is due yet")
	}
	if tab.Stall().StarvedSince.IsZero() {
		t.Error("a PopDue that returns nothing must not reset StarvedSince")
	}
	if _, _, ok := tab.PopDue(now.Add(2 * time.Second)); !ok {
		t.Fatal("an entry is due")
	}
	if got := tab.Stall().StarvedSince; !got.IsZero() {
		t.Errorf("StarvedSince = %v after a submission, want zero", got)
	}
	tab.refuse("a", now.Add(time.Minute))
	if got := tab.Stall().StarvedSince; !got.Equal(now.Add(time.Minute)) {
		t.Errorf("StarvedSince = %v, want the first refusal after the submission", got)
	}
}

func TestFileTable_stallIgnoresADeadlinePushedBack(t *testing.T) {
	now := stallTestTime()
	tab := newTestTable(1<<20, 25)
	path := tp("a", 1)
	for i := range 20 {
		at := now.Add(time.Duration(i) * time.Minute)
		if !tab.Track(path, scanner.FileIdentity{Size: int64(i + 1)}, at, at.Add(time.Minute)) {
			t.Fatalf("rewrite %d refused", i)
		}
	}
	got := tab.Stall()
	if got.Waiting != 1 {
		t.Fatalf("Waiting = %d, want 1", got.Waiting)
	}
	if !got.StarvedSince.IsZero() {
		t.Errorf("StarvedSince = %v for a file rewritten without pressure, want zero", got.StarvedSince)
	}
}

// waitingFilledTable stops before any refusal.
func waitingFilledTable(t *testing.T, owner string, now time.Time) *fileTable {
	t.Helper()
	tab := newTestTable(2000, 25)
	for i := 0; tab.Used()+int64(len(tp(owner, i)))+fileOverhead <= 2000; i++ {
		if !tab.Track(tp(owner, i), scanner.FileIdentity{}, now, now.Add(time.Hour)) {
			t.Fatalf("setup: entry %d refused before the table was full", i)
		}
	}
	if !tab.Stall().StarvedSince.IsZero() {
		t.Fatal("setup: no refusal expected yet")
	}
	return tab
}

func TestFileTable_stallStartsAtAWaitingEviction(t *testing.T) {
	now := stallTestTime()
	tab := waitingFilledTable(t, "a", now)
	before := tab.Stall().Waiting
	at := now.Add(5 * time.Second)
	admitted := tab.Track(tp("b", 1), scanner.FileIdentity{}, at, at.Add(time.Hour))
	rep := tab.TakePressure()
	evicted := 0
	for _, p := range rep.Owners {
		evicted += p.Waiting
	}
	if evicted == 0 {
		t.Fatalf("no waiting entry evicted (admitted = %t, pressure = %+v)", admitted, rep)
	}
	got := tab.Stall()
	if !got.StarvedSince.Equal(at) {
		t.Errorf("StarvedSince = %v after %d waiting evictions, want %v (Waiting %d -> %d)", got.StarvedSince, evicted, at, before, got.Waiting)
	}
}

func TestFileTable_stallWalkedEvictionAlsoCounts(t *testing.T) {
	now := stallTestTime()
	tab := waitingFilledTable(t, "a", now)
	at := now.Add(5 * time.Second)
	tab.TrackWalked(tp("b", 1), scanner.FileIdentity{}, at, at.Add(time.Hour))
	if got := tab.Stall().StarvedSince; got.IsZero() {
		rep := tab.TakePressure()
		t.Errorf("StarvedSince is zero after a walked track on a full table; pressure = %+v", rep)
	}
}

func BenchmarkFileTable_Stall(b *testing.B) {
	now := stallTestTime()
	tab := newTestTable(1<<24, 25)
	for i := range 10000 {
		tab.Track(fmt.Sprintf("/in/a/f%05d", i), scanner.FileIdentity{}, now, now.Add(time.Hour))
	}
	b.ResetTimer()
	for range b.N {
		tab.Stall()
	}
}
