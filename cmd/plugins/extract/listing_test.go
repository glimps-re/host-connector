//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/internal/extractrule"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

func TestScan_memberNameEndingWithCarriageReturnIsKept(t *testing.T) {
	s := newListSink(1<<20, 10, 1<<30)
	if err := s.scan(strings.NewReader(listing(nil, listingLine("a\r", 3)))); err != nil {
		t.Fatal(err)
	}
	if len(s.table.selected) != 1 || s.table.selected[0] != "a\r" {
		t.Errorf("selected = %q, want the name with its \\r: 7z would not find it otherwise", s.table.selected)
	}
	if len(s.anomalies) != 1 || !strings.Contains(s.anomalies[0], "control character") {
		t.Errorf("anomalies = %v, want the control character reported", s.anomalies)
	}
}

func TestScan_summaryMustMatchTheTable(t *testing.T) {
	good := listing(nil, listingLine("a", 1), listingLine("b", 1))
	tests := map[string]struct {
		input string
		want  string
	}{
		"matching":        {good, ""},
		"wrong summary":   {strings.Replace(good, "2 files", "5 files", 1), "announced 5"},
		"no summary line": {strings.Replace(good, "2 files", "", 1), "no summary"},
		"two tables": {
			listing(nil, listingLine("fake", 1)) + listing(nil, listingLine("a", 1), listingLine("b", 1)),
			"several member tables",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			s := newListSink(1<<20, 10, 1<<30)
			if err := s.scan(strings.NewReader(tt.input)); err != nil {
				t.Fatal(err)
			}
			s.finish()
			joined := strings.Join(s.anomalies, "; ")
			if (tt.want == "") != (joined == "") || !strings.Contains(joined, tt.want) {
				t.Errorf("anomalies = %q, want %q", joined, tt.want)
			}
		})
	}
}

func TestScan_lastTableWins(t *testing.T) {
	s := newListSink(1<<20, 10, 1<<30)
	if err := s.scan(strings.NewReader(listing(nil, listingLine("fake.txt", 1)) + listing(nil, listingLine("real.txt", 1)))); err != nil {
		t.Fatal(err)
	}
	if len(s.table.selected) != 1 || s.table.selected[0] != "real.txt" {
		t.Errorf("selected = %v, want only the member of the last table", s.table.selected)
	}
}

func TestListSink_zipBombTotalsOnlyCountFilesUnderTheLimit(t *testing.T) {
	big := fmt.Sprintf("%-19s %-5s %12d %12d  %s", "2024-01-01 00:00:00", "....A", 4_000_000_000, 1000, "bomb.bin")
	small := listingLine("a.txt", 10)
	s := newListSink(5_000_000_000, 10, 1<<40)
	if err := s.scan(strings.NewReader(listing(nil, big, small))); err != nil {
		t.Fatal(err)
	}
	if s.table.totalSize != 4_000_000_010 {
		t.Errorf("total = %d, want 4000000010", s.table.totalSize)
	}
	s = newListSink(1000, 10, 1<<40)
	if err := s.scan(strings.NewReader(listing(nil, big, small))); err != nil {
		t.Fatal(err)
	}
	if s.table.totalSize != 10 {
		t.Errorf("totalSize = %d, want only the file under the limit counted", s.table.totalSize)
	}
}

func TestExtract_killedDuringListingIsAnError(t *testing.T) {
	sze := fakeSevenZip(t, "sleep 30")
	bigConfig(sze)
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := sze.extract(ctx, fakeArchive(t), t.TempDir(), nil, openLimits)
	if err == nil || time.Since(start) > 10*time.Second {
		t.Errorf("extract() = %v after %v, want a prompt error", err, time.Since(start))
	}
	if errors.Is(err, ErrUnsupportedFormat) || errors.Is(err, ErrInvalidPassword) {
		t.Errorf("error %v must not be taken for a plain file", err)
	}
}

// endlessListing streams a listing of n entries without holding it.
type endlessListing struct {
	n, sent int
	buf     []byte
}

func (e *endlessListing) Read(p []byte) (int, error) {
	if len(e.buf) == 0 {
		switch {
		case e.sent == 0:
			e.buf = []byte(szFileListHeader1 + "\n" + szFileListHeader2 + "\n")
			e.sent = 1
		case e.sent <= e.n:
			e.buf = []byte(listingLine(fmt.Sprintf("dir/member-%d.bin", e.sent), 100) + "\n")
			e.sent++
		default:
			return 0, io.EOF
		}
	}
	n := copy(p, e.buf)
	e.buf = e.buf[n:]
	return n, nil
}

// The cap is lowered so that the test stays fast under -race; the memory
// bound does not depend on its value.
func TestScan_oversizedListingStopsAtTheCapWithBoundedMemory(t *testing.T) {
	prevMax := maxListedEntries
	maxListedEntries = 200_000
	t.Cleanup(func() { maxListedEntries = prevMax })
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	s := newListSink(1, 1000, 1<<30)
	err := s.scan(&endlessListing{n: 2_000_000})
	runtime.GC()
	runtime.ReadMemStats(&after)
	if !errors.Is(err, errTooManyEntries) {
		t.Fatalf("scan() error = %v, want errTooManyEntries", err)
	}
	if after.HeapAlloc > before.HeapAlloc+64<<20 {
		t.Errorf("heap grew by %d MiB while reading the listing, want it bounded", (after.HeapAlloc-before.HeapAlloc)>>20)
	}
	if len(s.table.skipped.entries) != 1000 {
		t.Errorf("kept %d skipped entries, want 1000", len(s.table.skipped.entries))
	}
}

func TestBatchNames(t *testing.T) {
	names := []string{"a", "b", "c", strings.Repeat("x", 100), "d"}
	got := batchNames(names, 2, 1000)
	if len(got) != 3 || len(got[0]) != 2 || len(got[1]) != 2 || len(got[2]) != 1 {
		t.Errorf("by count: %v", got)
	}
	got = batchNames(names, 100, 50)
	for _, b := range got {
		size := 0
		for _, n := range b {
			size += len(n) + 1
		}
		if size > 50 && len(b) > 1 {
			t.Errorf("batch %v exceeds the byte budget", b)
		}
	}
	var all []string
	for _, b := range got {
		all = append(all, b...)
	}
	if strings.Join(all, ",") != strings.Join(names, ",") {
		t.Errorf("batches lose or reorder names: %v", got)
	}
	if len(batchNames(nil, 2, 10)) != 0 {
		t.Error("no names, no batch")
	}
}

func TestSanitizeOutput(t *testing.T) {
	rlo := string(rune(0x202E))
	in := "ERROR: a\x1b[31m" + rlo + "evil\nline2" + strings.Repeat("z", 5000)
	got := sanitizeOutput(in)
	if len(got) > maxQuotedOutput || strings.ContainsAny(got, "\x1b\n"+rlo) {
		t.Errorf("sanitizeOutput() = %q (%d bytes), want no control or bidi character and a bounded size", got[:60], len(got))
	}
}

func TestRemoveLinkPlaceholders_staysInsideTheOutputFolder(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "link"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "full"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(out, outside)
	if err != nil {
		t.Fatal(err)
	}
	removed := removeLinkPlaceholders(out, []string{"link", rel, "full", "absent"}, slog.New(slog.DiscardHandler))
	if removed != 1 {
		t.Errorf("removed = %d, want only the empty placeholder", removed)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Errorf("a name from 7z's output removed a file outside the output folder: %v", err)
	}
	if _, err := os.Stat(filepath.Join(out, "full")); err != nil {
		t.Error("a file with content must never be removed as a placeholder")
	}
}

func TestAnomalies_areDeduplicatedAndBounded(t *testing.T) {
	lines := make([]string, 0, 5000)
	for i := range 5000 {
		lines = append(lines, listingLine(fmt.Sprintf("m%d\x01", i), 1))
	}
	s := newListSink(1<<20, 10, 1<<30)
	if err := s.scan(strings.NewReader(listing(nil, lines...))); err != nil {
		t.Fatal(err)
	}
	if len(s.anomalies) != 1 {
		t.Errorf("anomalies = %d entries for 5000 booby-trapped members, want 1", len(s.anomalies))
	}
	var list []string
	for i := range 10 * maxAnomalies {
		list = noteAnomaly(list, fmt.Sprintf("kind %d", i))
	}
	if len(list) != maxAnomalies {
		t.Errorf("distinct anomalies kept = %d, want the bound %d", len(list), maxAnomalies)
	}
}

func TestScan_errorsLineUnderTheTableIsAnAnomaly(t *testing.T) {
	for _, tail := range []string{"Errors: 1\n", "ERRORS:\nUnexpected end of archive\n", "Warnings: 1\n"} {
		s := newListSink(1<<20, 10, 1<<30)
		if err := s.scan(strings.NewReader(listing(nil, listingLine("a", 1)) + tail)); err != nil {
			t.Fatal(err)
		}
		if len(s.anomalies) != 1 {
			t.Errorf("tail %q: anomalies = %v, want one (a cut zip still lists and only says so there)", tail, s.anomalies)
		}
	}
}

func TestListSink_aComponentLongerThanANameIsAnAnomalyAndNotSelected(t *testing.T) {
	s := newListSink(1<<20, 10, 1<<30)
	long := "dir/" + strings.Repeat("n", maxNameComponent+1)
	if err := s.scan(strings.NewReader(listing(nil, listingLine("a.txt", 1), listingLine(long, 1)))); err != nil {
		t.Fatal(err)
	}
	if len(s.anomalies) != 1 || !strings.Contains(s.anomalies[0], "component longer than 255") {
		t.Errorf("anomalies = %v, want the long component reported", s.anomalies)
	}
	if len(s.table.selected) != 1 || s.table.selected[0] != "a.txt" {
		t.Errorf("selected = %v, want the long member left out", s.table.selected)
	}
}

func TestListSink_aFolderThatHoldsDataIsAnAnomalyExceptInImageFormats(t *testing.T) {
	folder := func(size int) string {
		return fmt.Sprintf("%-19s %-5s %12d %12d  %s", "2024-01-01 00:00:00", "D....", size, size, "evil.exe")
	}
	folderPacked := func(size, packed int) string {
		return fmt.Sprintf("%-19s %-5s %12d %12d  %s", "2024-01-01 00:00:00", "D....", size, packed, "evil.exe")
	}
	blankFolder := func() string {
		return fmt.Sprintf("%-19s %-5s %12s %12s  %s", "2024-01-01 00:00:00", "D....", "", "", "evil.exe")
	}
	tests := []struct {
		name        string
		archiveType string
		line        string
		wantAnomaly bool
	}{
		{"zip, a folder with data", "zip", folder(10), true},
		{"7z, a folder with data", "7z", folder(10), true},
		{"tar, a folder with data", "tar", folder(10), true},
		{"cab, a folder with data", "Cab", folder(10), true},
		{"arj, a folder with data", "Arj", folder(10), true},
		{"cpio, a folder with data", "Cpio", folder(10), true},
		{"a format 7-Zip may add, a folder with data", "Newfangled", folder(10), true},
		{"no type, a folder with data", "", folder(10), true},
		{"zip, an empty folder", "zip", folder(0), false},
		{"zip, a folder packed in a few bytes of framing", "zip", folderPacked(0, 2), false},
		{"zip, a folder of no size packed in 1 byte", "zip", folderPacked(0, 1), true},
		{"zip, a folder of no size packed in 3 bytes", "zip", folderPacked(0, 3), true},
		{"zip, a folder of no size packed in 16 bytes", "zip", folderPacked(0, 16), true},
		{"zip, a folder that declares a size and packs nothing", "zip", folderPacked(1, 0), true},
		{"7z, a folder of no size packed in 2 bytes: the method is unknown", "7z", folderPacked(0, 2), true},
		{"tar, a folder of no size packed in 2 bytes", "tar", folderPacked(0, 2), true},
		{"xar, a folder with a blank size", "Xar", blankFolder(), false},
		{"7z, an empty folder", "7z", folder(0), false},
		{"tar, an empty folder", "tar", folder(0), false},
		{"no type, an empty folder", "", folder(0), false},
		{"iso, a folder with the size of its record", "Iso", folder(2048), false},
		{"udf, a folder with the size of its record", "Udf", folder(2048), false},
		{"wim, a folder with a size", "wim", folder(64), false},
		{"a name is exact: ISO is not Iso", "ISO", folder(2048), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newListSink(1<<20, 10, 1<<30)
			var header []string
			if tt.archiveType != "" {
				// A comment can forge more Type lines after the real one.
				header = []string{"Path = a", "Type = " + tt.archiveType, "Type = Iso"}
			}
			if err := s.scan(strings.NewReader(listing(header, listingLine("a.txt", 1), tt.line))); err != nil {
				t.Fatal(err)
			}
			got := slices.ContainsFunc(s.anomalies, func(a string) bool { return strings.Contains(a, "folder entry holds data") })
			if got != tt.wantAnomaly {
				t.Errorf("anomalies = %v, want the folder anomaly = %t", s.anomalies, tt.wantAnomaly)
			}
			if wantUnexamined := map[bool]int{true: 1, false: 0}[tt.wantAnomaly]; s.table.unexamined != wantUnexamined {
				t.Errorf("unexamined = %d, want %d", s.table.unexamined, wantUnexamined)
			}
			if len(s.table.selected) != 1 {
				t.Errorf("selected = %v, the folder entry is never selected", s.table.selected)
			}
		})
	}
}

// A Type line with no name is a type seen: a later Type line of a comment cannot
// become the type of the archive.
func TestListSink_anEmptyTypeIsStillTheTypeSeen(t *testing.T) {
	s := newListSink(1<<20, 10, 1<<30)
	if err := s.scan(strings.NewReader(listing([]string{"Path = a", "Type = ", "Type = Iso"}, listingLine("a.txt", 1)))); err != nil {
		t.Fatal(err)
	}
	if s.archiveType != "" || !s.typeSeen {
		t.Errorf("archiveType = %q, seen %t, want the empty first type kept", s.archiveType, s.typeSeen)
	}
}

func TestListSink_onlyAZipCountsItsFoldersForTheWalk(t *testing.T) {
	folder := fmt.Sprintf("%-19s %-5s %12d %12d  %s", "2024-01-01 00:00:00", "D....", 0, 0, "d")
	for archiveType, want := range map[string]int{"zip": 1, "7z": 0, "tar": 0, "Iso": 0, "": 0} {
		s := newListSink(1<<20, 10, 1<<30)
		header := []string{"Path = a"}
		if archiveType != "" {
			header = append(header, "Type = "+archiveType)
		}
		if err := s.scan(strings.NewReader(listing(header, listingLine("a.txt", 1), folder))); err != nil {
			t.Fatal(err)
		}
		if s.table.folders != want {
			t.Errorf("%q: %d folders to walk, want %d", archiveType, s.table.folders, want)
		}
	}
}

func TestTableState_isBomb(t *testing.T) {
	big := extractrule.ZipBombThreshold + 1
	tests := []struct {
		name  string
		table tableState
		want  bool
	}{
		{"nothing", tableState{}, false},
		{"under the threshold, no packed byte", tableState{declared: extractrule.ZipBombThreshold, packedGiven: true}, false},
		{"over the threshold, a ratio over the limit", tableState{declared: big, packed: 1 << 20, packedGiven: true}, true},
		{"over the threshold, a ratio under the limit", tableState{declared: big, packed: big / 2, packedGiven: true}, false},
		{"over the threshold, exactly the ratio", tableState{declared: 100 * (extractrule.ZipBombThreshold/100 + 1), packed: extractrule.ZipBombThreshold/100 + 1, packedGiven: true}, false},
		{"over the threshold, one more than the ratio", tableState{declared: 101 * (extractrule.ZipBombThreshold/100 + 1), packed: extractrule.ZipBombThreshold/100 + 1, packedGiven: true}, true},
		{"over the threshold and no packed byte at all", tableState{declared: big, packedGiven: true}, true},
		{"sizes without a packed size (Cab, Compound, bzip2)", tableState{declared: big}, false},
		{"declared gigabytes while another member packs something", tableState{declared: big, packed: 10, packedGiven: true}, true},
		{"over the threshold, no packed byte, a disk image", tableState{declared: big, packedGiven: true, imageType: true}, false},
		{"a disk image is no bomb even when it gives a packed size", tableState{declared: big, packed: 1 << 20, packedGiven: true, imageType: true}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.table.isBomb(noArchiveCap); got != tt.want {
				t.Errorf("isBomb() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestListSink_theTypeOfTheArchiveDecidesWhetherNoPackedByteIsABomb(t *testing.T) {
	line := fmt.Sprintf("%-19s %-5s %12d %12d  %s", "2024-01-01 00:00:00", "....A", extractrule.ZipBombThreshold+1, 0, "huge.bin")
	for typ, want := range map[string]bool{"zip": true, "7z": true, "": true, "Iso": false, "Udf": false} {
		t.Run("type "+typ, func(t *testing.T) {
			s := newListSink(1<<40, 10, 1<<50)
			var header []string
			if typ != "" {
				header = []string{"Path = a", "Type = " + typ}
			}
			if err := s.scan(strings.NewReader(listing(header, line))); err != nil {
				t.Fatal(err)
			}
			if got := s.table.isBomb(noArchiveCap); got != want {
				t.Errorf("isBomb() = %t, want %t", got, want)
			}
		})
	}
}

func TestTableState_packedText(t *testing.T) {
	tests := []struct {
		name  string
		table tableState
		size  int64
		want  string
	}{
		{"no packed byte, nothing is divided by zero", tableState{declared: 1 << 40}, noArchiveCap, "no packed byte"},
		{"a file larger than the sum leaves it", tableState{declared: 1000, packed: 10}, noArchiveCap, "packed: 10, ratio: 100"},
		{"packed bytes beyond the file are capped", tableState{declared: 1000, packed: 10}, 5, "packed: 5, ratio: 200"},
		{"an empty file leaves nothing packed", tableState{declared: 1000, packed: 10}, 0, "no packed byte"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.table.packedText(tt.size); got != tt.want {
				t.Errorf("packedText() = %q, want %q", got, tt.want)
			}
		})
	}
}

// noArchiveCap is the size of an archive file so large that it caps nothing, for the
// tests of the ratio alone.
const noArchiveCap int64 = math.MaxInt64

// The size read is the one of the archive file at the path, and a file that cannot be
// read is an error, not a clamp that is skipped.
func TestTableState_weighReadsTheSizeOfTheArchiveFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.zip")
	if err := os.WriteFile(path, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	forged := tableState{declared: 10 << 30, packed: 60_000_000_000, packedGiven: true}
	bomb, text, err := forged.weigh(path)
	if err != nil || !bomb || text != "packed: 5, ratio: 2147483648" {
		t.Errorf("weigh() = %t, %q, %v, want a bomb that packs to the 5 bytes of the file", bomb, text, err)
	}
	if _, _, err = forged.weigh(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("weigh() of a file that cannot be read = nil, want an error (fail closed)")
	}
}

// A forged entry that declares more packed bytes than the file holds does not dilute
// the ratio of the others; an honest sum is untouched, and an unknown size leaves it.
func TestTableState_packedBeyondTheArchiveDoesNotDiluteTheRatio(t *testing.T) {
	forged := tableState{declared: 40 * 90_000_000 * 10, packed: 40*90_000 + 60_000_000_000, packedGiven: true}
	tests := []struct {
		name string
		size int64
		want bool
	}{
		{"a file of 5 MB holds no 60 GB", 5_000_000, true},
		{"an archive as large as the packed size claims: no cap", noArchiveCap, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := forged.isBomb(tt.size); got != tt.want {
				t.Errorf("isBomb(%d) = %t, want %t", tt.size, got, tt.want)
			}
		})
	}
}

// The image types are held by max_file_size, the budget and the guard, not by a
// ratio: an empty 10 GiB QCOW2 is 196 KB.
func TestTableState_aDiskImageIsNotABomb(t *testing.T) {
	image := tableState{declared: 10 << 30, packed: 196_768, packedGiven: true, imageType: true}
	if image.isBomb(196_768) {
		t.Error("isBomb() = true for a sparse disk image")
	}
	other := image
	other.imageType = false
	if !other.isBomb(196_768) {
		t.Error("isBomb() = false for the same sizes in an archive that is not an image")
	}
}

func TestAddClamped(t *testing.T) {
	if got := addClamped(math.MaxInt64-1, 10); got != math.MaxInt64 {
		t.Errorf("addClamped() = %d, want the largest int64, not a wrap", got)
	}
	if got := addClamped(2, 3); got != 5 {
		t.Errorf("addClamped() = %d, want 5", got)
	}
}

// A listing that gives no size and no packed size (gzip, bzip2) is no bomb: its
// members weigh the largest a member may be, and pack to nothing the listing says.
func TestListSink_aListingWithNoSizeIsNoBomb(t *testing.T) {
	line := fmt.Sprintf("%-19s %-5s %12s %12s  %s", "2024-01-01 00:00:00", "....A", "", "", "data")
	s := newListSink(1<<62, 10, 1<<62)
	if err := s.scan(strings.NewReader(listing([]string{"Path = a", "Type = bzip2"}, line))); err != nil {
		t.Fatal(err)
	}
	if s.table.isBomb(noArchiveCap) {
		t.Errorf("isBomb() = true for a bzip2 that lists no size, table %+v", s.table)
	}
}

// A solid block is listed with its packed size on its first member, which may be over
// the size limit: that packed size counts for the members that follow. With a block
// that packs to a few bytes they are a bomb; with a block that packs to what the first
// member weighs, they are not.
func TestListSink_thePackedSizeOfAMemberOverTheLimitStillCounts(t *testing.T) {
	line := func(size, packed int64, name string) string {
		return fmt.Sprintf("%-19s %-5s %12d %12d  %s", "2024-01-01 00:00:00", "....A", size, packed, name)
	}
	const limit = 5 << 30
	for name, tt := range map[string]struct {
		packed int64
		bomb   bool
	}{
		"a block of zeros": {5000, true},
		"an honest block":  {8 << 30, false},
	} {
		t.Run(name, func(t *testing.T) {
			s := newListSink(limit, 10, 1<<50)
			rows := listing([]string{"Path = a", "Type = 7z"}, line(8<<30, tt.packed, "first.bin"), line(4<<30, 0, "second.bin"))
			if err := s.scan(strings.NewReader(rows)); err != nil {
				t.Fatal(err)
			}
			if got := s.table.isBomb(noArchiveCap); got != tt.bomb {
				t.Errorf("isBomb() = %t, want %t, table %+v", got, tt.bomb, s.table)
			}
		})
	}
	only := newListSink(limit, 10, 1<<50)
	if err := only.scan(strings.NewReader(listing([]string{"Path = a", "Type = 7z"}, line(4<<30, 0, "second.bin")))); err != nil {
		t.Fatal(err)
	}
	if !only.table.isBomb(noArchiveCap) {
		t.Errorf("isBomb() = false for 4 GiB declared and no packed byte at all, table %+v", only.table)
	}
}

// Cab and Compound (MSI, .doc, .xls) list the size of a member and leave its packed
// size blank, which is not a packed size of 0: a large legitimate file of those is no
// bomb, where a zip that says 0 is.
func TestListSink_aBlankPackedSizeIsNotAPackedSizeOfZero(t *testing.T) {
	const size = 4 << 30 // over extractrule.ZipBombThreshold, with a limit that lets it count
	blank := fmt.Sprintf("%-19s %-5s %12d %12s  %s", "2024-01-01 00:00:00", "....A", size, "", "big.msi")
	zero := fmt.Sprintf("%-19s %-5s %12d %12d  %s", "2024-01-01 00:00:00", "....A", size, 0, "big.bin")
	noSize := fmt.Sprintf("%-19s %-5s %12s %12d  %s", "2024-01-01 00:00:00", "....A", "", 0, "data")
	for _, tt := range []struct {
		typ  string
		rows []string
		want bool
	}{
		{"zip", []string{noSize}, false},
		{"Cab", []string{blank}, false},
		{"Compound", []string{blank}, false},
		{"Compound", []string{blank, blank, blank}, false},
		{"7z", []string{blank}, false},
		{"zip", []string{blank}, false},
		{"zip", []string{zero}, true},
		{"7z", []string{zero}, true},
		{"Cab", []string{zero}, true},
		{"zip", []string{blank, zero}, true},
	} {
		t.Run(fmt.Sprintf("%s, %d row(s), %s", tt.typ, len(tt.rows), map[bool]string{true: "bomb", false: "no bomb"}[tt.want]), func(t *testing.T) {
			s := newListSink(1<<40, 10, 1<<50)
			if err := s.scan(strings.NewReader(listing([]string{"Path = a", "Type = " + tt.typ}, tt.rows...))); err != nil {
				t.Fatal(err)
			}
			if got := s.table.isBomb(noArchiveCap); got != tt.want {
				t.Errorf("isBomb() = %t, want %t, table %+v", got, tt.want, s.table)
			}
		})
	}
}

// The message of a bomb gives the sizes the decision rests on.
func TestExtract_theMessageOfABombGivesTheSizes(t *testing.T) {
	line := fmt.Sprintf("%-19s %-5s %12d %12d  %s", "2024-01-01 00:00:00", "....A", extractrule.ZipBombThreshold+1, 0, "huge.bin")
	s := newListSink(1<<40, 10, 1<<50)
	if err := s.scan(strings.NewReader(listing([]string{"Path = a", "Type = zip"}, line))); err != nil {
		t.Fatal(err)
	}
	if !s.table.isBomb(noArchiveCap) || s.table.declared != extractrule.ZipBombThreshold+1 || s.table.packed != 0 {
		t.Errorf("table = %+v", s.table)
	}
}

// A number that does not fit its column of 12 characters pushes the columns that
// follow: the line is refused, never read as other numbers and a shorter name.
func TestParse7ZFileListLine_aNumberThatOverflowsItsColumn(t *testing.T) {
	line := func(size, packed, name string) string {
		return fmt.Sprintf("%-19s %-5s %12s %12s  %s", "2024-01-01 00:00:00", "....A", size, packed, name)
	}
	for name, tt := range map[string]struct {
		size, packed string
		overflow     bool
	}{
		"12 digits":               {"999999999999", "1", false},
		"13 digits":               {"1000000000000", "1", true},
		"2^50":                    {"1125899906842624", "10", true},
		"2^63-1":                  {"9223372036854775807", "10", true},
		"2^64":                    {"18446744073709551616", "10", true},
		"a packed size, 13":       {"10", "1000000000000", true},
		"a packed size, 2^50":     {"10", "1125899906842624", true},
		"both":                    {"1000000000000", "1000000000000", true},
		"blank columns":           {"", "", false},
		"a sign, within":          {"-1", "-1", false},
		"a text that is too long": {"abcdefghijklm", "1", true},
	} {
		t.Run(name, func(t *testing.T) {
			fp, err := parse7ZFileListLine(line(tt.size, tt.packed, "member.bin"))
			if tt.overflow {
				if !errors.Is(err, errColumnOverflow) {
					t.Errorf("parse7ZFileListLine() = %+v, %v, want errColumnOverflow", fp, err)
				}
				return
			}
			if err != nil || fp.Name != "member.bin" {
				t.Errorf("parse7ZFileListLine() = %+v, %v, want the member read", fp, err)
			}
		})
	}
}

// The listing of a table whose line overflows is refused, as a listing that is not
// what 7-Zip prints.
func TestListSink_aSizeThatOverflowsItsColumnIsABadListing(t *testing.T) {
	line := fmt.Sprintf("%-19s %-5s %12s %12s  %s", "2024-01-01 00:00:00", "....A", "1125899906842624", "10", "huge.bin")
	err := newListSink(1<<62, 10, 1<<62).scan(strings.NewReader(listing([]string{"Path = a", "Type = zip"}, line)))
	if !errors.Is(err, errBadListing) || !errors.Is(err, errColumnOverflow) {
		t.Errorf("scan() = %v, want errBadListing wrapping errColumnOverflow", err)
	}
}

// bigLine is a listing line of a member of size bytes that packs to packed bytes.
func bigLine(name string, size, packed int64) string {
	return fmt.Sprintf("%-19s %-5s %12d %12d  %s", "2024-01-01 00:00:00", "....A", size, packed, name)
}

// A member over the size limit is weighed by the bomb rule up to the limit, as what
// the archive claims it decompresses to (E-7).
func TestListSink_aMemberOverTheLimitIsWeighedUpToTheLimit(t *testing.T) {
	line := bigLine("over.bin", 8<<30, 10)
	s := newListSink(5<<30, 10, 1<<50)
	if err := s.scan(strings.NewReader(listing([]string{"Path = a", "Type = zip"}, line))); err != nil {
		t.Fatal(err)
	}
	if !s.table.isBomb(noArchiveCap) || s.table.declared != 5<<30 {
		t.Errorf("table = %+v, want 5 GiB declared and a bomb", s.table)
	}
}

func TestListSink_aMemberOverTheLimitUnderTheRatioIsSkipped(t *testing.T) {
	line := bigLine("over.bin", 8<<30, 100<<20)
	s := newListSink(5<<30, 10, 1<<50)
	if err := s.scan(strings.NewReader(listing([]string{"Path = a", "Type = zip"}, line))); err != nil {
		t.Fatal(err)
	}
	tb := &s.table
	if tb.isBomb(noArchiveCap) || tb.declared != 5<<30 || len(tb.selected) != 0 || tb.skipped.count != 1 || tb.skipped.entries[0].Reason != datamodel.NotAnalyzedExtractLimit {
		t.Errorf("table = %+v, want 5 GiB declared, no bomb and over.bin skipped as extract-limit", tb)
	}
}

func TestExtract_aMemberOverTheBudgetAtABombRatioIsRefusedAtTheListing(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "extracted")
	list := listing(nil, bigLine("over.bin", 8<<30, 10), listingLine("small.txt", 3))
	sze := scriptFor(t, list, "touch "+marker, filepath.Join(t.TempDir(), "args"))
	res, err := sze.extract(t.Context(), fakeArchive(t), t.TempDir(), nil, plugins.ExtractLimits{MaxFileSize: 5 << 30, MaxFiles: 10, MaxTotalSize: 5 << 30})
	if err != nil || !res.dataFailure || len(res.anomalies) != 1 || !strings.HasPrefix(res.anomalies[0], zipBombAnomaly) || res.skipped.count != 0 {
		t.Fatalf("extract() = anomalies %v, data failure %t, skipped %+v, %v; want a bomb", res.anomalies, res.dataFailure, res.skipped.entries, err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("7z was asked to extract a member of a bomb")
	}
}

// In a solid archive only the first member of a block gives its packed size: the
// members that follow have it blank. They are declared all the same, and the packed
// size of the first, over the size limit, is what they are held to.
func TestListSink_theMembersOfASolidBlockThatGiveNoPackedSizeAreDeclared(t *testing.T) {
	first := fmt.Sprintf("%-19s %-5s %12d %12d  %s", "2024-01-01 00:00:00", "....A", int64(8<<30), 5000, "first.bin")
	blank := func(name string) string {
		return fmt.Sprintf("%-19s %-5s %12d %12s  %s", "2024-01-01 00:00:00", "....A", int64(1<<30), "", name)
	}
	rows := listing([]string{"Path = a", "Type = 7z"}, first, blank("a.bin"), blank("b.bin"), blank("c.bin"), blank("d.bin"))
	s := newListSink(5<<30, 10, 1<<50)
	if err := s.scan(strings.NewReader(rows)); err != nil {
		t.Fatal(err)
	}
	if s.table.declared != 9<<30 || s.table.packed != 5000 || !s.table.isBomb(noArchiveCap) {
		t.Errorf("table = %+v, want 5 GiB declared by the first member and 4 GiB by the ones with no packed size, 5000 packed, and a bomb", s.table)
	}
}

// fakeArchive is the path of a file of 1 MiB, for the tests whose 7-Zip is a stub:
// the size of the archive file is read to weigh the listing, and the file must exist.
func fakeArchive(t *testing.T) string {
	t.Helper()
	return fakeArchiveNamed(t, "archive.7z")
}

// fakeArchiveNamed is fakeArchive under the name the test wants in the reports.
func fakeArchiveNamed(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 1<<20); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSanitizeOutput_hiddenRunes(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"soft hyphen", "a\u00adb", "ab"},
		{"zero width joiner", "a\u200db", "ab"},
		{"tag character", "a\U000e0041b", "ab"},
		{"variation selector", "a\ufe0fb", "ab"},
		{"filler", "a\u3164b", "ab"},
		{"line feed is a separator", "a\nb", "a | b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sanitizeOutput(tt.in); got != tt.want {
				t.Errorf("sanitizeOutput(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
