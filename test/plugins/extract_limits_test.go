//go:build linux && (e2e || e2e_plugins)

package plugins

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

// zeroReader reads zeros for ever.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// bombZip is a ZIP of one member of size zeros: tiny, and it inflates to size.
func bombZip(t *testing.T, size int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("zeros.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.CopyN(w, zeroReader{}, size); err != nil {
		t.Fatal(err)
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// bombGzip is a gzip of size zeros.
func bombGzip(t *testing.T, size int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := io.CopyN(gz, zeroReader{}, size); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Archives built to exhaust the extraction (a ZIP and a gzip that inflate
// to far more than the limit) are not extracted past the limit, are not
// delivered, and stay in INPUT with an error in the report.
func TestE2E_extractionBombsAreStopped(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		make func(*testing.T, int64) []byte
	}{
		{name: "bomb.zip", make: bombZip},
		{name: "bomb.gz", make: bombGzip},
	} {
		t.Run(tt.name, func(t *testing.T) {
			harness.Run(t, harness.Scenario{
				Plugins: map[string]map[string]any{"extract": nil},
				Config:  map[string]any{"recursive_extract_max_size": "4MiB"},
				Files:   []harness.File{{Path: tt.name, Content: tt.make(t, 64<<20)}},
				Want: map[string]harness.Outcome{
					tt.name: {In: harness.Input, Error: "left out by the limits of the extraction"},
				},
			})
		})
	}
}

// maxWorkBytes bounds what the work directory may hold at any moment while an
// archive that forges a bomb is judged: the embedded 7-Zip it holds is a few
// MiB, a bomb written out would be gigabytes.
const maxWorkBytes = 64 << 20

// sizeWatch samples the size of a folder from its start to its stop, so that a
// file written and removed within one judgment is still seen.
type sizeWatch struct {
	max  atomic.Int64
	mu   sync.Mutex
	err  error
	quit chan struct{}
	done chan struct{}
	once sync.Once
}

// watchSize samples the work directory of the run every 50 ms until stop or the end of the test.
func watchSize(t *testing.T, in *harness.Instance) *sizeWatch {
	t.Helper()
	w := &sizeWatch{quit: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(w.done)
		for {
			size, err := treeSize(in.Work)
			switch {
			case err != nil:
				w.mu.Lock()
				if w.err == nil {
					w.err = err
				}
				w.mu.Unlock()
			case size > w.max.Load():
				w.max.Store(size)
			}
			select {
			case <-w.quit:
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
	t.Cleanup(func() { _, _ = w.stop() })
	return w
}

// stop ends the sampling and returns the largest size seen, and the first
// failure of the walk if any.
func (w *sizeWatch) stop() (largest int64, err error) {
	w.once.Do(func() { close(w.quit) })
	<-w.done
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.max.Load(), w.err
}

// assertNoBigWrite fails when the work directory was ever bigger than
// maxWorkBytes, when it could not be measured, or when nothing was ever seen
// there (the sampling would then prove nothing).
func assertNoBigWrite(t *testing.T, w *sizeWatch) {
	t.Helper()
	largest, err := w.stop()
	if err != nil {
		t.Errorf("the work directory could not be measured: %v", err)
	}
	if largest == 0 {
		t.Error("nothing was ever seen in the work directory: the sampling proves nothing")
	}
	if largest > maxWorkBytes {
		t.Errorf("the work directory held %d bytes at some point: the archive was written out", largest)
	}
}

// A solid 7z whose first member is larger than the remaining
// recursive_extract_max_size and made of zeros (23 KB packed for 150 MiB) is
// left out by the limits of the extraction: it stays in INPUT in error and the
// member is not written out. It is not called a bomb: its members within the
// budget do not declare 3 GB.
func TestE2E_aSolidSevenZipWithAHugeFirstMemberIsLeftOutAndNotWrittenOut(t *testing.T) {
	tests := []struct {
		name   string
		size   int64
		budget string
	}{
		{name: "a first member of 150 MiB of zeros, recursive_extract_max_size 100 MiB", size: 150 << 20, budget: "100MiB"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gm := gmalware.New(t)
			in := harness.Start(t, gm, harness.Options{Plugins: map[string]map[string]any{"extract": nil}, Config: map[string]any{"recursive_extract_max_size": tt.budget}})
			work := watchSize(t, in)
			bin := sevenZip(t)
			src := t.TempDir()
			f, err := os.OpenFile(filepath.Clean(filepath.Join(src, "a-zeros.bin")), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if err = f.Truncate(tt.size); err != nil {
				t.Fatal(err)
			}
			if err = f.Close(); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(src, "b-small.txt"), []byte(strings.Repeat("a small member after the bomb ", 40)), 0o600); err != nil {
				t.Fatal(err)
			}
			archivePath := filepath.Join(t.TempDir(), "bomb.7z")
			if out, runErr := harness.RunCommand(src, bin, "a", "-t7z", "-ms=on", archivePath, "a-zeros.bin", "b-small.txt"); runErr != nil {
				t.Fatalf("cannot build the archive: %v\n%s", runErr, out)
			}
			archive, err := os.ReadFile(filepath.Clean(archivePath))
			if err != nil {
				t.Fatal(err)
			}
			path := in.Drop(t, "bomb.7z", archive)
			in.StaysInInput(t, path, archive, 0)
			in.WaitFor(t, "the report to say the member was left out by the limits of the extraction", func() bool {
				return slices.ContainsFunc(in.ReportsOf(t, archive), func(e datamodel.Report) bool {
					return strings.Contains(e.Error, "left out by the limits of the extraction")
				})
			})
			assertNoBigWrite(t, work)
		})
	}
}

// The members the limits of the extraction leave out follow too_big:
// under error the archive stays in INPUT, under pass it is delivered with them
// listed, under mitigate it is quarantined as too big. The members are a member
// over max_file_size, the members beyond the total size, 1490
// members beyond a budget of 10 (the list capped), every member of an archive
// (delivered with nothing analyzed but its list) and a nested zip whose only
// member is too big. Mirrors
// TestPipeline_realMembersLeftOutFollowTooBig,
// TestExtractFile_budgetInFilesIsExactAndTheRestIsReportedExtractLimit,
// TestRecursiveExtract_membersLeftOutByTheLimitsFollowTheTooBigPolicy,
// TestRecursiveExtract_anArchiveWhoseMembersAreAllLeftOutEndsWithTheList and
// TestRecursiveExtract_aSubArchiveWithEveryMemberLeftOutEndsTheParent.
func TestE2E_membersLeftOutByTheLimitsFollowTooBig(t *testing.T) {
	t.Parallel()
	big := make([]byte, 8000)
	tiny := make([]harness.File, 0, 1500)
	tinyContents := map[string]string{}
	for i := range 1500 {
		name := fmt.Sprintf("m%04d.txt", i)
		tiny = append(tiny, harness.File{Path: name, Content: []byte("tiny")})
		tinyContents[name] = "tiny"
	}
	leftOut := harness.Outcome{In: harness.Input, Error: "left out by the limits of the extraction"}
	// max_file_size bounds only what is submitted: a member over it is extracted,
	// then refused.
	tooBig := harness.Outcome{In: harness.Input, Error: "file is too big to be analyzed"}
	for _, tt := range []struct {
		name    string
		limits  map[string]any
		file    harness.File
		held    harness.Outcome
		pass    harness.Outcome
		members map[string]harness.Outcome
	}{
		{
			name:   "a member over max_file_size",
			limits: map[string]any{"max_file_size": "2KiB"},
			file: archive(t, "a.zip", zipOf,
				harness.File{Path: "small.txt", Content: []byte(strings.Repeat("a small member ", 20))},
				harness.File{Path: "big.bin", Content: big},
			),
			held: tooBig,
			pass: harness.Outcome{In: harness.Output, NotAnalyzedMembers: &harness.MemberList{Reason: datamodel.NotAnalyzedTooBig, Count: 1, Includes: "big.bin"}},
		},
		{
			name:   "members over recursive_extract_max_size",
			limits: map[string]any{"recursive_extract_max_size": "400B"},
			file: archive(t, "a.zip", zipOf,
				harness.File{Path: "a.bin", Content: bytes.Repeat([]byte("a"), 300)},
				harness.File{Path: "b.bin", Content: bytes.Repeat([]byte("b"), 300)},
				harness.File{Path: "c.bin", Content: bytes.Repeat([]byte("c"), 300)},
			),
			held: leftOut,
			pass: harness.Outcome{In: harness.Output, NotAnalyzedMembers: &harness.MemberList{Reason: datamodel.NotAnalyzedExtractLimit, Count: 2}},
		},
		{
			name:   "1500 members for a budget of 10 files, the list capped",
			limits: map[string]any{"recursive_extract_max_files": 10},
			file:   harness.File{Path: "a.zip", Content: zipOf(t, tinyContents), Members: tiny},
			held:   leftOut,
			pass: harness.Outcome{In: harness.Output, NotAnalyzedMembers: &harness.MemberList{Reason: datamodel.NotAnalyzedExtractLimit, Count: 1490}, Entry: func(e datamodel.Report) string {
				if len(e.NotAnalyzedExtractedFiles) != datamodel.MaxListedSubfiles {
					return fmt.Sprintf("%d members listed, want %d", len(e.NotAnalyzedExtractedFiles), datamodel.MaxListedSubfiles)
				}
				return ""
			}},
			members: map[string]harness.Outcome{"a.zip/m0000.txt": {Submissions: 10}},
		},
		{
			name:   "every member over max_file_size",
			limits: map[string]any{"max_file_size": "2KiB"},
			file: archive(t, "a.zip", zipOf,
				harness.File{Path: "big1.bin", Content: big},
				harness.File{Path: "big2.bin", Content: append(bytes.Clone(big), 1)},
			),
			held: tooBig,
			pass: harness.Outcome{In: harness.Output, NotAnalyzedMembers: &harness.MemberList{Reason: datamodel.NotAnalyzedTooBig, Count: 2}},
		},
		{
			name:   "a nested zip whose only member is too big",
			limits: map[string]any{"max_file_size": "2KiB"},
			file: archive(t, "outer.zip", zipOf,
				harness.File{Path: "ok.txt", Content: []byte(strings.Repeat("a member beside a nested zip ", 20))},
				archive(t, "b.zip", zipOf, harness.File{Path: "big.bin", Content: big}),
			),
			held: tooBig,
			pass: harness.Outcome{In: harness.Output, NotAnalyzedMembers: &harness.MemberList{Reason: datamodel.NotAnalyzedTooBig, Count: 1, Includes: "b.zip/big.bin"}},
		},
	} {
		for _, value := range []string{"error", "pass", "mitigate"} {
			t.Run(tt.name+"/"+value, func(t *testing.T) {
				policy := map[string]any{"too_big": value}
				want := map[string]harness.Outcome{tt.file.Path: tt.pass}
				switch value {
				case "error":
					want[tt.file.Path] = tt.held
				case "mitigate":
					want[tt.file.Path] = harness.Outcome{In: harness.Quarantine, Malware: datamodel.TooBig}
				}
				// Under error the archive is held before its members are analyzed.
				if value != "error" {
					maps.Copy(want, tt.members)
				}
				harness.Run(t, harness.Scenario{
					Plugins: map[string]map[string]any{"extract": nil},
					Config:  harness.MergeMaps(map[string]any{"unanalyzable_policy": policy}, tt.limits),
					Files:   []harness.File{tt.file},
					Want:    want,
				})
			})
		}
	}
}

// A docx, a jar or an apk over the check limits (10,001 entries) is
// analyzed whole and delivered as a plain file, under the default policies. It
// counts as analyzed, and its members are listed as not analyzed for the
// extract limit, with the exact count.
func TestE2E_anOverLimitDocumentIsDeliveredWithItsMembersUnchecked(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		kinds []string
	}{
		{name: "a docx, a jar and an apk", kinds: []string{"docx", "jar", "apk"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := harness.Scenario{
				Plugins: map[string]map[string]any{"extract": nil},
				Want:    map[string]harness.Outcome{},
			}
			docs := map[string][]byte{}
			for _, kind := range tt.kinds {
				doc := bigDocument(t, kind, "delivered "+kind, overLimitEntries, false)
				names := entryNamesOf(t, doc)
				docs[kind] = doc
				s.Files = append(s.Files, harness.File{Path: "big." + kind, Content: doc})
				s.Want["big."+kind] = harness.Outcome{
					In:                 harness.Output,
					SubmittedAs:        []string{"big." + kind},
					ServiceVerdict:     harness.Given,
					NotAnalyzedMembers: &harness.MemberList{Reason: datamodel.NotAnalyzedExtractLimit, Count: overLimitEntries},
					Entry: func(e datamodel.Report) string {
						return strings.Join(overLimitViolations(e, overLimitEntries, names), "; ")
					},
				}
			}
			in := harness.Run(t, s)
			for kind, doc := range docs {
				if n := len(in.ReportsOf(t, doc)); n != 1 {
					t.Errorf("%s: %d report entries for the document, want 1", kind, n)
				}
			}
		})
	}
}

// A detection on an over-limit document still quarantines it: it never
// reaches OUTPUT, and its report lists no unchecked member, as the detection
// is the outcome.
func TestE2E_anOverLimitDocumentThatIsMalwareIsQuarantined(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		scenario harness.Scenario
	}{
		{
			name: "a detected docx",
			scenario: harness.Scenario{
				Plugins: map[string]map[string]any{"extract": nil},
				Files: []harness.File{
					{Path: "bad.docx", Content: bigDocument(t, "docx", "malicious", overLimitEntries, false), Verdict: harness.Malicious},
				},
				Want: map[string]harness.Outcome{
					"bad.docx": {In: harness.Quarantine, Malware: datamodel.MalwareDetected, NotAnalyzedMembers: harness.NoMembers()},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			harness.Run(t, tt.scenario)
		})
	}
}

// The relief is for documents only. An ordinary zip over the limits is
// still left out and held in INPUT, whatever its entries; a document of the
// same run is delivered, so the difference is the type, not the load.
func TestE2E_anOrdinaryZipOverTheLimitsIsStillHeld(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		scenario harness.Scenario
	}{
		{
			name: "a zip and a docx of 10,001 entries",
			scenario: harness.Scenario{
				Plugins: map[string]map[string]any{"extract": nil},
				Files: []harness.File{
					{Path: "big.zip", Content: bigPlainZip(t, "ordinary", overLimitEntries)},
					{Path: "ctl.docx", Content: bigDocument(t, "docx", "control", overLimitEntries, false)},
				},
				Want: map[string]harness.Outcome{
					"big.zip":  {In: harness.Input, Error: "left out by the limits of the extraction", NotAnalyzedMembers: harness.NoMembers()},
					"ctl.docx": {In: harness.Output, NotAnalyzedMembers: &harness.MemberList{Reason: datamodel.NotAnalyzedExtractLimit}},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			harness.Run(t, tt.scenario)
		})
	}
}

// randomBytes is incompressible and reproducible.
func randomBytes(t *testing.T, n int, seed byte) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.NewChaCha8([32]byte{seed}).Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// mib is one MiB.
const mib = 1 << 20

// stored packs the members as a ZIP of stored members.
func stored(t *testing.T, members map[string]string) []byte {
	t.Helper()
	entries := make([]rawEntry, 0, len(members))
	for name, data := range members {
		entries = append(entries, rawEntry{name: name, data: data})
	}
	slices.SortFunc(entries, func(x, y rawEntry) int { return strings.Compare(x.name, y.name) })
	return rawZip{entries: entries}.bytes()
}

// max_file_size bounds what is submitted, not what is extracted. A nested
// archive above max_file_size is opened and the detected sample inside it is
// analyzed: the outer archive is quarantined. A member that is not an archive
// and is above max_file_size is still too big: with the default policy (error)
// the archive stays in INPUT.
func TestE2E_aMemberAboveMaxFileSize(t *testing.T) {
	bad := harness.File{Path: "a-bad.bin", Content: []byte(strings.Repeat("a sample inside a nested archive above max_file_size ", 40)), Verdict: harness.Malicious}
	pad1 := harness.File{Path: "pad1.bin", Content: randomBytes(t, 768<<10, 1)}
	pad2 := harness.File{Path: "pad2.bin", Content: randomBytes(t, 768<<10, 3)}
	inner := archive(t, "inner.zip", stored, bad, pad1, pad2)
	if len(inner.Content) <= mib {
		t.Fatalf("inner is %d bytes, want more than 1MiB", len(inner.Content))
	}
	tests := []struct {
		name     string
		scenario harness.Scenario
	}{
		{
			name: "a nested archive is opened",
			scenario: harness.Scenario{
				Plugins: map[string]map[string]any{"extract": nil},
				Config:  map[string]any{"max_file_size": "1MiB"},
				Files: []harness.File{
					archive(t, "outer.zip", stored, inner),
				},
				Want: map[string]harness.Outcome{
					"outer.zip":                     {In: harness.Quarantine, Malware: datamodel.MalwareDetected},
					"outer.zip/inner.zip/a-bad.bin": {ServiceVerdict: harness.Given},
				},
			},
		},
		{
			name: "a member that is not an archive is too big",
			scenario: harness.Scenario{
				Plugins: map[string]map[string]any{"extract": nil},
				Config:  map[string]any{"max_file_size": "1MiB"},
				Files: []harness.File{
					archive(t, "outer.zip", stored, harness.File{Path: "big.bin", Content: randomBytes(t, 2*mib, 2)}),
				},
				Want: map[string]harness.Outcome{
					"outer.zip": {In: harness.Input, Error: "first: big.bin: file is too big to be analyzed: size 2 MiB exceeds max_file_size 1 MiB"},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			harness.Run(t, tt.scenario)
		})
	}
}
