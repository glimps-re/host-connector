//go:build linux

package scanner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

func TestSettleExtraction_namesSizesAndMerges(t *testing.T) {
	out := t.TempDir()
	a := putFile(t, out, "a.bin", "aaaa")
	putFile(t, out, filepath.Join("sub", "b.bin"), "bb")
	symlinkOrSkip(t, "a.bin", filepath.Join(out, "l"))
	pluginLink := datamodel.NotAnalyzedFile{FileName: "p", Reason: datamodel.NotAnalyzedSymlink}
	pluginSkip := datamodel.NotAnalyzedFile{FileName: "s", Reason: datamodel.NotAnalyzedExtractLimit}
	got, err := settleExtraction(out, testLimits, plugins.Extraction{
		Size:         1 << 40,
		Files:        []string{a, filepath.Join("sub", "b.bin"), filepath.Join(out, "l"), filepath.Join(out, "sub")},
		Links:        []datamodel.NotAnalyzedFile{pluginLink},
		LinksCount:   5,
		Skipped:      []datamodel.NotAnalyzedFile{pluginSkip},
		SkippedCount: 1,
	})
	if err != nil {
		t.Fatalf("settleExtraction() error = %v", err)
	}
	if want := []string{a, filepath.Join(out, "sub", "b.bin")}; !slices.Equal(got.Files, want) {
		t.Errorf("Files = %v, want %v", got.Files, want)
	}
	if got.Size != 6 {
		t.Errorf("Size = %d, want 6: measured, not the extractor's", got.Size)
	}
	if len(got.Links) != 2 || got.Links[0] != pluginLink || got.Links[1].FileName != "l" || got.LinksCount != 6 {
		t.Errorf("Links = %+v (count %d), want the extractor's then l, count 6", got.Links, got.LinksCount)
	}
	if !slices.Equal(got.Skipped, []datamodel.NotAnalyzedFile{pluginSkip}) || got.SkippedCount != 1 {
		t.Errorf("Skipped = %+v (count %d), want the extractor's only", got.Skipped, got.SkippedCount)
	}
}

func TestSettleExtraction_budget(t *testing.T) {
	tests := map[string]struct {
		limits      plugins.ExtractLimits
		wantKept    []string
		wantSkipped []string
	}{
		"within":       {limits: testLimits, wantKept: []string{"a", "b", "c"}},
		"total size":   {limits: plugins.ExtractLimits{MaxFileSize: 100, MaxFiles: 10, MaxTotalSize: 7}, wantKept: []string{"a", "c"}, wantSkipped: []string{"b"}},
		"member size":  {limits: plugins.ExtractLimits{MaxFileSize: 4, MaxFiles: 10, MaxTotalSize: 100}, wantKept: []string{"a", "c"}, wantSkipped: []string{"b"}},
		"no byte left": {limits: plugins.ExtractLimits{MaxFileSize: 100, MaxFiles: 10}, wantSkipped: []string{"a", "b", "c"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			out := t.TempDir()
			files := []string{putFile(t, out, "a", "aaaa"), putFile(t, out, "b", "bbbbb"), putFile(t, out, "c", "ccc")}
			got, err := settleExtraction(out, tt.limits, plugins.Extraction{Files: files})
			if err != nil {
				t.Fatalf("settleExtraction() error = %v", err)
			}
			kept := make([]string, 0, len(got.Files))
			for _, f := range got.Files {
				kept = append(kept, filepath.Base(f))
			}
			skipped := make([]string, 0, len(got.Skipped))
			for _, s := range got.Skipped {
				if s.Reason != datamodel.NotAnalyzedExtractLimit || s.Size <= 0 {
					t.Errorf("skipped %+v, want extract-limit with its size", s)
				}
				skipped = append(skipped, s.FileName)
				if _, statErr := os.Lstat(filepath.Join(out, s.FileName)); !errors.Is(statErr, os.ErrNotExist) {
					t.Errorf("skipped %s still on disk: %v", s.FileName, statErr)
				}
			}
			if !slices.Equal(kept, tt.wantKept) || !slices.Equal(skipped, tt.wantSkipped) || got.SkippedCount != len(tt.wantSkipped) {
				t.Errorf("kept %v, skipped %v (count %d), want %v and %v", kept, skipped, got.SkippedCount, tt.wantKept, tt.wantSkipped)
			}
		})
	}
}

func TestSettleExtraction_theRootFolderAndRepeatedFoldersFitTheBudget(t *testing.T) {
	out := t.TempDir()
	files := make([]string, 0, 7)
	files = append(files, "./", out, "d", "d")
	for _, name := range []string{"d/a", "d/b", "d/c"} {
		files = append(files, putFile(t, out, filepath.FromSlash(name), name))
	}
	got, err := settleExtraction(out, plugins.ExtractLimits{MaxFileSize: 100, MaxFiles: 3, MaxTotalSize: 100}, plugins.Extraction{Files: files})
	if err != nil || len(got.Files) != 3 || got.SkippedCount != 0 {
		t.Errorf("settleExtraction() = %+v, %v, want the 3 members and nothing skipped", got, err)
	}
}

func TestSettleExtraction_aListPastTheSlackIsOverTheBudget(t *testing.T) {
	out := t.TempDir()
	a := putFile(t, out, "a", "a")
	files := make([]string, 2*3+maxDirSlackOracle+1)
	for i := range files {
		files[i] = a
	}
	got, err := settleExtraction(out, plugins.ExtractLimits{MaxFileSize: 100, MaxFiles: 3, MaxTotalSize: 100}, plugins.Extraction{Files: files})
	if err != nil || len(got.Files) != 0 || got.SkippedCount != 1 || got.Skipped[0].FileName != unlistedMembers {
		t.Errorf("settleExtraction() = %+v, %v, want overBudget", got, err)
	}
	if left, readErr := os.ReadDir(out); readErr != nil || len(left) != 0 {
		t.Errorf("left in the output: %v, %v", left, readErr)
	}
}

func TestSettleExtraction_aListAtTheSlackIsNotOverTheBudget(t *testing.T) {
	out := t.TempDir()
	dir := filepath.Join(out, "d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	files := []string{putFile(t, out, "a", "a"), putFile(t, out, "b", "b"), putFile(t, out, "c", "c")}
	for len(files) < 2*3+maxDirSlackOracle {
		files = append(files, dir)
	}
	got, err := settleExtraction(out, plugins.ExtractLimits{MaxFileSize: 100, MaxFiles: 3, MaxTotalSize: 100}, plugins.Extraction{Files: files})
	if err != nil || len(got.Files) != 3 || got.SkippedCount != 0 {
		t.Errorf("settleExtraction() = %+v, %v, want 3 files and nothing skipped at the slack", got, err)
	}
}

// maxDirSlackOracle is the slack of the extract plugin, written down
// independently of extractrule.
const maxDirSlackOracle = 1000

func TestEnforceBudget_files(t *testing.T) {
	for name, maxFiles := range map[string]int{"two": 2, "none": 0, "negative": -1} {
		t.Run(name, func(t *testing.T) {
			out := t.TempDir()
			members := []settledMember{{location: putFile(t, out, "a", "a"), size: 1}, {location: putFile(t, out, "b", "b"), size: 1}, {location: putFile(t, out, "c", "c"), size: 1}}
			kept, skipped, count, reached, err := enforceBudget(out, members, plugins.ExtractLimits{MaxFileSize: 100, MaxFiles: maxFiles, MaxTotalSize: 100})
			want := max(maxFiles, 0)
			if err != nil || len(kept) != want || len(skipped) != 3-want || count != 3-want || reached != (plugins.LimitsReached{Files: true}) {
				t.Errorf("enforceBudget() = %d kept, %d skipped (count %d), reached %+v, %v, want %d kept, reached files", len(kept), len(skipped), count, reached, err, want)
			}
		})
	}
}

func TestSettleExtraction_aSparseMemberCountsWhole(t *testing.T) {
	out := t.TempDir()
	sparse := filepath.Join(out, "sparse")
	f, err := os.Create(filepath.Clean(sparse))
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(1 << 30); err != nil {
		t.Fatal(errors.Join(err, f.Close()))
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := settleExtraction(out, plugins.ExtractLimits{MaxFileSize: 1 << 20, MaxFiles: 10, MaxTotalSize: 1 << 20}, plugins.Extraction{Files: []string{sparse}})
	if err != nil {
		t.Fatalf("settleExtraction() error = %v", err)
	}
	if len(got.Files) != 0 || got.SkippedCount != 1 || got.Skipped[0].Size != 1<<30 {
		t.Errorf("got %+v, want the sparse member skipped at its apparent size", got)
	}
}

func TestSettleExtraction_anomalies(t *testing.T) {
	tests := map[string]func(t *testing.T, out string) []string{
		"missing member": func(t *testing.T, out string) []string {
			return []string{putFile(t, out, "a", "a"), filepath.Join(out, "gone")}
		},
		"twin members": func(t *testing.T, out string) []string {
			a := putFile(t, out, "a", "a")
			return []string{a, a}
		},
		"a path of the host": func(t *testing.T, out string) []string {
			host := putFile(t, t.TempDir(), "secret", canaryMarker)
			return []string{putFile(t, out, "a", "a"), host}
		},
		"a relative name that is not on disk": func(t *testing.T, out string) []string {
			return []string{putFile(t, out, "a", "a"), "rel.bin"}
		},
	}
	for name, files := range tests {
		t.Run(name, func(t *testing.T) {
			out := t.TempDir()
			got, err := settleExtraction(out, testLimits, plugins.Extraction{Files: files(t, out)})
			if !errors.Is(err, plugins.ErrArchiveAnomaly) || len(got.Files) != 0 {
				t.Errorf("settleExtraction() = %+v, %v, want ErrArchiveAnomaly", got, err)
			}
		})
	}
}

func TestSettleExtraction_aFailureOfAStepIsAnAnomalyWithEncryptionPossible(t *testing.T) {
	_, err := settleExtraction(filepath.Join(t.TempDir(), "missing"), testLimits, plugins.Extraction{Files: []string{"a"}})
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || !errors.Is(err, plugins.ErrEncryptionPossible) {
		t.Errorf("settleExtraction() error = %v, want ErrArchiveAnomaly and ErrEncryptionPossible", err)
	}
}

func TestCheckEntryName(t *testing.T) {
	deep := strings.Repeat("d/", maxMemberFolders) + "f"
	tests := map[string]struct {
		rel     string
		wantErr bool
	}{
		"plain":                         {rel: "dir/a.bin"},
		"unicode":                       {rel: "été/日本.txt"},
		"newline":                       {rel: "x\n.exe", wantErr: true},
		"nul":                           {rel: "a\x00b", wantErr: true},
		"C1 control":                    {rel: "a\u0085b", wantErr: true},
		"one folder short of the limit": {rel: strings.Repeat("d/", maxMemberFolders-1) + "f"},
		"as many folders as the limit":  {rel: deep, wantErr: true},
		"more folders than the limit":   {rel: "e/" + deep, wantErr: true},
		"control character in a folder": {rel: "a\tb/c", wantErr: true},
		"empty":                         {},
		"a name over 4096 bytes alone":  {rel: longName(4097), wantErr: true},
		"a name of 4351 bytes":          {rel: strings.TrimSuffix(strings.Repeat(strings.Repeat("n", 255)+"/", 17), "/"), wantErr: true},
		"a name of 4096 bytes":          {rel: longName(4096)},
		"too deep and too long":         {rel: strings.Repeat("dir/", 1100) + "f", wantErr: true},
		"a component too long":          {rel: "d/" + strings.Repeat("n", 256), wantErr: true},
		"a component of 255 bytes":      {rel: "d/" + strings.Repeat("n", 255)},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			err := checkEntryName(filepath.FromSlash(tt.rel))
			if tt.wantErr != errors.Is(err, plugins.ErrArchiveAnomaly) || (!tt.wantErr && err != nil) {
				t.Errorf("checkEntryName(%q) = %v, want error %t", tt.rel, err, tt.wantErr)
			}
		})
	}
}

// longName is a name of n bytes under 64 folders whose components are 255
// bytes at most.
func longName(n int) string {
	var parts []string
	for n > 510 {
		parts = append(parts, strings.Repeat("n", 255))
		n -= 256
	}
	if n > 255 {
		first := (n - 1) / 2
		parts = append(parts, strings.Repeat("n", first), strings.Repeat("n", n-1-first))
	} else {
		parts = append(parts, strings.Repeat("n", n))
	}
	return strings.Join(parts, "/")
}

func TestLongName(t *testing.T) {
	for _, n := range []int{4096, 4097} {
		if got := len(longName(n)); got != n {
			t.Errorf("len(longName(%d)) = %d", n, got)
		}
	}
}

func TestAppendBounded(t *testing.T) {
	entries := func(n int, prefix string) []datamodel.NotAnalyzedFile {
		out := make([]datamodel.NotAnalyzedFile, n)
		for i := range out {
			out[i].FileName = fmt.Sprintf("%s%d", prefix, i)
		}
		return out
	}
	if got := appendBounded(nil, nil); got != nil {
		t.Errorf("appendBounded(nil, nil) = %v, want nil", got)
	}
	got := appendBounded(entries(datamodel.MaxListedSubfiles-1, "a"), entries(3, "b"))
	if len(got) != datamodel.MaxListedSubfiles || got[len(got)-1].FileName != "b0" {
		t.Errorf("len %d, last %+v, want %d ending with b0", len(got), got[len(got)-1], datamodel.MaxListedSubfiles)
	}
	if got = appendBounded(entries(datamodel.MaxListedSubfiles+5, "a"), entries(1, "b")); len(got) != datamodel.MaxListedSubfiles || got[len(got)-1].FileName[0] != 'a' {
		t.Errorf("len %d, want %d of the first", len(got), datamodel.MaxListedSubfiles)
	}
}

func TestDefaultExtractor_limits(t *testing.T) {
	archive := writeArchive(t, "three.tar", tarOf(t, tarFile("a", "aaaa"), tarFile("b", "bbbb"), tarFile("c", "cccc")))
	tests := map[string]struct {
		limits  plugins.ExtractLimits
		reached plugins.LimitsReached
	}{
		"no file left":          {plugins.ExtractLimits{MaxFileSize: 100, MaxFiles: 0, MaxTotalSize: 100}, plugins.LimitsReached{Files: true}},
		"no byte left":          {plugins.ExtractLimits{MaxFileSize: 100, MaxFiles: 10, MaxTotalSize: 0}, plugins.LimitsReached{Size: true}},
		"xtractr reaches files": {plugins.ExtractLimits{MaxFileSize: 100, MaxFiles: 2, MaxTotalSize: 100}, plugins.LimitsReached{Files: true}},
		"xtractr reaches bytes": {plugins.ExtractLimits{MaxFileSize: 100, MaxFiles: 10, MaxTotalSize: 6}, plugins.LimitsReached{Size: true}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			out := freshOut(t)
			got, err := ExtractFile(archive, out, tt.limits)
			if err != nil {
				t.Fatalf("ExtractFile() error = %v, want none", err)
			}
			want := overBudget(tt.reached)
			if len(got.Files) != 0 || !slices.Equal(got.Skipped, want.Skipped) || got.SkippedCount != 1 || got.LimitsReached != want.LimitsReached {
				t.Errorf("ExtractFile() = %+v, want %+v", got, want)
			}
			if left, readErr := os.ReadDir(out); readErr != nil || len(left) != 0 {
				t.Errorf("left in the output: %v, %v", left, readErr)
			}
		})
	}
	t.Run("within the budget", func(t *testing.T) {
		got, err := extractSettled(archive, freshOut(t), plugins.ExtractLimits{MaxFileSize: 100, MaxFiles: 3, MaxTotalSize: 12})
		if err != nil || len(got.Files) != 3 || got.Size != 12 || got.SkippedCount != 0 {
			t.Errorf("got %+v, %v, want the three members", got, err)
		}
	})
}

func TestDefaultExtractor_aFailureAfterAMemberIsAnAnomaly(t *testing.T) {
	whole := tarOf(t, tarFile("a", strings.Repeat("a", 600)), tarFile("b", strings.Repeat("b", 4000)))
	cut := writeArchive(t, "cut.tar", whole[:1536+512])
	_, err := ExtractFile(cut, freshOut(t), testLimits)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || !errors.Is(err, plugins.ErrEncryptionPossible) {
		t.Errorf("ExtractFile() error = %v, want ErrArchiveAnomaly and ErrEncryptionPossible", err)
	}
}

func BenchmarkSettleExtraction(b *testing.B) {
	const members = 10000
	out := b.TempDir()
	files := make([]string, 0, members)
	for i := range members {
		dir := filepath.Join(out, fmt.Sprintf("d%02d", i%100))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			b.Fatal(err)
		}
		p := filepath.Join(dir, fmt.Sprintf("m%05d", i))
		if err := os.WriteFile(p, []byte("member"), 0o600); err != nil {
			b.Fatal(err)
		}
		files = append(files, p)
	}
	limits := plugins.ExtractLimits{MaxFileSize: 1 << 30, MaxFiles: members, MaxTotalSize: 1 << 30}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := settleExtraction(out, limits, plugins.Extraction{Files: files}); err != nil {
			b.Fatal(err)
		}
	}
}
