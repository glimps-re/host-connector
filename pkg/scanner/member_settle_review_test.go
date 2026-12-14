//go:build linux

package scanner

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

func skipAsRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores the modes of folders")
	}
}

// chmodOrFail changes the mode of path and restores 0o700 before the folder is
// removed.
func chmodOrFail(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := syscall.Chmod(path, uint32(mode)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := syscall.Chmod(path, 0o700); err != nil {
			t.Error(err)
		}
	})
}

// A member over the size limit that sits in a folder the extractor made read-only: the
// refusal comes from the archive's own modes, never from the host, so it is an
// anomaly and not a failure to retry.
func TestSettleExtraction_aMemberOverTheBudgetInAReadOnlyFolderIsAnAnomalyNotARetry(t *testing.T) {
	skipAsRoot(t)
	out := t.TempDir()
	a := putFile(t, out, filepath.Join("d", "a.bin"), "aaaa")
	b := putFile(t, out, filepath.Join("d", "b.bin"), "bbbbbbbb")
	chmodOrFail(t, filepath.Join(out, "d"), 0o500)

	got, err := settleExtraction(out, plugins.ExtractLimits{MaxFileSize: 4, MaxFiles: 10, MaxTotalSize: 100}, plugins.Extraction{Files: []string{a, b}})
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || isEnvironmentError(err, "", out) {
		t.Errorf("settleExtraction() = %+v, %v, want an anomaly that is not an environment error", got, err)
	}
}

func TestParity_aReadOnlyFolderOverTheBudgetEndsAsAnAnomalyForARoguePlugin(t *testing.T) {
	skipAsRoot(t)
	setup := paritySetup{
		members:  []parityMember{{name: "d/a.bin", data: "aaaa"}, {name: "d/b.bin", data: "bbbbbbbb"}},
		maxFiles: 10, maxSize: 4,
	}
	rogue := roguePlugin(setup)
	keepModes := func(src, out string, l plugins.ExtractLimits) (plugins.Extraction, error) {
		ex, err := rogue(src, out, l)
		if err == nil {
			err = syscall.Chmod(filepath.Join(out, "d"), 0o500)
		}
		return ex, err
	}
	out := freshOut(t)
	limits := plugins.ExtractLimits{MaxFileSize: 4, MaxFiles: 10, MaxTotalSize: 100}
	ex, err := keepModes("", out, limits)
	if err != nil {
		t.Fatal(err)
	}
	chmodOrFail(t, filepath.Join(out, "d"), 0o500)
	_, err = settleExtraction(out, limits, ex)
	if classErr := errClass(err); classErr != classDamaged && classErr != classAnomaly {
		t.Errorf("class = %s (%v), want an anomaly, never a retry", classErr, err)
	}
}

// An Lstat that fails for another reason than a missing file must not let the
// member through with a size of 0, where it would escape the budget: here a
// folder that cannot be searched.
func TestSettleExtraction_aMemberThatCannotBeStatedDoesNotEscapeTheBudget(t *testing.T) {
	skipAsRoot(t)
	out := t.TempDir()
	hidden := putFile(t, out, filepath.Join("d", "big.bin"), "bigger than the budget")
	chmodOrFail(t, filepath.Join(out, "d"), 0o000)

	got, err := settleExtraction(out, plugins.ExtractLimits{MaxFileSize: 4, MaxFiles: 10, MaxTotalSize: 4}, plugins.Extraction{Files: []string{hidden}})
	if err == nil {
		t.Errorf("settleExtraction() = %+v, nil, want an error: the member was not stated", got)
	}
}

func TestSettleExtraction_aListPastTheGuardIsOverTheBudgetAndTheFolderIsEmptied(t *testing.T) {
	limits := plugins.ExtractLimits{MaxFileSize: 100, MaxFiles: 3, MaxTotalSize: 100}
	listOf := func(out string, n int) []string {
		dir := filepath.Join(out, "d")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		files := make([]string, n)
		for i := range files {
			files[i] = dir
		}
		return files
	}
	out := t.TempDir()
	got, err := settleExtraction(out, limits, plugins.Extraction{Files: listOf(out, 2*3+1000+1)})
	if err != nil || len(got.Files) != 0 || got.SkippedCount != 1 || got.Skipped[0].FileName != unlistedMembers {
		t.Errorf("settleExtraction() = %+v, %v, want one unlisted entry skipped past the guard", got, err)
	}
	if _, err = os.Lstat(filepath.Join(out, "d")); err == nil {
		t.Error("the output folder was not emptied")
	}
	out = t.TempDir()
	if got, err = settleExtraction(out, limits, plugins.Extraction{Files: listOf(out, 2*3+1000)}); err != nil || got.SkippedCount != 0 {
		t.Errorf("settleExtraction() = %+v, %v, want nothing skipped at the guard", got, err)
	}
}

func TestEnforceBudget_aNegativeSizeDoesNotMakeRoom(t *testing.T) {
	out := t.TempDir()
	odd := putFile(t, out, "odd", "x")
	big := putFile(t, out, "big", "0123456789")
	members := []settledMember{{location: odd, size: -100}, {location: big, size: 10}}
	kept, skipped, _, _, err := enforceBudget(out, members, plugins.ExtractLimits{MaxFileSize: 100, MaxFiles: 10, MaxTotalSize: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 1 || len(skipped) != 1 || skipped[0].FileName != "big" {
		t.Errorf("kept %+v, skipped %+v, want big skipped: a negative size must count as 0", kept, skipped)
	}
}
