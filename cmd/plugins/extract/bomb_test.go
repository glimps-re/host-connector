//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/internal/extractrule"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

// bombText is what the logs and the errors of a bomb contain, whatever the mode.
const bombText = "potential ZipBomb"

var bombLimits = plugins.ExtractLimits{MaxFileSize: 1 << 40, MaxFiles: 10, MaxTotalSize: 1 << 40}

// isZipBomb tells whether err is the zip bomb anomaly, whatever the mode: a check
// and an extraction both say it as ErrArchiveAnomaly carrying the ZipBomb text.
func isZipBomb(err error) bool {
	return errors.Is(err, plugins.ErrArchiveAnomaly) && strings.Contains(err.Error(), bombText)
}

// declaredLine is a listing line of a member that declares size bytes packed to 1000:
// against the 1 MiB of fakeArchive, any size over extractrule.ZipBombThreshold is a bomb.
func declaredLine(name string, size int64) string {
	return fmt.Sprintf("%-19s %-5s %12d %12d  %s", "2024-01-01 00:00:00", "....A", size, 1000, name)
}

// bombPlugin is a plugin on a fake 7z that lists members, extracts nothing and
// records its arguments in the returned file.
func bombPlugin(t *testing.T, members ...string) (*SevenZipExtractPlugin, string) {
	t.Helper()
	record := filepath.Join(t.TempDir(), "args")
	sze := scriptFor(t, listing(nil, members...), "true", record)
	return &SevenZipExtractPlugin{sze: sze, logger: sze.logger, consoleLogger: sze.logger}, record
}

// ranExtraction tells whether the fake 7z that wrote record was asked to extract.
func ranExtraction(t *testing.T, record string) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(record))
	if err != nil {
		t.Fatal(err)
	}
	return slices.Contains(strings.Fields(string(b)), "x")
}

func TestExtract_zipBombIsAnAnomalyNotAnError(t *testing.T) {
	plugin, record := bombPlugin(t, declaredLine("bomb.bin", 4_000_000_000))
	res, err := plugin.sze.extract(t.Context(), fakeArchive(t), t.TempDir(), nil, bombLimits)
	if err != nil {
		t.Fatalf("extract() error = %v, want the bomb as an anomaly of the result", err)
	}
	if !slices.ContainsFunc(res.anomalies, func(a string) bool { return strings.Contains(a, bombText) }) {
		t.Errorf("anomalies = %q, want the ZipBomb anomaly", res.anomalies)
	}
	if !res.dataFailure || res.encryptionExcluded {
		t.Errorf("dataFailure = %v, encryptionExcluded = %v, want the encryption left possible", res.dataFailure, res.encryptionExcluded)
	}
	if ranExtraction(t, record) {
		t.Error("7z was asked to extract a bomb")
	}
}

func TestExtractFile_zipBombIsOneExtractErrorWithEncryptionPossible(t *testing.T) {
	plugin, _ := bombPlugin(t, declaredLine("bomb.bin", 4_000_000_000))
	ex, err := plugin.ExtractFile(fakeArchiveNamed(t, "bomb.zip"), t.TempDir(), bombLimits)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || !errors.Is(err, plugins.ErrEncryptionPossible) {
		t.Fatalf("ExtractFile() error = %v, want ErrArchiveAnomaly with ErrEncryptionPossible", err)
	}
	if !strings.Contains(err.Error(), bombText) {
		t.Errorf("error = %v, want the ZipBomb text", err)
	}
	if errors.Is(err, plugins.ErrEncrypted) {
		t.Errorf("error = %v, a bomb is not a password no one knows", err)
	}
	want := []datamodel.NotAnalyzedFile{{FileName: "bomb.zip", Reason: datamodel.NotAnalyzedExtractError}}
	if ex.SkippedCount != 1 || !slices.Equal(ex.Skipped, want) {
		t.Errorf("Skipped = %+v (count %d), want one extract-error entry for the archive", ex.Skipped, ex.SkippedCount)
	}
	if len(ex.Files) != 0 {
		t.Errorf("Files = %v, want nothing extracted from a bomb", ex.Files)
	}
}

func TestExtract_atTheBombThresholdIsExtracted(t *testing.T) {
	plugin, record := bombPlugin(t, declaredLine("big.bin", extractrule.ZipBombThreshold))
	res, err := plugin.sze.extract(t.Context(), fakeArchive(t), t.TempDir(), nil, bombLimits)
	if err != nil {
		t.Fatalf("extract() error = %v, a member of exactly extractrule.ZipBombThreshold is extracted", err)
	}
	if slices.ContainsFunc(res.anomalies, func(a string) bool { return strings.Contains(a, bombText) }) {
		t.Errorf("anomalies = %q, a member of exactly extractrule.ZipBombThreshold is no bomb", res.anomalies)
	}
	if !ranExtraction(t, record) {
		t.Error("7z was not asked to extract an archive under the bomb rule")
	}
}

// The members over the budget are not listed beside a bomb: the anomaly alone.
func TestExtractFile_zipBombWithAMemberOverTheBudgetIsOnlyTheAnomaly(t *testing.T) {
	plugin, record := bombPlugin(t, declaredLine("bomb.bin", 4_000_000_000), declaredLine("over.bin", 6_000_000_000))
	limits := plugins.ExtractLimits{MaxFileSize: 5_000_000_000, MaxFiles: 10, MaxTotalSize: 1 << 40}
	ex, err := plugin.ExtractFile(fakeArchiveNamed(t, "mixed.zip"), t.TempDir(), limits)
	if !isZipBomb(err) || !errors.Is(err, plugins.ErrEncryptionPossible) {
		t.Fatalf("ExtractFile() error = %v, want the ZipBomb anomaly with ErrEncryptionPossible", err)
	}
	want := []datamodel.NotAnalyzedFile{{FileName: "mixed.zip", Reason: datamodel.NotAnalyzedExtractError}}
	if ex.SkippedCount != 1 || !slices.Equal(ex.Skipped, want) {
		t.Errorf("Skipped = %+v (count %d), want only the extract-error entry, no extract-limit", ex.Skipped, ex.SkippedCount)
	}
	if ranExtraction(t, record) {
		t.Error("7z was asked to extract a bomb")
	}
}
