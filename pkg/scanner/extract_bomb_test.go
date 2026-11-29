package scanner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

const bombText = "the sizes of the members are high compared to the archive, potential ZipBomb (declared: 4000000000, packed: 1000, ratio: 4000000)"

// bombBy answers like the extract plugin does for a zip bomb: nothing extracted,
// one extract-error entry for the archive and a definitive anomaly. The 7z bomb
// leaves the encryption possible, the LZ4 one does not (no encryption in LZ4).
// The core ignores Extraction.Skipped when the extraction fails.
func bombBy(encryptionPossible bool) plugins.ExtractFile {
	return func(string, string, plugins.ExtractLimits) (plugins.Extraction, error) {
		ex := plugins.Extraction{
			Skipped:      []datamodel.NotAnalyzedFile{{FileName: "a.zip", Reason: datamodel.NotAnalyzedExtractError}},
			SkippedCount: 1,
		}
		if encryptionPossible {
			return ex, fmt.Errorf("7z: %w: %w: %s", plugins.ErrArchiveAnomaly, plugins.ErrEncryptionPossible, bombText)
		}
		return ex, fmt.Errorf("lz4: %w: %s", plugins.ErrArchiveAnomaly, bombText)
	}
}

func TestExtractBomb_isDefinitiveAndExtractedOnceUnderTheDefaultPolicy(t *testing.T) {
	tests := []struct {
		name               string
		encryptionPossible bool
		wantError          error
	}{
		{"7z bomb, encryption possible", true, errExtractAnomaly},
		{"LZ4 bomb, no encryption", false, errExtractAnomaly},
	}
	for _, tt := range tests {
		for _, policy := range []string{"", PolicyError} {
			t.Run(tt.name+"/policy "+policy, func(t *testing.T) {
				run, archive := scanAnomaly(t, policy, bombBy(tt.encryptionPossible))
				if got := run.attempts.Load(); got != 1 {
					t.Errorf("extraction attempts = %d, want 1: a bomb is never retried", got)
				}
				if out := run.done.get(); len(out) != 1 || out[0].Kind != OutcomeFinal {
					t.Errorf("outcomes = %+v, want one OutcomeFinal", out)
				}
				reports := run.reportList()
				if len(reports) != 1 || reports[0].Error != tt.wantError.Error() {
					t.Fatalf("reports = %+v, want one with the error %q", reports, tt.wantError)
				}
				if run.submitted.Load() != 0 {
					t.Error("a bomb must not be submitted as a plain file")
				}
				run.assertLeftInPlace(t, archive)
			})
		}
	}
}

func TestExtractBomb_asFileAppliesTheEncryptedPolicyWhenEncryptionIsPossible(t *testing.T) {
	t.Run("encrypted pass: delivered marked encrypted, one attempt", func(t *testing.T) {
		run, archive := scanAnomalyWith(t, Unanalyzable{Encrypted: PolicyPass, ExtractError: PolicyAsFile}, bombBy(true))
		if got := run.attempts.Load(); got != 1 {
			t.Errorf("extraction attempts = %d, want 1", got)
		}
		reports := run.reportList()
		if len(reports) != 1 || reports[0].NotAnalyzedReason != datamodel.NotAnalyzedEncrypted || reports[0].Error != "" {
			t.Fatalf("reports = %+v, want one marked encrypted without error", reports)
		}
		if _, err := os.Stat(filepath.Join(run.dst, "a.zip")); err != nil {
			t.Errorf("the archive is not in OUTPUT: %v", err)
		}
		if _, err := os.Stat(archive); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the archive must have been moved: %v", err)
		}
	})
	t.Run("encrypted error: left in INPUT with the encrypted-or-damaged error", func(t *testing.T) {
		run, archive := scanAnomalyWith(t, Unanalyzable{Encrypted: PolicyError, ExtractError: PolicyAsFile}, bombBy(true))
		if got := run.attempts.Load(); got != 1 {
			t.Errorf("extraction attempts = %d, want 1", got)
		}
		reports := run.reportList()
		if len(reports) != 1 || reports[0].Error != errEncryptedOrDamaged.Error() {
			t.Fatalf("reports = %+v, want one with the error %q", reports, errEncryptedOrDamaged)
		}
		if out := run.done.get(); out[0].Kind != OutcomeFinal {
			t.Errorf("outcome = %v, want OutcomeFinal", out[0].Kind)
		}
		run.assertLeftInPlace(t, archive)
	})
}

func TestExtractBomb_asFileOfAnLZ4BombIsAPlainFile(t *testing.T) {
	run, _ := scanAnomaly(t, PolicyAsFile, bombBy(false))
	if got := run.attempts.Load(); got != 1 {
		t.Errorf("extraction attempts = %d, want 1", got)
	}
	if got := run.submitted.Load(); got != 1 {
		t.Errorf("submissions = %d, want the container once, as a plain file", got)
	}
	reports := run.reportList()
	if len(reports) != 1 || reports[0].NotAnalyzedReason != datamodel.NotAnalyzedExtractError || reports[0].Error != "" {
		t.Fatalf("reports = %+v, want one marked extract-error without error", reports)
	}
}
