//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

func requireNotUnsupported(t *testing.T, ex plugins.Extraction, err error) {
	t.Helper()
	if errors.Is(err, plugins.ErrUnsupportedFormat) {
		t.Fatalf("ExtractFile() = %+v, error %v, must not be ErrUnsupportedFormat: 7z recognised the archive", ex, err)
	}
}

// fakeRefusingAt is a 7z that lists the archive well and refuses to open it
// as [7z] when it runs the sub-command in refuse (a test with "t", the technical
// listing with "-slt"), with the exit code 2 of a failed run.
func fakeRefusingAt(t *testing.T, table, technical, refuse, stderr string) *SevenZipExtractPlugin {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{"table": table, "tech": technical, "stderr": stderr} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	body := `refuse() { cat ` + filepath.Join(dir, "stderr") + ` >&2; exit 2; }
for a in "$@"; do [ "$a" = ` + refuse + ` ] && refuse; done
for a in "$@"; do [ "$a" = -slt ] && { cat ` + filepath.Join(dir, "tech") + `; exit 0; }; done
for a in "$@"; do [ "$a" = l ] && { cat ` + filepath.Join(dir, "table") + `; exit 0; }; done
exit 0`
	sze := fakeSevenZip(t, body)
	bigConfig(sze)
	return &SevenZipExtractPlugin{sze: sze, logger: sze.logger, consoleLogger: sze.logger}
}

func requireAnomalyWithEncryptionPossible(t *testing.T, err error) {
	t.Helper()
	if errors.Is(err, plugins.ErrUnsupportedFormat) {
		t.Fatalf("error = %v, must not be ErrUnsupportedFormat: the listing succeeded, the file is not unreadable", err)
	}
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || !errors.Is(err, plugins.ErrEncryptionPossible) {
		t.Fatalf("error = %v, want an anomaly with the encryption possible", err)
	}
}

// After a listing that succeeded, a refusal to open from the test (or from the
// technical listing of a document over the budget) hides what the archive holds: it
// is an anomaly that may be an encryption, never a file nobody can open.
func TestCheckOnly_aRefusalToOpenAfterASuccessfulListingIsAnAnomalyThatMayBeEncrypted(t *testing.T) {
	five := make([]string, 5)
	for i := range five {
		five[i] = listingLine(fmt.Sprintf("f%d", i), 0)
	}
	refusals := map[string]string{
		"refusal alone":           openAsLine + "\n",
		"refusal, Is not archive": "\nERRORS:\nIs not archive\n" + openAsLine + "\n",
	}
	for name, stderr := range refusals {
		t.Run("the test run/"+name, func(t *testing.T) {
			plugin := fakeRefusingAt(t, listing(nil, listingLine("a.txt", 3)), overBudgetTechnical(1, nil, nil, nil), "t", stderr)
			_, err := plugin.ExtractFile(fakeArchiveNamed(t, "a.7z"), t.TempDir(), plugins.ExtractLimits{MaxFiles: 100, MaxTotalSize: 1 << 30, CheckOnly: true})
			requireAnomalyWithEncryptionPossible(t, err)
		})
		t.Run("the technical listing of a listing over the budget/"+name, func(t *testing.T) {
			plugin := fakeRefusingAt(t, listing(nil, five...), overBudgetTechnical(5, nil, nil, nil), "-slt", stderr)
			_, err := plugin.ExtractFile(fakeArchiveNamed(t, "a.7z"), t.TempDir(), overBudgetLimits)
			requireAnomalyWithEncryptionPossible(t, err)
		})
	}
	t.Run("the listing itself refused is still a file nobody can open", func(t *testing.T) {
		plugin := fakeRefusingAt(t, "", "", "l", openAsLine+"\n")
		_, err := plugin.ExtractFile(fakeArchiveNamed(t, "a.7z"), t.TempDir(), plugins.ExtractLimits{MaxFiles: 100, MaxTotalSize: 1 << 30, CheckOnly: true})
		if !errors.Is(err, plugins.ErrUnsupportedFormat) || errors.Is(err, plugins.ErrArchiveAnomaly) {
			t.Fatalf("error = %v, want ErrUnsupportedFormat and no anomaly", err)
		}
	})
}

// The wrapper itself, before the plugin classifies anything.
func TestSevenZipCheckOnly_aRefusalAfterAListingCarriesBothMarks(t *testing.T) {
	plugin := fakeRefusingAt(t, listing(nil, listingLine("a.txt", 3)), overBudgetTechnical(1, nil, nil, nil), "t", openAsLine+"\n")
	_, err := plugin.sze.checkOnly(t.Context(), fakeArchiveNamed(t, "a.7z"), plugins.ExtractLimits{MaxFiles: 100, MaxTotalSize: 1 << 30, CheckOnly: true})
	requireAnomalyWithEncryptionPossible(t, err)
}
