package scanner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

// changeOnlyCtime moves the change time of file and nothing else, as a chmod
// of the deposit by someone else does. The change time has the granularity of
// the kernel clock tick, so the chmod is repeated until it shows.
func changeOnlyCtime(t *testing.T, file string, before FileIdentity) error {
	t.Helper()
	const bound = 10 * time.Second
	deadline := time.Now().Add(bound)
	for mode := os.FileMode(0o400); time.Now().Before(deadline); mode ^= 0o200 {
		if err := os.Chmod(file, mode); err != nil {
			return err
		}
		if mode != 0o600 {
			continue
		}
		info, err := os.Lstat(file)
		if err != nil {
			return err
		}
		if !IdentityOf(info).ChangeTime.Equal(before.ChangeTime) {
			return nil
		}
		time.Sleep(time.Millisecond)
	}
	return fmt.Errorf("change time of %s did not move within %s", file, bound)
}

// A move that fails because someone else changed the source (only its change
// time, by a chmod) must not be taken for the connector's own trace: the
// outcome keeps the identity the file was submitted with, so that the monitor
// sees a change and reopens the file instead of waiting for an event that may
// never come.
func TestOutcome_sourceChangedDuringTheMoveKeepsTheSubmittedIdentity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no change time on Windows")
	}
	for _, archive := range []bool{false, true} {
		t.Run(fmt.Sprintf("archive=%t", archive), func(t *testing.T) {
			noOpenInputs(t)
			c, _, file, _ := newPathCheckFixture(t, false)
			if archive {
				if err := os.WriteFile(file, realZip(t), 0o600); err != nil {
					t.Fatal(err)
				}
				c.config.Extract, c.config.ExtractMinThreshold, c.config.ExtractWorkers = true, 1, 1
				c.config.RecursiveExtractMaxFiles, c.config.RecursiveExtractMaxSize, c.config.MaxFileSize, c.config.RecursiveExtractMaxDepth = 10, 1<<20, 1<<20, 3
				c.typesToExtract = map[string]struct{}{"application/zip": {}}
				prev := ExtractFile
				t.Cleanup(func() { ExtractFile = prev })
				ExtractFile = func(_, outputDir string, _ plugins.ExtractLimits) (plugins.Extraction, error) {
					member := filepath.Join(outputDir, "member.txt")
					if err := os.WriteFile(member, []byte("member"), 0o600); err != nil {
						return plugins.Extraction{}, err
					}
					return plugins.Extraction{Size: 6, Files: []string{member}}, nil
				}
			}
			info, err := os.Lstat(file)
			if err != nil {
				t.Fatal(err)
			}
			submitted := IdentityOf(info)
			c.action = &MockAction{HandleMock: func(_ context.Context, src Source, _ datamodel.Result, _ *datamodel.Report) error {
				if src.Path != file {
					return nil
				}
				if err := changeOnlyCtime(t, file, submitted); err != nil {
					return err
				}
				return fmt.Errorf("move %s: %w", file, ErrSourceChanged)
			}}
			got := &outcomes{}
			c.config.OnFileDone = got.add
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			if err := c.ScanFile(t.Context(), file); err != nil {
				t.Fatal(err)
			}
			c.Close(t.Context())
			list := got.get()
			if len(list) != 1 || list[0].Kind != OutcomeRetry {
				t.Fatalf("outcomes = %+v, want one retry", list)
			}
			if !list[0].Identity.Equal(submitted) {
				t.Errorf("outcome identity = %+v, want the submitted one %+v: the monitor would see no change and never resubmit the file", list[0].Identity, submitted)
			}
			info, err = os.Lstat(file)
			if err != nil {
				t.Fatal(err)
			}
			if IdentityOf(info).Equal(list[0].Identity) {
				t.Error("outcome identity equals the current one: the change made by someone else is hidden")
			}
		})
	}
}
