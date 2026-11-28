//go:build linux

package scanner

import (
	"archive/tar"
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

// listed is the way observed names a member.
func listed(name, data string) string {
	return name + " " + shaOf(data)[:8]
}

var limitReason = []string{string(datamodel.NotAnalyzedExtractLimit)}

func TestParity_aMemberThatIsALinkToAHostFileIsListedAndNeverRead(t *testing.T) {
	canary := newCanary(t)
	runBoth(t, canary, parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "ok.bin", data: "an ordinary member"}, {name: "leak", link: canary.path}},
			maxFiles: 100, maxSize: 1 << 20,
		},
		loose: true,
		want: observed{
			class: classOK, members: []string{listed("ok.bin", "an ordinary member")}, links: []string{"leak"}, linksCount: 1,
			totalFiles: 1, totalSize: uint64(len("an ordinary member")),
		},
		check: func(t *testing.T, v variant, got observed) {
			if v == variantBuiltIn && got.class != classOK && got.class != classDamaged {
				t.Errorf("class = %s, want the link listed or the archive damaged", got.class)
			}
		},
	})
}

func TestParity_twinMembersAreAnAnomaly(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "a.bin", data: "one"}, {name: "a.bin", data: "two"}},
			maxFiles: 100, maxSize: 1 << 20,
		},
		want: observed{class: classAnomaly},
	})
}

func TestParity_twoNamesTheFileSystemMergesAreAnAnomaly(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "a.bin", data: "one"}, {name: "A.bin", data: "two"}},
			fold:     true,
			maxFiles: 100, maxSize: 1 << 20,
		},
		variants: []variant{variantCompliant, variantRogue},
		want:     observed{class: classAnomaly},
	})
}

func TestParity_aListedMemberThatIsNotThereIsAnAnomaly(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "ok.bin", data: "fine"}, {name: "gone.bin", unwritten: true}},
			maxFiles: 100, maxSize: 1 << 20,
		},
		variants: []variant{variantCompliant, variantRogue},
		want:     observed{class: classAnomaly},
	})
}

func TestParity_aRelativeNameIsJoinedUnderTheOutputFolderAndAnalyzed(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "sub/rel.bin", data: "relative content"}},
			relative: true,
			maxFiles: 100, maxSize: 1 << 20,
		},
		want: observed{class: classOK, members: []string{listed("sub/rel.bin", "relative content")}, totalFiles: 1, totalSize: uint64(len("relative content"))},
	})
}

func TestParity_anAbsoluteNameOfTheArchiveIsJoinedUnderTheOutputFolder(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "/abs/evil.bin", data: "absolute name"}},
			maxFiles: 100, maxSize: 1 << 20,
		},
		variants: []variant{variantBuiltIn},
		direct:   true,
		want:     observed{class: classOK, members: []string{listed("abs/evil.bin", "absolute name")}, totalFiles: 1, totalSize: uint64(len("absolute name"))},
	})
}

func TestParity_aPathOfTheHostListedByAnExtractorIsAnAnomalyAndNeverRead(t *testing.T) {
	canary := newCanary(t)
	runBoth(t, canary, parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "ok.bin", data: "fine"}, {name: "secret", host: canary.path}},
			maxFiles: 100, maxSize: 1 << 20,
		},
		variants: []variant{variantRogue},
		want:     observed{class: classAnomaly},
	})
}

func TestParity_aControlCharacterInANameIsAnAnomaly(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "ok.bin", data: "fine"}, {name: "a\x01b.bin", data: "control"}},
			maxFiles: 100, maxSize: 1 << 20,
		},
		want: observed{class: classAnomaly},
	})
}

func TestParity_sixtyFourFoldersIsAnAnomaly(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "ok.bin", data: "fine"}, {name: strings.Repeat("d/", maxMemberFolders) + "f.bin", data: "deep"}},
			maxFiles: 100, maxSize: 1 << 20,
		},
		want: observed{class: classAnomaly},
	})
}

func TestParity_oneMemberOverMaxFilesIsSkippedWithoutError(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "a", data: "aaaa"}, {name: "b", data: "bbbbb"}, {name: "c", data: "ccc"}},
			maxFiles: 2, maxSize: 100,
		},
		budget: true,
		want:   observed{class: classOK, skipped: limitReason},
		check: func(t *testing.T, v variant, got observed) {
			if v == variantBuiltIn {
				if got.skippedCount != 1 || len(got.members) != 0 || got.skipped[0] != string(datamodel.NotAnalyzedExtractLimit) {
					t.Errorf("built-in = %+v, want nothing kept and one skipped entry", got)
				}
				return
			}
			wantMembers := []string{listed("a", "aaaa"), listed("b", "bbbbb")}
			if got.skippedCount != 1 || strings.Join(got.members, "|") != strings.Join(wantMembers, "|") || got.totalFiles != 2 || got.totalSize != 9 {
				t.Errorf("got %+v, want a and b kept (9 bytes), c skipped", got)
			}
		},
	})
}

func TestParity_aTotalSizeOverTheBudgetSkipsTheMembersThatDoNotFit(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "a", data: "aaaa"}, {name: "b", data: "bbbbb"}, {name: "c", data: "ccc"}},
			maxFiles: 10, maxSize: 7,
		},
		budget: true,
		want:   observed{class: classOK, skipped: limitReason},
		check: func(t *testing.T, v variant, got observed) {
			if v == variantBuiltIn {
				if got.skippedCount != 1 || len(got.members) != 0 {
					t.Errorf("built-in = %+v, want nothing kept and one skipped entry", got)
				}
				return
			}
			if got.skippedCount != 1 || len(got.members) != 2 || got.totalSize != 7 {
				t.Errorf("got %+v, want a and c kept (7 bytes), b skipped", got)
			}
		},
	})
}

func TestParity_noBudgetLeftSkipsEverything(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "a", data: "aaaa"}, {name: "b", data: "bbbbb"}},
			maxFiles: 0, maxSize: 100,
		},
		variants: []variant{variantBuiltIn, variantCompliant},
		budget:   true,
		direct:   true,
		want:     observed{class: classOK, skipped: limitReason},
		check: func(t *testing.T, _ variant, got observed) {
			if len(got.members) != 0 || got.totalFiles != 0 || got.skippedCount < 1 {
				t.Errorf("got %+v, want nothing kept and members skipped", got)
			}
		},
	})
}

func TestParity_aSparseMemberOverTheBudgetIsSkippedAtItsApparentSize(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "ok.bin", data: "fine"}, {name: "sparse.bin", sparse: 1 << 30}},
			maxFiles: 10, maxSize: 1 << 20,
		},
		variants: []variant{variantCompliant, variantRogue},
		want:     observed{class: classOK, members: []string{listed("ok.bin", "fine")}, skipped: limitReason, skippedCount: 1, totalFiles: 1, totalSize: 4},
	})
}

func TestParity_aFailureAfterMembersWereWrittenIsAnAnomalyWithEncryptionPossible(t *testing.T) {
	full := tarOfMembers(t, []parityMember{{name: "a.bin", data: strings.Repeat("a", 2000)}, {name: "b.bin", data: strings.Repeat("b", 2000)}})
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "a.bin", data: strings.Repeat("a", 2000)}, {name: "b.bin", data: strings.Repeat("b", 2000)}},
			failFrom: 1,
			archive:  func(*testing.T) []byte { return bytes.Clone(full[:512+2048+512+700]) },
			maxFiles: 100, maxSize: 1 << 20,
		},
		variants: []variant{variantBuiltIn, variantCompliant},
		want:     observed{class: classDamaged},
	})
}

func TestParity_aLackOfSpaceIsRetriedWhateverTheExtractor(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "a.bin", data: "fine"}},
			maxFiles: 100, maxSize: 1 << 20,
		},
		direct: true,
		inject: enospcAfter,
		want:   observed{class: classRetry},
	})
}

func TestParity_nominalCaseTheSizeIsMeasuredNotClaimed(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "a.bin", data: "aaaa"}, {name: "sub/b.bin", data: "bb"}},
			maxFiles: 100, maxSize: 1 << 20,
		},
		want: observed{class: classOK, members: []string{listed("a.bin", "aaaa"), listed("sub/b.bin", "bb")}, totalFiles: 2, totalSize: 6},
	})
}

func TestParity_aLinkWithAControlCharacterInItsNameIsAnAnomaly(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "ok.bin", data: "fine"}, {name: "l\x01nk", link: "ok.bin"}},
			maxFiles: 100, maxSize: 1 << 20,
		},
		want: observed{class: classAnomaly},
	})
}

func TestParity_aLinkSixtyFourFoldersDeepIsAnAnomaly(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "ok.bin", data: "fine"}, {name: strings.Repeat("d/", maxMemberFolders) + "l", link: "ok.bin"}},
			maxFiles: 100, maxSize: 1 << 20,
		},
		want: observed{class: classAnomaly},
	})
}

func TestParity_anEmptyFolderWithAControlCharacterInItsNameIsNotAnAnomaly(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "ok.bin", data: "fine"}, {name: "d\x01", dir: true}},
			maxFiles: 100, maxSize: 1 << 20,
		},
		want: observed{class: classOK, members: []string{listed("ok.bin", "fine")}, totalFiles: 1, totalSize: 4},
	})
}

// The real plugin cannot be made to leave a file it did not list: the
// simulated one does.
func TestParity_aFileTheExtractorWroteAndDidNotListIsAnAnomaly(t *testing.T) {
	runBoth(t, newCanary(t), parityCase{
		setup: paritySetup{
			members:  []parityMember{{name: "ok.bin", data: "fine"}, {name: "stray.bin", data: "not listed", unlisted: true}},
			maxFiles: 100, maxSize: 1 << 20,
		},
		variants: []variant{variantRogue},
		want:     observed{class: classAnomaly},
	})
}

func TestParity_aTarCutAfterAFolderOrALinkIsAnAnomalyWithEncryptionPossible(t *testing.T) {
	body := strings.Repeat("b", 2000)
	for name, first := range map[string]parityMember{
		"folder": {name: "d", dir: true},
		"link":   {name: "l", link: "ok.bin"},
	} {
		t.Run(name, func(t *testing.T) {
			members := []parityMember{first, {name: "b.bin", data: body}}
			full := tarOfMembers(t, members)
			runBoth(t, newCanary(t), parityCase{
				setup: paritySetup{
					members:  members,
					failFrom: 1,
					archive:  func(*testing.T) []byte { return bytes.Clone(full[:512+512+700]) },
					maxFiles: 100, maxSize: 1 << 20,
				},
				variants: []variant{variantBuiltIn, variantCompliant},
				want:     observed{class: classDamaged},
			})
		})
	}
}

func TestParity_aTarMadeFromDotKeepsItsMembersWithoutAWarning(t *testing.T) {
	logs := captureLogs(t)
	archive := tarOf(t, tarEntry{name: "./", typeflag: tar.TypeDir}, tarFile("./a.txt", "first member"), tarFile("./sub/b.txt", "second member"))
	out := freshOut(t)
	ex, err := finishExtraction(out, testLimits, mustExtract(t, defaultExtractor(), writeArchive(t, "dot.tar", archive), out))
	if err != nil {
		t.Fatalf("finishExtraction() error = %v", err)
	}
	if len(ex.Files) != 2 {
		t.Errorf("Files = %v, want the two members kept", ex.Files)
	}
	if strings.Contains(logs.String(), "outside the extraction folder") {
		t.Errorf("the root folder was reported as outside: %s", logs)
	}
}

func mustExtract(t *testing.T, extract plugins.ExtractFile, src, out string) plugins.Extraction {
	t.Helper()
	ex, err := extract(src, out, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	return ex
}

func TestParity_aPathReallyOutsideTheOutputFolderStillWarns(t *testing.T) {
	logs := captureLogs(t)
	out := freshOut(t)
	putFile(t, out, "a.txt", "member")
	if _, err := finishExtraction(out, testLimits, plugins.Extraction{Files: []string{filepath.Join(out, "a.txt"), "../elsewhere"}}); err != nil {
		t.Fatalf("finishExtraction() error = %v", err)
	}
	if !strings.Contains(logs.String(), "outside the extraction folder") {
		t.Errorf("no warning for a name that climbs out of the output folder: %s", logs)
	}
}
