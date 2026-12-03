//go:build linux

package harness

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	hcquarantine "github.com/glimps-re/host-connector/pkg/quarantine"
	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
)

// fixture is the folders of a run, filled by hand.
type fixture struct {
	t    *testing.T
	spec checkSpec
	gm   *gmalware.GMalware
	n    int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	f := &fixture{t: t, gm: gmalware.New(t)}
	f.spec = checkSpec{
		input: inputDir, output: filepath.Join(root, "output"), reports: filepath.Join(root, "reports"), quarantine: filepath.Join(root, "quarantine"),
		maxFileSize: 1 << 20,
	}
	for _, d := range []string{f.spec.output, f.spec.reports, f.spec.quarantine} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *fixture) deliver(name string, content []byte) {
	f.t.Helper()
	path := filepath.Join(f.spec.output, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		f.t.Fatal(err)
	}
	Write(f.t, path, content)
}

func (f *fixture) report(entries ...datamodel.Report) {
	f.t.Helper()
	f.n++
	raw, err := json.Marshal(entries)
	if err != nil {
		f.t.Fatal(err)
	}
	Write(f.t, filepath.Join(f.spec.reports, datamodel.SessionReportPrefix+strconv.Itoa(f.n)+".json"), raw)
}

// quarantined puts the container of a file in the quarantine, named as the
// connector names it, and the detection that put it there in a report.
func (f *fixture) quarantined(path string, content []byte) {
	f.t.Helper()
	sum := gmalware.SHA256Hex(content)
	lock(f.t, f.spec.quarantine, hcquarantine.FormatTar, path, content)
	f.report(datamodel.Report{Filename: path, SHA256: sum, Malicious: true, MitigationID: hcquarantine.ComputeCacheID(path, sum)})
}

func (f *fixture) violations() string {
	return strings.Join(outputViolations(f.spec, f.gm), "\n")
}

func checkViolations(t *testing.T, got, want string) {
	t.Helper()
	if want == "" && got != "" {
		t.Errorf("violations = %q, want none", got)
	}
	if want != "" && !strings.Contains(got, want) {
		t.Errorf("violations = %q, want one containing %q", got, want)
	}
}

// entry is a report entry of the file delivered at rel below OUTPUT.
func entry(rel string, content []byte, mutate func(*datamodel.Report)) datamodel.Report {
	r := datamodel.Report{Filename: filepath.Join(inputDir, rel), SHA256: gmalware.SHA256Hex(content)}
	if mutate != nil {
		mutate(&r)
	}
	return r
}

// inputDir is the INPUT of the fixture: a file delivered at rel below OUTPUT
// comes from inputDir/rel.
const inputDir = "/input"

// restoredFrom marks an entry as the restored entry of the file delivered at
// rel below OUTPUT.
func restoredFrom(rel string) func(*datamodel.Report) {
	return func(e *datamodel.Report) {
		e.Filename = filepath.Join(inputDir, rel)
		e.HasBeenRestored = true
	}
}

func reason(r datamodel.NotAnalyzedReason) func(*datamodel.Report) {
	return func(e *datamodel.Report) { e.NotAnalyzedReason = r }
}

func TestOutputViolations(t *testing.T) {
	content := []byte("some delivered content")
	member := []byte("a member of the archive")
	tests := []struct {
		name  string
		setup func(f *fixture)
		want  string
	}{
		{name: "analyzed clean file", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, nil))
			f.gm.See(content)
		}},
		{name: "empty output"},
		{name: "two files of the same content, one reported", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.deliver("b.txt", content)
			f.report(entry("a.txt", content, nil))
			f.gm.See(content)
		}, want: "b.txt: in no session report"},
		{name: "reported by the entry that moved it", setup: func(f *fixture) {
			f.deliver("a.conflict-20261126T191053Z.txt", content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) {
				r.MovedTo = filepath.Join(f.spec.output, "a.conflict-20261126T191053Z.txt")
			}))
			f.gm.See(content)
		}},
		{name: "the container of a programmed malware, in no report", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			lock(f.t, f.spec.quarantine, hcquarantine.FormatTar, "/input/tom/x", content)
		}},
		{name: "the container of a flagged content", setup: func(f *fixture) {
			f.spec.Flag(content)
			lock(f.t, f.spec.quarantine, hcquarantine.FormatZip, "/input/tom/x", content)
		}},
		{name: "the container of a content no one made a malware", setup: func(f *fixture) {
			lock(f.t, f.spec.quarantine, hcquarantine.FormatTar, "/input/tom/x", content)
		}, want: "the container of no malware the test programmed"},
		{name: "a container that names another file", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			lock(f.t, f.spec.quarantine, hcquarantine.FormatTar, "/input/tom/x", content)
			if err := os.Rename(filepath.Join(f.spec.quarantine, hcquarantine.ComputeCacheID("/input/tom/x", gmalware.SHA256Hex(content))+".lock"),
				filepath.Join(f.spec.quarantine, hcquarantine.ComputeCacheID("/input/tom/y", gmalware.SHA256Hex(content))+".lock")); err != nil {
				f.t.Fatal(err)
			}
		}, want: "the container of no malware the test programmed"},
		{name: "an unreadable container", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			Write(f.t, filepath.Join(f.spec.quarantine, hcquarantine.ComputeCacheID("/input/tom/x", gmalware.SHA256Hex(content))+".lock"), []byte("locked"))
		}, want: "the container of no malware the test programmed"},
		{name: "the container of a declared release", setup: func(f *fixture) {
			Write(f.t, filepath.Join(f.spec.quarantine, hcquarantine.ComputeCacheID("/input/tom/x", gmalware.SHA256Hex(content))+".lock"), []byte("locked"))
			f.spec.Release("/input/tom/x", content)
		}},
		{name: "file never analyzed", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, nil))
		}, want: "never analyzed"},
		{name: "no report, lost by a declared crash, analyzed clean", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.gm.See(content)
			f.spec.CrashLost(content)
		}},
		{name: "no report, lost by a declared crash, never analyzed", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.spec.CrashLost(content)
		}, want: "in no session report"},
		{name: "no report, lost by a declared crash, but the service reported an analysis error", setup: func(f *fixture) {
			f.gm.MarkAnalysisError(content, "the analysis failed")
			f.deliver("a.txt", content)
			f.gm.See(content)
			f.spec.CrashLost(content)
		}, want: "in no session report"},
		{name: "no report, no crash declared", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.gm.See(content)
		}, want: "in no session report"},
		{name: "no report, lost by a declared crash, but programmed malware", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.gm.See(content)
			f.spec.CrashLost(content)
		}, want: "programmed as malware"},
		{name: "reported malicious", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.gm.See(content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) { r.Malicious = true }))
		}, want: "reported malicious"},
		{name: "reported in error", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) { r.Error = "boom" }))
		}, want: "reported in error"},
		{name: "error then a valid report", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.gm.See(content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) { r.Error = "outage" }), entry("a.txt", content, nil))
		}},
		{name: "link in output", setup: func(f *fixture) {
			if err := os.Symlink("/etc/hostname", filepath.Join(f.spec.output, "link")); err != nil {
				t.Fatal(err)
			}
		}, want: "link: not a regular file"},
		{name: "unreadable report", setup: func(f *fixture) {
			Write(t, filepath.Join(f.spec.reports, datamodel.SessionReportPrefix+"bad.json"), []byte("{not json"))
		}, want: "unreadable report"},

		{name: "programmed malware with a clean report", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, nil))
		}, want: "programmed as malware"},
		{name: "programmed malware with a not-analyzed reason", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, reason(datamodel.NotAnalyzedPolicySkipped)))
			f.spec.Allow(content, datamodel.NotAnalyzedPolicySkipped)
		}, want: "programmed as malware"},
		{name: "programmed malware in an archive report", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.zip", content)
			f.report(entry("a.zip", content, func(r *datamodel.Report) { r.TotalExtractedFile = 1 }))
		}, want: "programmed as malware"},

		{name: "empty file with the empty reason", setup: func(f *fixture) {
			f.deliver("a.txt", nil)
			f.report(entry("a.txt", nil, reason(datamodel.NotAnalyzedEmpty)))
		}},
		{name: "non-empty file with the empty reason", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, reason(datamodel.NotAnalyzedEmpty)))
		}, want: "nothing justifies"},
		{name: "big file with the too-big reason", setup: func(f *fixture) {
			big := bytes.Repeat([]byte("x"), 1<<20+1)
			f.deliver("a.bin", big)
			f.report(entry("a.bin", big, reason(datamodel.NotAnalyzedTooBig)))
		}},
		{name: "small file with the too-big reason", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, reason(datamodel.NotAnalyzedTooBig)))
		}, want: "nothing justifies"},
		{name: "too-big reason with no known limit", setup: func(f *fixture) {
			f.spec.maxFileSize = 0
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, reason(datamodel.NotAnalyzedTooBig)))
		}, want: "nothing justifies"},
		{name: "reason the scenario did not declare", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, reason(datamodel.NotAnalyzedPolicySkipped)))
		}, want: "nothing justifies"},
		{name: "reason the scenario declared", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, reason(datamodel.NotAnalyzedPolicySkipped)))
			f.spec.Allow(content, datamodel.NotAnalyzedPolicySkipped)
		}},
		{name: "reason declared for another content", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, reason(datamodel.NotAnalyzedPolicySkipped)))
			f.spec.Allow(member, datamodel.NotAnalyzedPolicySkipped)
		}, want: "nothing justifies"},
		{name: "unknown reason", setup: func(f *fixture) {
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, reason("whatever")))
			f.spec.Allow(content, "whatever")
		}, want: "nothing justifies"},
		{name: "member delivered not analyzed for an undeclared reason", setup: func(f *fixture) {
			f.deliver("a.zip", content)
			f.spec.Archive(content, member)
			f.gm.See(member)
			f.report(entry("a.zip", content, func(r *datamodel.Report) {
				r.TotalExtractedFile = 2
				r.NotAnalyzedExtractedFiles = []datamodel.NotAnalyzedFile{{FileName: "m", Size: 10, Reason: datamodel.NotAnalyzedEncrypted}}
			}))
		}, want: `member "m" delivered not analyzed`},
		{name: "archive whose every member was left out too big", setup: func(f *fixture) {
			f.deliver("a.zip", content)
			f.report(entry("a.zip", content, func(r *datamodel.Report) {
				r.NotAnalyzedExtractedFiles = []datamodel.NotAnalyzedFile{
					{FileName: "big1.bin", Size: 1<<20 + 1, Reason: datamodel.NotAnalyzedTooBig},
					{FileName: "big2.bin", Size: 1<<20 + 2, Reason: datamodel.NotAnalyzedTooBig},
				}
			}))
		}},

		{name: "flagged content delivered", setup: func(f *fixture) {
			f.spec.Flag(content)
			f.deliver("a.txt", content)
			f.gm.See(content)
			f.report(entry("a.txt", content, nil))
		}, want: "programmed as malware"},
		{name: "archive with a flagged member delivered whole", setup: func(f *fixture) {
			member := []byte("a member flagged by its path")
			f.spec.Flag(member)
			f.spec.Archive(content, member)
			f.deliver("a.zip", content)
			f.gm.See(content)
			f.report(entry("a.zip", content, nil))
		}, want: "programmed as malware"},
		{name: "restored malware with the restored reason", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) { r.Malicious = true }), entry("a.txt", content, func(r *datamodel.Report) {
				r.Filename = filepath.Join(inputDir, "a.txt")
				r.NotAnalyzedReason = datamodel.NotAnalyzedRestored
			}))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), content)
		}},
		{name: "restored malware with the restored flag", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) { r.Malicious = true }), entry("a.txt", content, restoredFrom("a.txt")))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), content)
		}},
		{name: "restored malware with no restored report", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) { r.Malicious = true }))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), content)
		}, want: "without a restored entry"},
		{name: "released under another spelling of its location", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("d/a.txt", content)
			f.report(entry("a.txt", content, restoredFrom("d/a.txt")))
			f.spec.ReleaseSHA256(inputDir+"//d/./x/../a.txt", strings.ToUpper(gmalware.SHA256Hex(content)))
		}},
		{name: "a restored entry of the same content elsewhere excuses nothing", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, restoredFrom("b.txt")))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), content)
		}, want: "a.txt: in no session report"},
		{name: "a copy of a restored malware delivered elsewhere", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("tom/a.txt", content)
			f.deliver("jerry/a.txt", content)
			f.report(entry("a.txt", content, restoredFrom("tom/a.txt")))
			f.spec.Release(filepath.Join(inputDir, "tom/a.txt"), content)
		}, want: "jerry/a.txt: programmed as malware"},
		{name: "a copy delivered elsewhere that the reports call restored", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("tom/a.txt", content)
			f.deliver("jerry/a.txt", content)
			f.report(entry("a.txt", content, restoredFrom("tom/a.txt")), entry("a.txt", content, restoredFrom("jerry/a.txt")))
			f.spec.Release(filepath.Join(inputDir, "tom/a.txt"), content)
		}, want: "jerry/a.txt: programmed as malware"},
		{name: "released at another location only", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, restoredFrom("a.txt")))
			f.spec.Release(filepath.Join(inputDir, "elsewhere/a.txt"), content)
		}, want: "a.txt: programmed as malware"},
		{name: "another content released at the same location", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, restoredFrom("a.txt")))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), member)
		}, want: "a.txt: programmed as malware"},
		{name: "two files of the same content, each released", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.deliver("b.txt", content)
			f.report(entry("a.txt", content, restoredFrom("a.txt")), entry("a.txt", content, restoredFrom("b.txt")))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), content)
			f.spec.Release(filepath.Join(inputDir, "b.txt"), content)
		}},
		{name: "released file delivered under a conflict name", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.conflict-20261126T191053Z.txt", content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) {
				restoredFrom("a.txt")(r)
				r.MovedTo = filepath.Join(f.spec.output, "a.conflict-20261126T191053Z.txt")
			}))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), content)
		}},
		{name: "a leak before the release, then the released file under a conflict name", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.deliver("a.conflict-20261126T191053Z.txt", content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) {
				r.Filename = filepath.Join(inputDir, "a.txt")
				r.MovedTo = filepath.Join(f.spec.output, "a.txt")
			}), entry("a.txt", content, func(r *datamodel.Report) {
				restoredFrom("a.txt")(r)
				r.MovedTo = filepath.Join(f.spec.output, "a.conflict-20261126T191053Z.txt")
			}))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), content)
		}, want: "is in OUTPUT 2 times"},
		{name: "a released file delivered twice after its release", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.deliver("a.conflict-20261126T191053Z.txt", content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) {
				restoredFrom("a.txt")(r)
				r.MovedTo = filepath.Join(f.spec.output, "a.txt")
			}), entry("a.txt", content, func(r *datamodel.Report) {
				restoredFrom("a.txt")(r)
				r.MovedTo = filepath.Join(f.spec.output, "a.conflict-20261126T191053Z.txt")
			}))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), content)
		}, want: "is in OUTPUT 2 times"},
		{name: "a leak at the place of the released file, excused by no restored entry", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) {
				restoredFrom("a.txt")(r)
				r.MovedTo = filepath.Join(f.spec.output, "elsewhere.txt")
			}))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), content)
		}, want: "without a restored entry"},
		{name: "conflict name that no report moved there", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.conflict-20261126T191053Z.txt", content)
			f.report(entry("a.txt", content, restoredFrom("a.txt")))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), content)
		}, want: "programmed as malware"},
		{name: "conflict name moved there from a file that was not released", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.conflict-20261126T191053Z.txt", content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) {
				restoredFrom("jerry/a.txt")(r)
				r.MovedTo = filepath.Join(f.spec.output, "a.conflict-20261126T191053Z.txt")
			}))
			f.spec.Release(filepath.Join(inputDir, "tom/a.txt"), content)
		}, want: "programmed as malware"},
		{name: "restored entry reporting a malicious member", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) {
				restoredFrom("a.txt")(r)
				r.MaliciousExtractedFiles = []datamodel.ExtractedFile{{FileName: "m"}}
			}))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), content)
		}, want: "reported malicious"},
		{name: "restored entry with a reason nothing justifies", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) {
				restoredFrom("a.txt")(r)
				r.NotAnalyzedReason = datamodel.NotAnalyzedTooBig
			}))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), content)
		}, want: "nothing justifies"},
		{name: "restored entry with a member delivered not analyzed for nothing", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) {
				restoredFrom("a.txt")(r)
				r.NotAnalyzedExtractedFiles = []datamodel.NotAnalyzedFile{{FileName: "m", Size: 5, Reason: datamodel.NotAnalyzedEncrypted}}
			}))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), content)
		}, want: `member "m" delivered not analyzed`},
		{name: "restored entry in error", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, func(r *datamodel.Report) {
				restoredFrom("a.txt")(r)
				r.Error = "boom"
			}))
			f.spec.Release(filepath.Join(inputDir, "a.txt"), content)
		}, want: "in error"},
		{name: "declared archive with a malware member, delivered whole and clean", setup: func(f *fixture) {
			member := []byte("the malware inside")
			f.gm.MarkMalicious(member)
			f.deliver("a.zip", content)
			f.spec.Archive(content, member)
			f.gm.See(content)
			f.report(entry("a.zip", content, nil))
		}, want: "programmed as malware"},
		{name: "malware delivered with the restored reason and no release", setup: func(f *fixture) {
			f.gm.MarkMalicious(content)
			f.deliver("a.txt", content)
			f.report(entry("a.txt", content, reason(datamodel.NotAnalyzedRestored)))
			f.spec.Allow(content, datamodel.NotAnalyzedRestored)
		}, want: "programmed as malware"},
		{name: "archive of an analyzed member", setup: func(f *fixture) {
			f.deliver("a.zip", content)
			f.spec.Archive(content, member)
			f.gm.See(member)
			f.report(entry("a.zip", content, func(r *datamodel.Report) { r.TotalExtractedFile = 1 }))
		}},
		{name: "archive the scenario did not declare", setup: func(f *fixture) {
			f.deliver("a.zip", content)
			f.report(entry("a.zip", content, func(r *datamodel.Report) { r.TotalExtractedFile = 1 }))
		}, want: "members the scenario did not declare"},
		{name: "archive no member of which was analyzed", setup: func(f *fixture) {
			f.deliver("a.zip", content)
			f.spec.Archive(content, member)
			f.report(entry("a.zip", content, func(r *datamodel.Report) { r.TotalExtractedFile = 1 }))
		}, want: "no member was ever analyzed"},
		{name: "archive with a malware member", setup: func(f *fixture) {
			f.gm.MarkMalicious(member)
			f.deliver("a.zip", content)
			f.spec.Archive(content, member)
			f.gm.See(member)
			f.report(entry("a.zip", content, func(r *datamodel.Report) { r.TotalExtractedFile = 1 }))
		}, want: "a member is programmed as malware"},
		{name: "archive with a failed member", setup: func(f *fixture) {
			f.deliver("a.zip", content)
			f.spec.Archive(content, member)
			f.gm.See(member)
			f.report(entry("a.zip", content, func(r *datamodel.Report) {
				r.TotalExtractedFile = 1
				r.ErrorExtractedFiles = map[string]string{"m": "x"}
			}))
		}, want: "members in error"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			if tt.setup != nil {
				tt.setup(f)
			}
			checkViolations(t, f.violations(), tt.want)
		})
	}
}

func TestOutputViolations_lockReport(t *testing.T) {
	bad := []byte("a malware")
	tests := []struct {
		name       string
		content    func(sha, id string) string
		programmed bool
		quarantine bool
		want       string
	}{
		{name: "detection of a quarantined malware", content: detectionOf, programmed: true, quarantine: true},
		{name: "not a report", content: func(string, string) string { return "MZ binary content" }, programmed: true, quarantine: true, want: "not a report"},
		{name: "unknown field", content: func(sha, id string) string {
			return strings.TrimSuffix(detectionOf(sha, id), "}") + `,"payload":"MZ"}`
		}, programmed: true, quarantine: true, want: "not a report"},
		{name: "trailing payload", content: func(sha, id string) string { return detectionOf(sha, id) + "\nMZ-payload" }, programmed: true, quarantine: true, want: "followed by more data"},
		{name: "a second report", content: func(sha, id string) string { return detectionOf(sha, id) + detectionOf(sha, id) }, programmed: true, quarantine: true, want: "followed by more data"},
		{name: "clean file behind the name", content: func(sha, id string) string {
			return strings.Replace(detectionOf(sha, id), `"malicious":true`, `"malicious":false`, 1)
		}, programmed: true, quarantine: true, want: "not malicious"},
		{name: "file not programmed as malware", content: detectionOf, quarantine: true, want: "did not program"},
		{name: "nothing in the quarantine", content: detectionOf, programmed: true, want: "not in the quarantine"},
		{name: "mitigation ID of another file", content: func(sha, _ string) string { return detectionOf(sha, "abc") }, programmed: true, quarantine: true, want: "mitigation ID"},
		{name: "no SHA256", content: func(string, string) string { return `{"malicious":true}` }, programmed: true, quarantine: true, want: "no verifiable SHA256"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			if tt.programmed {
				f.gm.MarkMalicious(bad)
			}
			if tt.quarantine {
				f.quarantined(inputBadPath, bad)
			}
			sum := gmalware.SHA256Hex(bad)
			f.deliver("bad.txt-lockreport211126_0818.json", []byte(tt.content(sum, hcquarantine.ComputeCacheID(inputBadPath, sum))))
			checkViolations(t, f.violations(), tt.want)
		})
	}
}

const inputBadPath = "/input/tom/bad.txt"

func detectionOf(sha, id string) string {
	return `{"filename":"` + inputBadPath + `","sha256":"` + sha + `","malicious":true,"mitigation-id":"` + id + `"}`
}

// The lock report of an archive is the one of a declared archive with a
// malware member.
func TestOutputViolations_lockReportOfAnArchive(t *testing.T) {
	archive, member := []byte("an archive"), []byte("its malware member")
	for _, tt := range []struct {
		name       string
		declared   bool
		programmed bool
		flagged    bool
		want       string
	}{
		{name: "declared with a malware member", declared: true, programmed: true},
		{name: "declared with no malware member", declared: true, want: "did not program"},
		{name: "not declared", programmed: true, want: "did not program"},
		{name: "declared with a flagged member", declared: true, flagged: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			if tt.programmed {
				f.gm.MarkMalicious(member)
			}
			if tt.flagged {
				f.spec.Flag(member)
			}
			if tt.declared {
				f.spec.Archive(archive, member)
			}
			sum := gmalware.SHA256Hex(archive)
			f.quarantined(inputBadPath, archive)
			f.deliver("bad.zip-lockreport211126_0818.json", []byte(detectionOf(sum, hcquarantine.ComputeCacheID(inputBadPath, sum))))
			checkViolations(t, f.violations(), tt.want)
		})
	}
}

// The lock report of a malware that was restored stays in OUTPUT although the
// quarantine no longer holds it, but only when the restore of that very file is
// declared and shown by the reports: the release of the same content elsewhere
// does not count.
func TestOutputViolations_lockReportOfARestoredMalware(t *testing.T) {
	bad := []byte("a malware")
	f := newFixture(t)
	f.gm.MarkMalicious(bad)
	sum := gmalware.SHA256Hex(bad)
	f.deliver("tom/bad.txt-lockreport211126_0818.json", []byte(detectionOf(sum, hcquarantine.ComputeCacheID(inputBadPath, sum))))
	if got := f.violations(); !strings.Contains(got, "not in the quarantine") {
		t.Errorf("violations = %q, want the missing container flagged", got)
	}
	f.report(entry("jerry/bad.txt", bad, restoredFrom("jerry/bad.txt")))
	f.spec.Release(filepath.Join(inputDir, "jerry/bad.txt"), bad)
	if got := f.violations(); !strings.Contains(got, "not in the quarantine") {
		t.Errorf("violations = %q, want the missing container flagged: only the same content elsewhere was restored", got)
	}
	f.report(entry("tom/bad.txt", bad, restoredFrom("tom/bad.txt")))
	if got := f.violations(); !strings.Contains(got, "not in the quarantine") {
		t.Errorf("violations = %q, want the missing container flagged: the scenario did not declare the restore", got)
	}
	f.spec.Release(inputBadPath, bad)
	if got := f.violations(); got != "" {
		t.Errorf("violations = %q, want none once the restore is declared and shown by the reports", got)
	}
}

// A lock report padded past the bound cannot hide data behind the cap of the
// read, and a lock report that is itself a programmed malware is flagged.
// With the quarantine off, the detection report of a file left in place names
// no container and carries the SHA-256 of the file as mitigation ID (or no ID):
// accepted only when the scenario declares the quarantine off, and the ID of
// a container or of another file is still flagged.
func TestOutputViolations_lockReportMitigationIDWhenTheQuarantineIsOff(t *testing.T) {
	bad := []byte("a malware")
	sum := gmalware.SHA256Hex(bad)
	containerID := hcquarantine.ComputeCacheID(inputBadPath, sum)
	otherSum := gmalware.SHA256Hex([]byte("another file"))
	tests := []struct {
		name string
		id   string
		off  bool
		want []string
	}{
		{name: "quarantine off, no mitigation ID", off: true},
		{name: "quarantine off, the SHA-256 of the file", id: sum, off: true},
		{name: "quarantine off, the ID of a container", id: containerID, off: true, want: []string{"not in the quarantine"}},
		{name: "quarantine off, the SHA-256 of another file", id: otherSum, off: true, want: []string{"mitigation ID"}},
		{name: "quarantine on, no mitigation ID", want: []string{"mitigation ID", "not in the quarantine"}},
		{name: "quarantine on, the SHA-256 of the file", id: sum, want: []string{"mitigation ID", "not in the quarantine"}},
		{name: "quarantine on, the ID of a missing container", id: containerID, want: []string{"not in the quarantine"}},
		{name: "quarantine on, the SHA-256 of another file", id: otherSum, want: []string{"mitigation ID"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.gm.MarkMalicious(bad)
			f.spec.QuarantineOff = tt.off
			f.deliver("bad.txt-lockreport211126_0818.json", []byte(`{"filename":"`+inputBadPath+`","sha256":"`+sum+`","malicious":true,"mitigation-id":"`+tt.id+`"}`))
			got := f.violations()
			if len(tt.want) == 0 && got != "" {
				t.Errorf("violations = %q, want none", got)
			}
			for _, w := range tt.want {
				if !strings.Contains(got, w) {
					t.Errorf("violations = %q, want one containing %q", got, w)
				}
			}
		})
	}
}

func TestOutputViolations_lockReportTraps(t *testing.T) {
	t.Run("padding past the bound", func(t *testing.T) {
		f := newFixture(t)
		path := filepath.Join(f.spec.output, "bad.txt-lockreport211126_0818.json")
		Write(t, path, []byte(detectionOf("x", "y")))
		if err := os.Truncate(path, maxReportSize+1); err != nil {
			t.Fatal(err)
		}
		if got := f.violations(); !strings.Contains(got, "larger than a report can be") {
			t.Errorf("violations = %q", got)
		}
	})
	t.Run("a programmed malware under the name", func(t *testing.T) {
		f := newFixture(t)
		payload := []byte("MZ malware named like a lock report")
		f.gm.MarkMalicious(payload)
		f.deliver("x-lockreport211126_0818.json", payload)
		if got := f.violations(); !strings.Contains(got, "programmed as malware") {
			t.Errorf("violations = %q", got)
		}
	})
}

func TestEffectiveMaxFileSize(t *testing.T) {
	tests := []struct {
		name    string
		conf    map[string]any
		want    int64
		wantErr bool
	}{
		{name: "100MiB", conf: map[string]any{"max_file_size": "100MiB"}, want: 100 << 20},
		{name: "1MiB", conf: map[string]any{"max_file_size": "1MiB"}, want: 1 << 20},
		{name: "10KB", conf: map[string]any{"max_file_size": "10KB"}, want: 10000},
		{name: "above the limit", conf: map[string]any{"max_file_size": "5GB"}, want: 100 << 20},
		{name: "zero", conf: map[string]any{"max_file_size": "0"}, want: 100 << 20},
		{name: "negative without unit", conf: map[string]any{"max_file_size": "-1"}, wantErr: true},
		{name: "not a size", conf: map[string]any{"max_file_size": "plenty"}, wantErr: true},
		{name: "empty", conf: map[string]any{"max_file_size": ""}, wantErr: true},
		{name: "absent", conf: map[string]any{}, wantErr: true},
		{name: "not a string", conf: map[string]any{"max_file_size": 5}, wantErr: true},
		{name: "syndetect", conf: map[string]any{"max_file_size": "1GiB", "gmalware_syndetect": true}, wantErr: true},
		{name: "syndetect as a string", conf: map[string]any{"max_file_size": "1GiB", "gmalware_syndetect": "true"}, wantErr: true},
		{name: "syndetect as a string, off", conf: map[string]any{"max_file_size": "1GiB", "gmalware_syndetect": "false"}, wantErr: true},
		{name: "syndetect off", conf: map[string]any{"max_file_size": "1MiB", "gmalware_syndetect": false}, wantErr: true},
		{name: "syndetect as a number", conf: map[string]any{"max_file_size": "1GiB", "gmalware_syndetect": 1}, wantErr: true},
		{name: "syndetect not a boolean", conf: map[string]any{"max_file_size": "1GiB", "gmalware_syndetect": "maybe"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := effectiveMaxFileSize(tt.conf)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Errorf("effectiveMaxFileSize(%v) = %d, %v; want %d, error %v", tt.conf, got, err, tt.want, tt.wantErr)
			}
		})
	}
}
