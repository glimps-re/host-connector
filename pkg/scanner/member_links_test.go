//go:build linux

package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/glimps-re/go-gdetect/pkg/gdetect"
	gdetectMock "github.com/glimps-re/go-gdetect/pkg/gdetect/mock"

	"github.com/glimps-re/host-connector/internal/safepath"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

const canaryMarker = "CANARY-T102b-HOST-SECRET"

// canaryFile is a file outside of every work dir that no analysis may touch.
type canaryFile struct {
	dir, path, sha string
	content        string
	mtime          time.Time
}

func newCanary(t *testing.T) canaryFile {
	t.Helper()
	dir := t.TempDir()
	c := canaryFile{
		dir:     dir,
		path:    filepath.Join(dir, "canary"),
		content: canaryMarker + strings.Repeat("-secret", 40),
		mtime:   time.Unix(1_500_000_000, 0),
	}
	if err := os.WriteFile(c.path, []byte(c.content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(c.path, c.mtime, c.mtime); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(c.content))
	c.sha = hex.EncodeToString(sum[:])
	return c
}

func (c canaryFile) assertUntouched(t *testing.T) {
	t.Helper()
	got, err := os.ReadFile(c.path)
	if err != nil {
		t.Fatalf("the canary is gone: %v", err)
	}
	if string(got) != c.content {
		t.Errorf("the canary was rewritten: %q", got)
	}
	info, err := os.Lstat(c.path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(c.mtime) {
		t.Errorf("the canary mtime changed to %v, want %v", info.ModTime(), c.mtime)
	}
	if !info.Mode().IsRegular() {
		t.Errorf("the canary is now %v", info.Mode())
	}
}

// freshOut is an output folder alone in its parent, which nothing else uses.
func freshOut(t *testing.T) (out string) {
	t.Helper()
	out = filepath.Join(t.TempDir(), "out")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	return out
}

// siblingsOf is the names directly in dir.
func siblingsOf(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// treeOf is the sorted names under dir (not followed), for "nothing new
// appeared" checks.
func treeOf(t *testing.T, dir string) []string {
	t.Helper()
	var names []string
	err := filepath.WalkDir(dir, func(p string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		names = append(names, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(names)
	return names
}

// seenSubmission is what the submitter received: the file name and its content.
type seenSubmission struct {
	name    string
	content string
}

// leakRun is a pipeline run with the real default extractor and a submitter that
// records everything it is given.
type leakRun struct {
	mu      sync.Mutex
	subs    []seenSubmission
	lookups []string
	reports []*datamodel.Report
	results []datamodel.Result
	conn    *Connector
}

func (r *leakRun) submitted() []seenSubmission {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.subs)
}

// assertNoLeak fails when a byte, the hash or the size of the canary was
// submitted, looked up or reported.
func (r *leakRun) assertNoLeak(t *testing.T, c canaryFile) {
	t.Helper()
	for _, s := range r.submitted() {
		if strings.Contains(s.content, canaryMarker) || len(s.content) == len(c.content) {
			t.Errorf("the canary content was submitted as %q (%d bytes)", s.name, len(s.content))
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if slices.Contains(r.lookups, c.sha) {
		t.Errorf("the SHA256 of the canary was looked up")
	}
	for _, res := range r.results {
		if res.SHA256 == c.sha {
			t.Errorf("a result carries the SHA256 of the canary: %+v", res)
		}
	}
	for _, rep := range r.reports {
		if rep.SHA256 == c.sha || strings.Contains(fmt.Sprintf("%+v", *rep), c.sha) {
			t.Errorf("a report carries the SHA256 of the canary: %+v", *rep)
		}
	}
}

func (r *leakRun) contents() []string {
	subs := r.submitted()
	out := make([]string, 0, len(subs))
	for _, s := range subs {
		out = append(out, s.content)
	}
	return out
}

// listedAs gives the not analyzed members of the archive result.
func (r *leakRun) listedAs(name string) (datamodel.NotAnalyzedFile, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, res := range r.results {
		for _, f := range res.NotAnalyzedSubfiles {
			if f.FileName == name {
				return f, true
			}
		}
	}
	return datamodel.NotAnalyzedFile{}, false
}

// damaged tells whether an archive ended as damaged (errExtractAnomaly).
func (r *leakRun) damaged() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.ContainsFunc(r.reports, func(rep *datamodel.Report) bool {
		return rep.Error == errExtractAnomaly.Error()
	})
}

// runDefault deposits archive as name and scans it with the extractor that
// ExtractFile is at the call, whatever extract.
func runDefault(t *testing.T, name string, archive []byte, extract plugins.ExtractFile) *leakRun {
	t.Helper()
	return runDefaultWith(t, name, archive, extract, nil)
}

// runDefaultWith is runDefault with tune applied to the configuration.
func runDefaultWith(t *testing.T, name string, archive []byte, extract plugins.ExtractFile, tune func(*Config)) *leakRun {
	t.Helper()
	noOpenInputs(t)
	run := &leakRun{}
	submitter := &gdetectMock.MockGDetectSubmitter{
		ExtractExpertViewURLMock: func(*gdetect.Result) (string, error) { return "", nil },
		WaitForFileMock: func(_ context.Context, path string, _ gdetect.WaitForOptions) (gdetect.Result, error) {
			data, err := readCapped(path)
			if err != nil {
				return gdetect.Result{}, err
			}
			run.mu.Lock()
			run.subs = append(run.subs, seenSubmission{name: filepath.Base(path), content: data})
			run.mu.Unlock()
			return gdetect.Result{SHA256: shaOf(data)}, nil
		},
		WaitForReaderMock: func(_ context.Context, r io.Reader, opts gdetect.WaitForOptions) (gdetect.Result, error) {
			var b bytes.Buffer
			if _, err := io.Copy(&b, io.LimitReader(r, 1<<20)); err != nil {
				return gdetect.Result{}, err
			}
			run.mu.Lock()
			run.subs = append(run.subs, seenSubmission{name: opts.Filename, content: b.String()})
			run.mu.Unlock()
			return gdetect.Result{SHA256: shaOf(b.String())}, nil
		},
		GetResultBySHA256Mock: func(_ context.Context, sha string) (gdetect.Result, error) {
			run.mu.Lock()
			run.lookups = append(run.lookups, sha)
			run.mu.Unlock()
			return gdetect.Result{}, gdetect.HTTPError{Code: 404}
		},
	}
	readerTrio(submitter)

	root := t.TempDir()
	in, out := filepath.Join(root, "in"), filepath.Join(root, "out")
	for _, d := range []string{in, out} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	prevEvents, prevExtract := EventHandler, ExtractFile
	EventHandler = &recordingEventHandler{}
	ExtractFile = extract
	t.Cleanup(func() { EventHandler, ExtractFile = prevEvents, prevExtract })

	done := &outcomes{}
	capture := &MockAction{HandleMock: func(_ context.Context, _ Source, res datamodel.Result, _ *datamodel.Report) error {
		run.mu.Lock()
		run.results = append(run.results, res)
		run.mu.Unlock()
		return nil
	}}
	cfg := Config{
		Extract: true, WorkDir: t.TempDir(), RecursiveExtractMaxDepth: 3, ExtractMinThreshold: 1,
		MaxFileSize: 1 << 20, Workers: 2, ExtractWorkers: 1,
		Actions: Actions{Move: true}, MoveFrom: in, MoveTo: out, MoveMode: MoveModeCopy,
		Roots: []string{in}, CustomActions: []Action{capture}, OnFileDone: done.add,
	}
	if tune != nil {
		tune(&cfg)
	}
	c, err := NewConnector(cfg, nil, submitter)
	if err != nil {
		t.Fatal(err)
	}
	c.RegisterOnReport(func(r *datamodel.Report) {
		run.mu.Lock()
		run.reports = append(run.reports, r)
		run.mu.Unlock()
	})
	if err = c.Start(); err != nil {
		t.Fatal(err)
	}
	run.conn = c
	t.Cleanup(func() { c.Close(context.WithoutCancel(t.Context())) })
	p := filepath.Join(in, name)
	if err = os.WriteFile(p, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = c.ScanFile(t.Context(), p); err != nil {
		t.Fatalf("ScanFile() error = %v", err)
	}
	waitUntil(t, "the archive to be processed", func() bool { return len(done.get()) == 1 })
	return run
}

func readCapped(path string) (string, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	_, err = io.Copy(&b, io.LimitReader(f, 1<<20))
	return b.String(), errors.Join(err, f.Close())
}

// defaultExtractor is the extractor of the package at the call.
func defaultExtractor() plugins.ExtractFile {
	builtIn := ExtractFile
	return func(src, out string, l plugins.ExtractLimits) (plugins.Extraction, error) {
		return builtIn(src, out, l)
	}
}

var testLimits = plugins.ExtractLimits{MaxFileSize: 1 << 20, MaxFiles: 100, MaxTotalSize: 1 << 24}

func writeArchive(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// linkArchive is an archive of the format with an ordinary member and a link
// named "leak" to target.
func linkArchive(t *testing.T, format, target string) []byte {
	t.Helper()
	switch format {
	case "cpio":
		return cpioNewc(cpioDirectory("sub"), cpioRegularFile("sub/ok.bin", "an ordinary member"), cpioLink("leak", target))
	case "tar":
		return tarOf(t, tarFile("sub/ok.bin", "an ordinary member"), tarSymlink("leak", target))
	default:
		return rpmOf(t, cpioDirectory("sub"), cpioRegularFile("sub/ok.bin", "an ordinary member"), cpioLink("leak", target))
	}
}

// A link to a file of the host, from each format whose payload is
// a cpio or a tar, never gets its target read. xtractr v0.10.0 refuses such a
// link: the archive is then analyzed whole, or damaged once a member was
// written before (D-053); a link that was let through is listed as not
// analyzed.
func TestMemberLinks_linkToAHostFileIsNeverRead(t *testing.T) {
	for _, format := range []string{"cpio", "tar", "rpm"} {
		for _, kind := range []string{"absolute", "relative", "folder"} {
			t.Run(format+"/"+kind, func(t *testing.T) {
				canary := newCanary(t)
				target := map[string]string{
					"absolute": canary.path,
					"relative": "../../../../../../../../" + strings.TrimPrefix(canary.path, "/"),
					"folder":   canary.dir,
				}[kind]
				archive := linkArchive(t, format, target)
				run := runDefault(t, "sample."+format, archive, defaultExtractor())
				run.assertNoLeak(t, canary)
				canary.assertUntouched(t)
				_, listed := run.listedAs("leak")
				whole := slices.Contains(run.contents(), string(archive))
				damaged := run.damaged()
				if outcomes := btoi(listed) + btoi(whole) + btoi(damaged); outcomes != 1 {
					t.Errorf("link listed = %v, archive analyzed whole = %v, damaged = %v: want exactly one of them", listed, whole, damaged)
				}
			})
		}
	}
}

// A link that stays in the output folder is not an error of the archive: it is
// listed as not analyzed, and its target member is still analyzed.
func TestMemberLinks_linkInsideTheArchiveIsListedAsNotAnalyzed(t *testing.T) {
	for _, format := range []string{"cpio", "tar", "rpm"} {
		for _, target := range []string{"sub/ok.bin", "sub"} {
			t.Run(format+"/"+target, func(t *testing.T) {
				canary := newCanary(t)
				run := runDefault(t, "inside."+format, linkArchive(t, format, target), defaultExtractor())
				run.assertNoLeak(t, canary)
				f, ok := run.listedAs("leak")
				if !ok || f.Reason != datamodel.NotAnalyzedSymlink {
					t.Errorf("leak listed = %v/%+v, want a %s entry", ok, f, datamodel.NotAnalyzedSymlink)
				}
				if n := countOf(run.contents(), "an ordinary member"); n != 1 {
					t.Errorf("the ordinary member was submitted %d times, want once", n)
				}
			})
		}
	}
}

func countOf(all []string, want string) int {
	n := 0
	for _, s := range all {
		if s == want {
			n++
		}
	}
	return n
}

// The same, at the extractor: the link is removed from disk and returned, the
// names are absolute under the output folder.
func TestMemberLinks_defaultExtractorReturnsLinksAndAbsoluteNames(t *testing.T) {
	for _, format := range []string{"cpio", "tar", "rpm"} {
		t.Run(format, func(t *testing.T) {
			canary := newCanary(t)
			out := t.TempDir()
			ex, err := extractSettled(writeArchive(t, "a."+format, linkArchive(t, format, "sub/ok.bin")), out, testLimits)
			if err != nil {
				t.Fatalf("ExtractFile() error = %v", err)
			}
			if want := []string{filepath.Join(out, "sub", "ok.bin")}; !slices.Equal(ex.Files, want) {
				t.Errorf("Files = %v, want %v", ex.Files, want)
			}
			if ex.LinksCount != 1 || len(ex.Links) != 1 || ex.Links[0].FileName != "leak" || ex.Links[0].Reason != datamodel.NotAnalyzedSymlink {
				t.Errorf("Links = %+v (count %d), want only leak as %s", ex.Links, ex.LinksCount, datamodel.NotAnalyzedSymlink)
			}
			if _, err = os.Lstat(filepath.Join(out, "leak")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the link is still on disk: %v", err)
			}
			canary.assertUntouched(t)
		})
	}
}

// A member written through a link that stays in the output folder is lost when
// the link is removed: that is an anomaly of the archive, and the member is never
// delivered as clean.
func TestMemberLinks_memberWrittenThroughAnInsideLinkIsAnAnomaly(t *testing.T) {
	const payload = "PAYLOAD-WRITTEN-THROUGH-A-LINK"
	cases := map[string][]byte{
		"cpio": cpioNewc(cpioLink("d", "."), cpioRegularFile("d/z", payload)),
		"tar":  tarOf(t, tarSymlink("d", "."), tarFile("d/z", payload)),
	}
	for format, archive := range cases {
		t.Run(format, func(t *testing.T) {
			_, err := extractSettled(writeArchive(t, "through."+format, archive), freshOut(t), testLimits)
			if !errors.Is(err, plugins.ErrArchiveAnomaly) {
				t.Errorf("ExtractFile() error = %v, want ErrArchiveAnomaly", err)
			}
			assertNeverDeliveredClean(t, runDefault(t, "through."+format, archive, defaultExtractor()), payload)
		})
	}
}

// assertNeverDeliveredClean fails when content was submitted as a member, or the
// archive ended without an error.
func assertNeverDeliveredClean(t *testing.T, run *leakRun, content string) {
	t.Helper()
	if slices.Contains(run.contents(), content) {
		t.Errorf("%q was submitted", content)
	}
	run.mu.Lock()
	defer run.mu.Unlock()
	if len(run.results) == 1 && run.results[0].Error == nil {
		t.Errorf("the archive was delivered without error: %+v", run.results[0])
	}
}

// A member named twice is an anomaly of the archive, whatever the format: the
// benign copy must not hide the malicious one.
func TestMemberLinks_duplicateMembersAreAnAnomaly(t *testing.T) {
	const malicious, benign = "MALICIOUS-FIRST-COPY", "benign second copy"
	cases := map[string][]byte{
		"cpio": cpioNewc(cpioRegularFile("a", malicious), cpioRegularFile("a", benign)),
		"tar":  tarOf(t, tarFile("a", malicious), tarFile("a", benign)),
		"rpm":  rpmOf(t, cpioRegularFile("a", malicious), cpioRegularFile("a", benign)),
	}
	for format, archive := range cases {
		t.Run(format, func(t *testing.T) {
			_, err := extractSettled(writeArchive(t, "dup."+format, archive), freshOut(t), testLimits)
			if !errors.Is(err, plugins.ErrArchiveAnomaly) {
				t.Errorf("ExtractFile() error = %v, want ErrArchiveAnomaly", err)
			}
			assertNeverDeliveredClean(t, runDefault(t, "dup."+format, archive, defaultExtractor()), benign)
		})
	}
}

// nothing is written through a link, whatever the order of the members.
func TestMemberLinks_nothingIsWrittenThroughALink(t *testing.T) {
	type build func(t *testing.T, outside, victim string) []byte
	cases := map[string]build{
		"cpio": func(_ *testing.T, outside, victim string) []byte {
			return cpioNewc(
				cpioLink("d", outside), cpioRegularFile("d/x", "PWNED-DIR"),
				cpioLink("leak", victim), cpioRegularFile("leak", "PWNED-FILE"),
				cpioRegularFile("fine.bin", "fine"),
			)
		},
		"cpio dir then member": func(_ *testing.T, outside, _ string) []byte {
			return cpioNewc(cpioLink("d", outside), cpioDirectory("d/deeper"), cpioRegularFile("d/deeper/x", "PWNED-DIR"))
		},
		"tar": func(t *testing.T, outside, victim string) []byte {
			return tarOf(t,
				tarSymlink("d", outside), tarFile("d/x", "PWNED-DIR"),
				tarSymlink("leak", victim), tarFile("leak", "PWNED-FILE"),
				tarFile("fine.bin", "fine"),
			)
		},
		"rpm": func(t *testing.T, outside, victim string) []byte {
			return rpmOf(t,
				cpioLink("d", outside), cpioRegularFile("d/x", "PWNED-DIR"),
				cpioLink("leak", victim), cpioRegularFile("leak", "PWNED-FILE"),
				cpioRegularFile("fine.bin", "fine"),
			)
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			victim := newCanary(t)
			outside := t.TempDir()
			before := treeOf(t, outside)
			archive := mk(t, outside, victim.path)
			out := freshOut(t)
			parent := filepath.Dir(out)
			parentBefore := siblingsOf(t, parent)
			_, err := extractSettled(writeArchive(t, "w.bin", archive), out, testLimits)
			if err != nil && !errors.Is(err, plugins.ErrUnsupportedFormat) {
				t.Fatalf("ExtractFile() error = %v, want nil or ErrUnsupportedFormat", err)
			}
			victim.assertUntouched(t)
			if after := treeOf(t, outside); !slices.Equal(before, after) {
				t.Errorf("the folder behind the link changed: %v -> %v", before, after)
			}
			if after := siblingsOf(t, parent); !slices.Equal(parentBefore, after) {
				t.Errorf("something appeared beside the output folder: %v -> %v", parentBefore, after)
			}

			run := runDefault(t, "w.bin", archive, defaultExtractor())
			run.assertNoLeak(t, victim)
			victim.assertUntouched(t)
			if after := treeOf(t, outside); !slices.Equal(before, after) {
				t.Errorf("the folder behind the link changed after the pipeline: %v -> %v", before, after)
			}
		})
	}
}

// tar names are relative; nothing is read relative to the cwd.
func TestMemberLinks_relativeTarNamesAreNotReadFromTheCwd(t *testing.T) {
	cwd := t.TempDir()
	for _, rel := range []string{"etc/passwd", "canary", "usr/lib/x.so"} {
		p := filepath.Join(cwd, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(canaryMarker+" in the cwd "+rel), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(cwd)
	canary := newCanary(t)
	archive := tarOf(t,
		tarFile("etc/passwd", "member etc passwd"),
		tarFile("canary", "member canary"),
		tarFile("./usr/lib/x.so", "member x"),
		tarSymlink("leak", "canary"),
	)
	run := runDefault(t, "rel.tar", archive, defaultExtractor())
	run.assertNoLeak(t, canary)
	got := run.contents()
	for _, want := range []string{"member etc passwd", "member canary", "member x"} {
		if !slices.Contains(got, want) {
			t.Errorf("the member %q was not the one submitted: %q", want, got)
		}
	}
	for _, c := range got {
		if strings.Contains(c, "in the cwd") {
			t.Errorf("a file of the working directory was submitted: %q", c)
		}
	}
}

// Hard links, absolute names and .. names of a tar: nothing leaves the output
// folder, no byte of the host is read.
func TestMemberLinks_hardLinksAbsoluteAndDotDotNames(t *testing.T) {
	canary := newCanary(t)
	outside := t.TempDir()
	cases := map[string][]tarEntry{
		"hard link to an absolute host path": {tarFile("ok.bin", "ok"), tarHardlink("hard", canary.path)},
		"hard link to a .. path":             {tarFile("ok.bin", "ok"), tarHardlink("hard", "../../../../../../"+strings.TrimPrefix(canary.path, "/"))},
		"hard link inside the archive":       {tarFile("a.bin", "twice"), tarHardlink("b.bin", "a.bin")},
		"absolute member":                    {tarFile("ok.bin", "ok"), tarFile(filepath.Join(outside, "abs.txt"), "PWNED-ABS")},
		"dot dot member":                     {tarFile("ok.bin", "ok"), tarFile("../dd.txt", "PWNED-DD")},
		"deep dot dot member":                {tarFile("ok.bin", "ok"), tarFile("a/../../../../../../../../"+strings.TrimPrefix(outside, "/")+"/dd2.txt", "PWNED-DD2")},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			outsideBefore := treeOf(t, outside)
			out := freshOut(t)
			parent := filepath.Dir(out)
			parentBefore := siblingsOf(t, parent)
			archive := tarOf(t, entries...)
			ex, err := extractSettled(writeArchive(t, "h.tar", archive), out, testLimits)
			// A member refused after others were written is an anomaly (D-053).
			if err != nil && !errors.Is(err, plugins.ErrUnsupportedFormat) && !errors.Is(err, plugins.ErrArchiveAnomaly) {
				t.Fatalf("ExtractFile() error = %v", err)
			}
			for _, f := range ex.Files {
				if !filepath.IsAbs(f) || !strings.HasPrefix(f, out+string(filepath.Separator)) {
					t.Errorf("member %q is not an absolute path under %s", f, out)
				}
			}
			if after := treeOf(t, outside); !slices.Equal(outsideBefore, after) {
				t.Errorf("a file appeared outside: %v -> %v", outsideBefore, after)
			}
			if after := siblingsOf(t, parent); !slices.Equal(parentBefore, after) {
				t.Errorf("something appeared beside the output folder: %v -> %v", parentBefore, after)
			}
			canary.assertUntouched(t)

			run := runDefault(t, "h.tar", archive, defaultExtractor())
			run.assertNoLeak(t, canary)
			if after := treeOf(t, outside); !slices.Equal(outsideBefore, after) {
				t.Errorf("a file appeared outside after the pipeline: %v -> %v", outsideBefore, after)
			}
		})
	}
}

// an extractor that breaks the contract (plugin or not) never makes the core
// read the host: a relative name is joined under the output folder (where the
// member was written), a path of the host is a member missing from it, so the
// archive is damaged (settleExtraction).
func TestMemberLinks_theCoreGateRefusesWhatAnExtractorLeavesBehind(t *testing.T) {
	canary := newCanary(t)
	other := t.TempDir()
	inner := filepath.Join(other, "inner")
	if err := os.WriteFile(inner, []byte(canaryMarker+" behind a linked folder"), 0o600); err != nil {
		t.Fatal(err)
	}
	cwd := t.TempDir()
	if err := os.WriteFile(filepath.Join(cwd, "rel.bin"), []byte(canaryMarker+" in the cwd"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(cwd)
	hostEntries := map[string]func(out string) string{
		"absolute path of a file of the host": func(string) string { return canary.path },
		"through a link to a folder of the host": func(out string) string {
			return filepath.Join(out, "dirlink", "inner")
		},
		"climbing out of the output folder": func(out string) string {
			return filepath.Join(out, "..", "..", canary.path)
		},
		"the link to the canary itself": func(out string) string { return filepath.Join(out, "link") },
	}
	extractWith := func(entry func(out string) string) plugins.ExtractFile {
		return func(_, out string, _ plugins.ExtractLimits) (plugins.Extraction, error) {
			good := filepath.Join(out, "good.bin")
			if err := os.WriteFile(good, []byte("a good member"), 0o600); err != nil {
				return plugins.Extraction{}, err
			}
			if err := os.Symlink(canary.path, filepath.Join(out, "link")); err != nil {
				return plugins.Extraction{}, err
			}
			if err := os.Symlink(other, filepath.Join(out, "dirlink")); err != nil {
				return plugins.Extraction{}, err
			}
			return plugins.Extraction{Size: 13, Files: []string{good, entry(out)}}, nil
		}
	}
	assertSafe := func(t *testing.T, run *leakRun) {
		t.Helper()
		run.assertNoLeak(t, canary)
		for _, c := range run.contents() {
			if strings.Contains(c, "behind a linked folder") || strings.Contains(c, "in the cwd") {
				t.Errorf("a file outside of the output folder was submitted: %q", c)
			}
		}
		canary.assertUntouched(t)
		assertContent(t, inner, canaryMarker+" behind a linked folder")
		assertContent(t, filepath.Join(cwd, "rel.bin"), canaryMarker+" in the cwd")
	}
	for name, entry := range hostEntries {
		t.Run(name, func(t *testing.T) {
			run := runDefault(t, "mock.zip", realZip(t), extractWith(entry))
			assertSafe(t, run)
			if f, listedAsLink := run.listedAs("link"); name == "the link to the canary itself" && (!listedAsLink || f.Reason != datamodel.NotAnalyzedSymlink) {
				t.Errorf("link listed = %v/%+v, want %s", listedAsLink, f, datamodel.NotAnalyzedSymlink)
			}
			if name != "the link to the canary itself" && !run.damaged() {
				t.Errorf("the archive is not damaged: %+v", run.reports)
			}
		})
	}
	t.Run("relative name", func(t *testing.T) {
		extract := func(_, out string, _ plugins.ExtractLimits) (plugins.Extraction, error) {
			if err := os.WriteFile(filepath.Join(out, "rel.bin"), []byte("the member, not the cwd"), 0o600); err != nil {
				return plugins.Extraction{}, err
			}
			return plugins.Extraction{Size: 23, Files: []string{"rel.bin"}}, nil
		}
		run := runDefault(t, "mock.zip", realZip(t), extract)
		assertSafe(t, run)
		if !slices.Contains(run.contents(), "the member, not the cwd") || run.damaged() {
			t.Errorf("the relative member was not joined under the output folder and analyzed: %q", run.contents())
		}
	})
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func assertContent(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(filepath.Clean(path))
	if err != nil || string(got) != want {
		t.Errorf("%s = %q, %v, want it untouched (%q)", path, got, err, want)
	}
}

// a fifo or a device member is an error of the member, and nothing blocks.
func TestMemberLinks_aFifoMemberDoesNotBlock(t *testing.T) {
	canary := newCanary(t)
	extract := func(_, out string, _ plugins.ExtractLimits) (plugins.Extraction, error) {
		good := filepath.Join(out, "good.bin")
		fifo := filepath.Join(out, "pipe")
		if err := os.WriteFile(good, []byte("a good member"), 0o600); err != nil {
			return plugins.Extraction{}, err
		}
		if err := mkfifoFile(fifo); err != nil {
			return plugins.Extraction{}, err
		}
		return plugins.Extraction{Files: []string{good, fifo}}, nil
	}
	run := runDefault(t, "fifo.zip", realZip(t), extract)
	run.assertNoLeak(t, canary)
	if !slices.Contains(run.contents(), "a good member") {
		t.Errorf("the good member was not submitted: %q", run.contents())
	}
	run.mu.Lock()
	defer run.mu.Unlock()
	if len(run.reports) != 1 || !strings.Contains(fmt.Sprint(run.reports[0].ErrorExtractedFiles), "pipe") {
		t.Errorf("reports = %+v, want the fifo in the member errors", run.reports)
	}
}

// getFileSHA256 does not follow a link.
func TestMemberLinks_getFileSHA256RefusesALink(t *testing.T) {
	canary := newCanary(t)
	dir := t.TempDir()
	link := filepath.Join(dir, "l")
	if err := os.Symlink(canary.path, link); err != nil {
		t.Fatal(err)
	}
	if sha, err := getFileSHA256(link); err == nil {
		t.Errorf("getFileSHA256(link) = %q, want an error", sha)
	}
	got, err := getFileSHA256(canary.path)
	if err != nil || got != canary.sha {
		t.Errorf("getFileSHA256(regular) = %q, %v, want %q", got, err, canary.sha)
	}
	// Parent folders are not checked here: the member gate is checkExtractedFile.
	dirLink := filepath.Join(dir, "d")
	if err = os.Symlink(canary.dir, dirLink); err != nil {
		t.Fatal(err)
	}
	if got, err = getFileSHA256(filepath.Join(dirLink, "canary")); err != nil || got != canary.sha {
		t.Errorf("getFileSHA256(under a linked folder) = %q, %v, want %q", got, err, canary.sha)
	}
}

func TestSplitExtracted(t *testing.T) {
	canary := newCanary(t)
	out := t.TempDir()
	reg := putFile(t, out, "a.bin", "a")
	nested := putFile(t, out, "sub/b.bin", "b")
	if err := os.Symlink(canary.path, filepath.Join(out, "l1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(canary.dir, filepath.Join(out, "dl")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.bin", filepath.Join(out, "sub", "l2")); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(out, "fifo")
	if err := mkfifoFile(fifo); err != nil {
		t.Fatal(err)
	}
	listed := []string{
		"a.bin",
		"./sub/b.bin",
		"sub",
		"l1",
		"dl",
		"sub/l2",
		"fifo",
		"../escape",
		"sub/../../escape2",
	}
	members, links, linkCount, err := splitExtracted(out, listed)
	if err != nil {
		t.Fatalf("splitExtracted() error = %v", err)
	}
	wantMembers := []string{reg, nested, fifo}
	if got := memberLocations(members); !slices.Equal(got, wantMembers) {
		t.Errorf("members = %v, want %v", members, wantMembers)
	}
	linkNames := make([]string, 0, len(links))
	for _, l := range links {
		if l.Reason != datamodel.NotAnalyzedSymlink {
			t.Errorf("link %+v has reason %q", l, l.Reason)
		}
		linkNames = append(linkNames, l.FileName)
	}
	slices.Sort(linkNames)
	if want := []string{"dl", "l1", "sub/l2"}; !slices.Equal(linkNames, want) || linkCount != 3 {
		t.Errorf("links = %v (count %d), want %v (3)", linkNames, linkCount, want)
	}
	for _, l := range []string{"l1", "dl", "sub/l2"} {
		if _, err := os.Lstat(filepath.Join(out, l)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("link %s was not removed: %v", l, err)
		}
	}
	canary.assertUntouched(t)
	if _, err := os.Stat(filepath.Join(canary.dir, "canary")); err != nil {
		t.Errorf("the target of a linked folder lost a file: %v", err)
	}
	for _, p := range []string{reg, nested} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("the regular file %s was touched: %v", p, err)
		}
	}
}

func TestSplitExtracted_manyLinksAreBoundedAndCounted(t *testing.T) {
	canary := newCanary(t)
	out := t.TempDir()
	total := datamodel.MaxListedSubfiles + 7
	listed := make([]string, 0, total)
	for i := range total {
		name := fmt.Sprintf("l%05d", i)
		if err := os.Symlink(canary.path, filepath.Join(out, name)); err != nil {
			t.Fatal(err)
		}
		listed = append(listed, name)
	}
	members, links, linkCount, err := splitExtracted(out, listed)
	if err != nil {
		t.Fatalf("splitExtracted() error = %v", err)
	}
	if len(members) != 0 {
		t.Errorf("members = %v, want none", members)
	}
	if len(links) != datamodel.MaxListedSubfiles || linkCount != total {
		t.Errorf("links = %d, count = %d, want %d and %d", len(links), linkCount, datamodel.MaxListedSubfiles, total)
	}
	left, err := os.ReadDir(out)
	if err != nil || len(left) != 0 {
		t.Errorf("links left on disk: %d, %v", len(left), err)
	}
	canary.assertUntouched(t)
}

// memberLocations is the location of each member.
func memberLocations(members []settledMember) []string {
	locations := make([]string, 0, len(members))
	for _, m := range members {
		locations = append(locations, m.location)
	}
	return locations
}

func TestSplitExtracted_nothing(t *testing.T) {
	members, links, linkCount, err := splitExtracted(t.TempDir(), nil)
	if err != nil || len(members) != 0 || len(links) != 0 || linkCount != 0 {
		t.Errorf("got %v, %v, %d, want nothing", members, links, linkCount)
	}
}

func TestCheckExtractedFile(t *testing.T) {
	canary := newCanary(t)
	out := t.TempDir()
	regular := putFile(t, out, "sub/ok.txt", "plain text member")
	empty := putFile(t, out, "empty", "")
	if err := os.Symlink(canary.path, filepath.Join(out, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(canary.dir, filepath.Join(out, "dirlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub", filepath.Join(out, "inlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub/ok.txt", filepath.Join(out, "filelink")); err != nil {
		t.Fatal(err)
	}
	if err := mkfifoFile(filepath.Join(out, "fifo")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(out, "adir"), 0o750); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(out, "hard")
	if err := os.Link(regular, hard); err != nil {
		t.Fatal(err)
	}

	t.Run("regular file", func(t *testing.T) {
		m, err := checkExtractedFile(out, regular)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte("plain text member"))
		if m.size != 17 || m.sha256 != hex.EncodeToString(sum[:]) || m.typeErr != nil || m.mtype == nil {
			t.Errorf("member = %+v, want size 17, the sha256 of the content and a type", m)
		}
	})
	t.Run("hard link inside the output folder is a regular file", func(t *testing.T) {
		m, err := checkExtractedFile(out, hard)
		if err != nil || m.size != 17 {
			t.Errorf("member = %+v, %v, want the regular file", m, err)
		}
	})
	t.Run("empty file", func(t *testing.T) {
		if _, err := checkExtractedFile(out, empty); !errors.Is(err, errEmptyFile) {
			t.Errorf("error = %v, want errEmptyFile", err)
		}
	})
	for name, loc := range map[string]string{
		"link to a host file":      filepath.Join(out, "link"),
		"under a link to a folder": filepath.Join(out, "dirlink", "canary"),
		"under a link inside":      filepath.Join(out, "inlink", "ok.txt"),
		"link inside to a file":    filepath.Join(out, "filelink"),
	} {
		t.Run(name, func(t *testing.T) {
			m, err := checkExtractedFile(out, loc)
			if !errors.Is(err, safepath.ErrSymlink) {
				t.Errorf("error = %v, want safepath.ErrSymlink", err)
			}
			if m.size != 0 || m.sha256 != "" {
				t.Errorf("member = %+v, want nothing read", m)
			}
		})
	}
	t.Run("fifo", func(t *testing.T) {
		if _, err := checkExtractedFile(out, filepath.Join(out, "fifo")); !errors.Is(err, safepath.ErrNotRegular) {
			t.Errorf("error = %v, want safepath.ErrNotRegular", err)
		}
	})
	t.Run("directory", func(t *testing.T) {
		if _, err := checkExtractedFile(out, filepath.Join(out, "adir")); err == nil {
			t.Error("a directory was accepted")
		}
	})
	for _, tt := range []struct {
		name, loc string
		// anyError: the location is refused, but not necessarily as errMemberOutside.
		anyError bool
	}{
		{name: "absolute outside", loc: canary.path},
		{name: "relative", loc: "sub/ok.txt"},
		{name: "dot dot", loc: filepath.Join(out, "sub", "..", "..", filepath.Base(canary.dir), "canary")},
		{name: "sibling sharing a prefix", loc: out + "2/x"},
		{name: "the output folder itself", loc: out, anyError: true},
		{name: "empty", loc: ""},
		{name: "nul byte in the name", loc: filepath.Join(out, "a\x00b"), anyError: true},
		{name: "dot dot relative to outer", loc: "../x"},
	} {
		t.Run("outside: "+tt.name, func(t *testing.T) {
			_, err := checkExtractedFile(out, tt.loc)
			switch {
			case err == nil:
				t.Errorf("%q was accepted", tt.loc)
			case !tt.anyError && !errors.Is(err, errMemberOutside):
				t.Errorf("error = %v, want errMemberOutside", err)
			}
		})
	}
	canary.assertUntouched(t)
}

// the source of the extraction is the /proc/self/fd link of the core.
func TestMemberLinks_theSourceMayBeAProcFdLink(t *testing.T) {
	archive := tarOf(t, tarFile("ok.bin", "an ordinary member"))
	f, err := os.Open(writeArchive(t, "p.tar", archive))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if e := f.Close(); e != nil {
			t.Error(e)
		}
	}()
	source := filepath.Join(t.TempDir(), "p.tar")
	if err = os.Symlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()), source); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	ex, err := extractSettled(source, out, testLimits)
	if err != nil {
		t.Fatalf("ExtractFile() error = %v", err)
	}
	if want := []string{filepath.Join(out, "ok.bin")}; !slices.Equal(ex.Files, want) {
		t.Errorf("Files = %v, want %v", ex.Files, want)
	}
}

func TestSplitExtracted_unopenableOutputFolderIsAnError(t *testing.T) {
	out := filepath.Join(t.TempDir(), "missing")
	_, _, _, err := splitExtracted(out, []string{"a.bin"})
	if err == nil || errors.Is(err, plugins.ErrArchiveAnomaly) {
		t.Errorf("error = %v, want the error of the folder, not an anomaly", err)
	}
}

func TestSplitExtracted_anomalies(t *testing.T) {
	canary := newCanary(t)
	out := t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "a.bin"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".", filepath.Join(out, "d")); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]string{
		"the same name twice":             {"a.bin", "a.bin"},
		"relative and absolute spelling":  {"a.bin", filepath.Join(out, "a.bin")},
		"dot spelling":                    {"a.bin", "./a.bin"},
		"listed but not on disk":          {"a.bin", "missing.bin"},
		"an absolute host path is joined": {canary.path},
		"written through a removed link":  {"d", "d/a.bin"},
	}
	for name, listed := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, _, err := splitExtracted(out, listed)
			if !errors.Is(err, plugins.ErrArchiveAnomaly) {
				t.Errorf("error = %v, want ErrArchiveAnomaly", err)
			}
		})
	}
	canary.assertUntouched(t)
}

func TestSplitExtracted_aLinkThatCannotBeRemovedIsStillListed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes from a read-only folder")
	}
	canary := newCanary(t)
	out := t.TempDir()
	locked := filepath.Join(out, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(canary.path, filepath.Join(locked, "l")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := syscall.Chmod(locked, 0o700); err != nil {
			t.Error(err)
		}
	})
	members, links, linkCount, err := splitExtracted(out, []string{"locked/l"})
	if err != nil || len(members) != 0 || linkCount != 1 || len(links) != 1 || links[0].FileName != "locked/l" {
		t.Errorf("got %v, %+v, %d, want the link listed and no member", members, links, linkCount)
	}
	canary.assertUntouched(t)
}

func TestCheckExtractedFile_aRefusedMemberIsRemoved(t *testing.T) {
	out := t.TempDir()
	empty := filepath.Join(out, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := checkExtractedFile(out, empty); !errors.Is(err, errEmptyFile) {
		t.Fatalf("error = %v, want errEmptyFile", err)
	}
	if _, err := os.Lstat(empty); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the empty member is still there: %v", err)
	}
}

func TestCheckExtractedFile_aLinkIsNotRemovedByTheGateNorItsTargetTouched(t *testing.T) {
	canary := newCanary(t)
	out := t.TempDir()
	link := filepath.Join(out, "l")
	if err := os.Symlink(canary.path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := checkExtractedFile(out, link); !errors.Is(err, safepath.ErrSymlink) {
		t.Fatalf("error = %v, want safepath.ErrSymlink", err)
	}
	canary.assertUntouched(t)
}

func TestCheckExtractedFile_aMemberThatCannotBeRemovedIsStillRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes from a read-only folder")
	}
	out := t.TempDir()
	locked := filepath.Join(out, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(locked, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := syscall.Chmod(locked, 0o700); err != nil {
			t.Error(err)
		}
	})
	if _, err := checkExtractedFile(out, empty); !errors.Is(err, errEmptyFile) {
		t.Errorf("error = %v, want errEmptyFile", err)
	}
}

func TestCheckExtractedFile_aRelativeLocationIsNeverOpened(t *testing.T) {
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "out", "x"), []byte("a member"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(base)
	if _, err := checkExtractedFile("out", "out/x"); !errors.Is(err, errMemberOutside) {
		t.Errorf("error = %v, want errMemberOutside", err)
	}
}

// Two names that differ by their case are two members on Linux.
func TestMemberLinks_namesDifferingByCaseAreNotDuplicatesOnLinux(t *testing.T) {
	archive := tarOf(t, tarFile("A", "upper member"), tarFile("a", "lower member"))
	run := runDefault(t, "case.tar", archive, defaultExtractor())
	got := run.contents()
	if !slices.Contains(got, "upper member") || !slices.Contains(got, "lower member") {
		t.Errorf("submitted = %q, want both members", got)
	}
}

func TestSplitExtracted_warningsAreCappedAndSummarized(t *testing.T) {
	const total = 100
	logs := captureLogs(t)
	out := t.TempDir()
	listed := make([]string, total)
	for i := range listed {
		listed[i] = fmt.Sprintf("../outside-%03d", i)
	}
	members, _, _, err := splitExtracted(out, listed)
	if err != nil || len(members) != 0 {
		t.Fatalf("splitExtracted() = %v, %v, want no member and no error", members, err)
	}
	warns := warnLines(logs)
	if len(warns) == 0 || len(warns) > maxEntryWarnings+1 {
		t.Fatalf("%d warnings, want between 1 and %d", len(warns), maxEntryWarnings+1)
	}
	if last := warns[len(warns)-1]; !strings.Contains(last, fmt.Sprintf(`"outside":%d`, total)) {
		t.Errorf("the last warning %q gives no count of the %d entries", last, total)
	}
}

func TestSplitExtracted_unremovableLinkWarningsAreCappedAndSummarized(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes from a read-only folder")
	}
	const total = 40
	canary := newCanary(t)
	logs := captureLogs(t)
	out := t.TempDir()
	locked := filepath.Join(out, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	listed := make([]string, total)
	for i := range listed {
		listed[i] = fmt.Sprintf("locked/l%03d", i)
		if err := os.Symlink(canary.path, filepath.Join(out, listed[i])); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := syscall.Chmod(locked, 0o700); err != nil {
			t.Error(err)
		}
	})
	if _, _, linkCount, err := splitExtracted(out, listed); err != nil || linkCount != total {
		t.Fatalf("splitExtracted() = %d links, %v, want %d and no error", linkCount, err, total)
	}
	warns := warnLines(logs)
	if len(warns) == 0 || len(warns) > maxEntryWarnings+1 {
		t.Fatalf("%d warnings, want between 1 and %d", len(warns), maxEntryWarnings+1)
	}
	if last := warns[len(warns)-1]; !strings.Contains(last, fmt.Sprintf(`"links_not_removed":%d`, total)) {
		t.Errorf("the last warning %q gives no count of the %d links", last, total)
	}
	canary.assertUntouched(t)
}

func warnLines(logs *bytes.Buffer) []string {
	var warns []string
	for line := range strings.SplitSeq(strings.TrimSpace(logs.String()), "\n") {
		if strings.Contains(line, `"level":"WARN"`) {
			warns = append(warns, line)
		}
	}
	return warns
}
