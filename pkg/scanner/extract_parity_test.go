//go:build linux

package scanner

import (
	"archive/tar"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"unicode"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

type variant string

const (
	variantBuiltIn   variant = "built-in"
	variantCompliant variant = "compliant plugin"
	variantRogue     variant = "out-of-contract plugin"
)

var allVariants = []variant{variantBuiltIn, variantCompliant, variantRogue}

// parityMember is one member of a scenario: the built-in extractor gets it as a
// tar entry, the simulated plugins write it themselves.
type parityMember struct {
	name string
	data string
	// link is the target of a symbolic link member.
	link string
	// sparse makes a regular member of that apparent size, holes only.
	sparse int64
	// unwritten is a member the extractor lists and never writes.
	unwritten bool
	// dir is an empty folder (name without the trailing slash).
	dir bool
	// unlisted is a regular member the extractor writes and does not list.
	unlisted bool
	// host is a path of the host the out-of-contract plugin lists as the member.
	host string
}

func (m parityMember) size() int64 {
	if m.sparse > 0 {
		return m.sparse
	}
	return int64(len(m.data))
}

// paritySetup is what a scenario needs besides its members.
type paritySetup struct {
	members []parityMember
	// archive overrides the tar the pipeline is given.
	archive func(t *testing.T) []byte
	// fold makes the simulated plugins write names lowercased, as a file system
	// that ignores the case does.
	fold bool
	// failFrom is the index of the first member a content failure cuts off.
	failFrom int
	// relative makes the out-of-contract plugin list members by their name.
	relative bool
	// maxFiles and maxSize are the budget of the extraction (MaxFileSize is
	// maxSize).
	maxFiles int
	maxSize  int64
}

// observed is what a scenario leaves, however the archive was extracted.
type observed struct {
	class        string
	members      []string
	links        []string
	linksCount   int
	skipped      []string
	skippedCount int
	totalFiles   int
	totalSize    uint64
}

// final is the outcome of the whole pipeline on the archive.
type final struct {
	damaged   bool
	submitted []string
	results   []string
}

const (
	classOK         = "ok"
	classAnomaly    = "anomaly"
	classDamaged    = "anomaly+encryption possible"
	classUnreadable = "unreadable"
	classRetry      = "retry"
)

func errClass(err error) string {
	switch {
	case err == nil:
		return classOK
	case errors.Is(err, plugins.ErrArchiveAnomaly) && errors.Is(err, plugins.ErrEncryptionPossible):
		return classDamaged
	case errors.Is(err, plugins.ErrArchiveAnomaly):
		return classAnomaly
	case errors.Is(err, plugins.ErrUnsupportedFormat):
		return classUnreadable
	case isEnvironmentError(err, "", ""):
		return classRetry
	}
	return "other: " + err.Error()
}

func tarOfMembers(t *testing.T, members []parityMember) []byte {
	t.Helper()
	entries := make([]tarEntry, 0, len(members))
	for _, m := range members {
		switch {
		case m.dir:
			entries = append(entries, tarEntry{name: m.name + "/", typeflag: tar.TypeDir})
		case m.link != "":
			entries = append(entries, tarSymlink(m.name, m.link))
		case m.sparse > 0:
			entries = append(entries, tarFile(m.name, "x"))
		default:
			entries = append(entries, tarFile(m.name, m.data))
		}
	}
	return tarOf(t, entries...)
}

// fitsBudget is the selection rule of the extract plugin listing, which the
// core applies to every extractor.
func fitsBudget(size int64, kept int, keptSize int64, limits plugins.ExtractLimits) bool {
	return size <= limits.MaxFileSize && kept < limits.MaxFiles && size <= limits.MaxTotalSize-keptSize
}

func placeMember(root *os.Root, name string, m parityMember) error {
	if dir := filepath.Dir(name); dir != "." {
		if err := root.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	if m.sparse > 0 {
		f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		return errors.Join(f.Truncate(m.sparse), f.Close())
	}
	return root.WriteFile(name, []byte(m.data), 0o600)
}

func onDisk(setup paritySetup, m parityMember) string {
	if setup.fold {
		return strings.ToLower(m.name)
	}
	return m.name
}

// compliantPlugin follows the contract of plugins.ExtractFile as the extract
// plugin does: members in the budget written and listed by their path, links
// removed and listed, the others skipped, an inconsistency an anomaly.
func compliantPlugin(setup paritySetup) plugins.ExtractFile {
	return func(_, out string, limits plugins.ExtractLimits) (plugins.Extraction, error) {
		root, err := os.OpenRoot(out)
		if err != nil {
			return plugins.Extraction{}, err
		}
		defer func() { _ = root.Close() }()
		var ex plugins.Extraction
		var kept int
		var keptSize int64
		seen := map[string]bool{}
		for i, m := range setup.members {
			if setup.failFrom > 0 && i >= setup.failFrom {
				return plugins.Extraction{}, fmt.Errorf("%w: %w: truncated", plugins.ErrArchiveAnomaly, plugins.ErrEncryptionPossible)
			}
			if m.dir {
				if err = root.MkdirAll(m.name, 0o700); err != nil {
					return plugins.Extraction{}, err
				}
				continue
			}
			switch {
			case seen[m.name]:
				return plugins.Extraction{}, fmt.Errorf("%w: members that share a name", plugins.ErrArchiveAnomaly)
			case m.unwritten, setup.fold && strings.ToLower(m.name) != m.name:
				return plugins.Extraction{}, fmt.Errorf("%w: produced fewer files than expected", plugins.ErrArchiveAnomaly)
			case strings.Count(m.name, "/") >= maxMemberFolders, strings.ContainsFunc(m.name, unicode.IsControl):
				return plugins.Extraction{}, fmt.Errorf("%w: a member name is refused", plugins.ErrArchiveAnomaly)
			}
			seen[m.name] = true
			if m.unlisted {
				continue
			}
			if m.link != "" {
				ex.Links = append(ex.Links, datamodel.NotAnalyzedFile{FileName: m.name, Reason: datamodel.NotAnalyzedSymlink})
				ex.LinksCount++
				continue
			}
			if !fitsBudget(m.size(), kept, keptSize, limits) {
				ex.Skipped = append(ex.Skipped, datamodel.NotAnalyzedFile{FileName: m.name, Size: m.size(), Reason: datamodel.NotAnalyzedExtractLimit})
				ex.SkippedCount++
				continue
			}
			if err = placeMember(root, onDisk(setup, m), m); err != nil {
				return plugins.Extraction{}, err
			}
			kept++
			keptSize += m.size()
			ex.Files = append(ex.Files, filepath.Join(out, onDisk(setup, m)))
			ex.Size += uint64(max(m.size(), 0))
		}
		return ex, nil
	}
}

// roguePlugin breaks the contract as far as it can: it lists whatever it
// wrote, links, twins and relative names included, applies no limit and claims
// a size of its own.
func roguePlugin(setup paritySetup) plugins.ExtractFile {
	return func(_, out string, _ plugins.ExtractLimits) (plugins.Extraction, error) {
		root, err := os.OpenRoot(out)
		if err != nil {
			return plugins.Extraction{}, err
		}
		defer func() { _ = root.Close() }()
		ex := plugins.Extraction{Size: 1 << 40}
		for i, m := range setup.members {
			if setup.failFrom > 0 && i >= setup.failFrom {
				break
			}
			name := onDisk(setup, m)
			listed := filepath.Join(out, m.name)
			if setup.relative {
				listed = m.name
			}
			switch {
			case m.host != "":
				listed = m.host
			case m.unwritten:
			case m.dir:
				if err = root.MkdirAll(name, 0o700); err != nil {
					return plugins.Extraction{}, err
				}
			case m.link != "":
				if dir := filepath.Dir(name); dir != "." {
					if err = root.MkdirAll(dir, 0o700); err != nil {
						return plugins.Extraction{}, err
					}
				}
				if err = root.Symlink(m.link, name); err != nil {
					return plugins.Extraction{}, err
				}
			case m.unlisted:
				if err = placeMember(root, name, m); err != nil {
					return plugins.Extraction{}, err
				}
				continue
			default:
				if err = placeMember(root, name, m); err != nil {
					return plugins.Extraction{}, err
				}
			}
			ex.Files = append(ex.Files, listed)
		}
		return ex, nil
	}
}

// enospcAfter makes an extractor fail with a lack of space once it has run.
func enospcAfter(extract plugins.ExtractFile) plugins.ExtractFile {
	return func(src, out string, limits plugins.ExtractLimits) (plugins.Extraction, error) {
		if _, err := extract(src, out, limits); err != nil {
			return plugins.Extraction{}, err
		}
		return plugins.Extraction{}, fmt.Errorf("write: %w", syscall.ENOSPC)
	}
}

// extractorOf is the extractor of a variant. The built-in one is the real one.
func extractorOf(v variant, setup paritySetup) plugins.ExtractFile {
	switch v {
	case variantCompliant:
		return compliantPlugin(setup)
	case variantRogue:
		return roguePlugin(setup)
	}
	return defaultExtractor()
}

// observe runs the extractor and the core step after it, as runExtractor does,
// and tells what is left.
func observe(t *testing.T, extract plugins.ExtractFile, src string, limits plugins.ExtractLimits) observed {
	t.Helper()
	out := freshOut(t)
	ex, err := extract(src, out, limits)
	if err == nil {
		ex, err = finishExtraction(out, limits, ex)
	}
	got := observed{class: errClass(err)}
	if err != nil {
		return got
	}
	for _, f := range ex.Files {
		rel, relErr := filepath.Rel(out, f)
		data, readErr := os.ReadFile(filepath.Clean(f))
		if relErr != nil || readErr != nil {
			t.Errorf("member %q: %v, %v", f, relErr, readErr)
			continue
		}
		got.members = append(got.members, rel+" "+shaOf(string(data))[:8])
	}
	for _, l := range ex.Links {
		got.links = append(got.links, l.FileName)
	}
	for _, s := range ex.Skipped {
		got.skipped = append(got.skipped, string(s.Reason))
	}
	slices.Sort(got.members)
	slices.Sort(got.links)
	got.linksCount, got.skippedCount = ex.LinksCount, ex.SkippedCount
	got.totalFiles, got.totalSize = len(ex.Files), ex.Size
	return got
}

// pipeline runs the whole pipeline on the archive, whose too_big policy is
// policy, and tells how it ended.
func pipeline(t *testing.T, setup paritySetup, extract plugins.ExtractFile, policy string, canary canaryFile) final {
	t.Helper()
	archive := tarOfMembers(t, setup.members)
	if setup.archive != nil {
		archive = setup.archive(t)
	}
	run := runDefaultWith(t, "scenario.tar", archive, extract, func(cfg *Config) {
		cfg.RecursiveExtractMaxFiles = setup.maxFiles
		cfg.RecursiveExtractMaxSize = setup.maxSize
		cfg.Unanalyzable.TooBig = policy
	})
	run.assertNoLeak(t, canary)
	got := final{damaged: run.damaged()}
	got.submitted = run.contents()
	slices.Sort(got.submitted)
	run.mu.Lock()
	defer run.mu.Unlock()
	for _, r := range run.results {
		reasons := make([]string, 0, len(r.NotAnalyzedSubfiles))
		for _, s := range r.NotAnalyzedSubfiles {
			reasons = append(reasons, string(s.Reason))
		}
		slices.Sort(reasons)
		got.results = append(got.results, fmt.Sprintf("%s/%v/%s/%v/%v", r.NotAnalyzedReason, r.Malware, r.MalwareReason, r.Error != nil, reasons))
	}
	slices.Sort(got.results)
	return got
}

// parityCase is one scenario of the parity harness.
type parityCase struct {
	setup paritySetup
	// variants are the extractors the scenario can be run with; all by default.
	variants []variant
	// loose has the built-in extractor judged by check only: xtractr does what
	// it does before the core sees anything.
	loose bool
	// budget compares what a budget leaves by its reasons only: after an
	// abandon the built-in extractor lists one unlisted entry and analyzes
	// nothing (D-052).
	budget bool
	// direct skips the pipeline.
	direct bool
	// inject adds a mid-way failure to the extractor of a variant.
	inject func(plugins.ExtractFile) plugins.ExtractFile
	// want is what every compared variant must leave.
	want observed
	// check judges each variant (the built-in one when loose).
	check func(t *testing.T, v variant, got observed)
}

func (pc parityCase) comparable(v variant) bool {
	return !pc.loose || v != variantBuiltIn
}

// normalized drops what the explicit rules of the scenario do not compare.
func (pc parityCase) normalized(v variant, o observed) observed {
	if pc.budget {
		o.members, o.skipped, o.skippedCount, o.totalFiles, o.totalSize = nil, dedup(o.skipped), 0, 0, 0
	}
	return o
}

func dedup(s []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(s)))
}

func runBoth(t *testing.T, canary canaryFile, pc parityCase) {
	t.Helper()
	variants := pc.variants
	if variants == nil {
		variants = allVariants
	}
	limits := plugins.ExtractLimits{MaxFileSize: pc.setup.maxSize, MaxFiles: pc.setup.maxFiles, MaxTotalSize: pc.setup.maxSize}
	for _, v := range variants {
		t.Run(string(v), func(t *testing.T) {
			extract := extractorOf(v, pc.setup)
			if pc.inject != nil {
				extract = pc.inject(extract)
			}
			archive := writeArchive(t, "scenario.tar", tarOfMembers(t, pc.setup.members))
			if pc.setup.archive != nil {
				archive = writeArchive(t, "scenario.tar", pc.setup.archive(t))
			}
			got := observe(t, extract, archive, limits)
			if pc.check != nil {
				pc.check(t, v, got)
			}
			if pc.comparable(v) {
				if want, have := pc.normalized(v, pc.want), pc.normalized(v, got); fmt.Sprintf("%+v", want) != fmt.Sprintf("%+v", have) {
					t.Errorf("observed = %+v, want %+v", have, want)
				}
			}
			canary.assertUntouched(t)
		})
	}
	if pc.direct {
		return
	}
	for _, policy := range []string{PolicyError, PolicyPass, PolicyMitigate} {
		finals := map[variant]final{}
		for _, v := range variants {
			t.Run(string(v)+"/too_big="+policy, func(t *testing.T) {
				extract := extractorOf(v, pc.setup)
				if pc.inject != nil {
					extract = pc.inject(extract)
				}
				finals[v] = pipeline(t, pc.setup, extract, policy, canary)
				canary.assertUntouched(t)
			})
		}
		for _, v := range variants[1:] {
			a, b := variants[0], v
			if !pc.comparable(a) || !pc.comparable(b) {
				continue
			}
			fa, fb := finals[a], finals[b]
			if pc.budget {
				fa.submitted, fb.submitted = nil, nil
			}
			if fa.damaged != fb.damaged || !slices.Equal(fa.submitted, fb.submitted) || !slices.Equal(fa.results, fb.results) {
				t.Errorf("too_big=%s: %s ended as %+v, %s as %+v", policy, a, fa, b, fb)
			}
		}
	}
}
