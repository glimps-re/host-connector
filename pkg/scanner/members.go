package scanner

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/gabriel-vasile/mimetype"
	"github.com/glimps-re/host-connector/internal/extractrule"
	"github.com/glimps-re/host-connector/internal/safepath"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

// errMemberOutside is the error of a member an extractor listed outside the
// output folder, or by a relative path: it is never opened.
var errMemberOutside = errors.New("extracted member outside the output folder")

// maxEntryWarnings bounds the warnings logged per entry by splitExtracted: an
// archive can list millions of entries.
const maxEntryWarnings = 16

// settledMember is a member as the core found it on disk.
type settledMember struct {
	// location is absolute, strictly under the output folder.
	location string
	// size is the Lstat size: the apparent size, a sparse member counts whole.
	size int64
}

// bytes is the size of m counted in a budget: never negative.
func (m settledMember) bytes() int64 {
	return max(m.size, 0)
}

// finishExtraction is what the core makes of an extractor's answer e given
// without error: an extract-error entry is damage (extractionAnomaly), and
// outside CheckOnly and NamesOnly the answer is settled (settleExtraction).
func finishExtraction(outputDir string, limits plugins.ExtractLimits, e plugins.Extraction) (plugins.Extraction, error) {
	if err := extractionAnomaly(e); err != nil {
		return e, err
	}
	if limits.CheckOnly || limits.NamesOnly {
		return e, nil
	}
	return settleExtraction(outputDir, limits, e)
}

// settleExtraction checks what any extractor listed in e against outputDir,
// once it returned without error (not in CheckOnly or NamesOnly mode). Files
// are absolute paths under outputDir with folders and links left out, links
// are listed, members over limits are removed and listed as skipped
// (extract-limit), and Size is measured. A list longer than
// extractrule.TooManyEntries allows gives overBudget with outputDir emptied. Errors: plugins.ErrArchiveAnomaly for an
// archive the core refuses, a failure of the host (isEnvironmentError) as is,
// anything else wraps plugins.ErrArchiveAnomaly and
// plugins.ErrEncryptionPossible.
func settleExtraction(outputDir string, limits plugins.ExtractLimits, e plugins.Extraction) (plugins.Extraction, error) {
	// A cost guard, not the budget (enforceBudget counts the members): xtractr
	// lists "./" and the folders a tar repeats beyond MaxFiles, so the list may
	// be longer, but not past the slack the extract plugin allows.
	if extractrule.TooManyEntries(len(e.Files), limits.MaxFiles) {
		emptyFolder(outputDir)
		return overBudget(plugins.LimitsReached{Files: true}), nil
	}
	members, links, linkCount, err := splitExtracted(outputDir, e.Files)
	var skipped []datamodel.NotAnalyzedFile
	var skippedCount int
	var reached plugins.LimitsReached
	if err == nil {
		members, skipped, skippedCount, reached, err = enforceBudget(outputDir, members, limits)
	}
	switch {
	case err == nil:
	case errors.Is(err, plugins.ErrArchiveAnomaly), isEnvironmentError(err, "", outputDir):
		return plugins.Extraction{}, err
	default:
		return plugins.Extraction{}, fmt.Errorf("%w: %w: %w", plugins.ErrArchiveAnomaly, plugins.ErrEncryptionPossible, err)
	}
	settled := plugins.Extraction{
		Files:        make([]string, 0, len(members)),
		Links:        appendBounded(e.Links, links),
		LinksCount:   datamodel.AddCount(max(e.LinksCount, len(e.Links)), linkCount),
		Skipped:      appendBounded(e.Skipped, skipped),
		SkippedCount: datamodel.AddCount(max(e.SkippedCount, len(e.Skipped)), skippedCount),
		LimitsReached: plugins.LimitsReached{
			Files: e.LimitsReached.Files || reached.Files,
			Size:  e.LimitsReached.Size || reached.Size,
		},
	}
	var total int64
	for _, m := range members {
		settled.Files = append(settled.Files, m.location)
		total += m.bytes()
	}
	if total > 0 {
		settled.Size = uint64(total)
	}
	return settled, nil
}

// appendBounded is first then more, at most datamodel.MaxListedSubfiles
// entries, in a new slice.
func appendBounded(first, more []datamodel.NotAnalyzedFile) []datamodel.NotAnalyzedFile {
	n := min(len(first)+len(more), datamodel.MaxListedSubfiles)
	if n == 0 {
		return nil
	}
	out := make([]datamodel.NotAnalyzedFile, 0, n)
	out = append(out, first[:min(len(first), n)]...)
	return append(out, more[:n-len(out)]...)
}

// splitExtracted turns what an extractor lists into members: absolute paths
// under outputDir with their size, directories dropped, symbolic links removed
// from disk and returned as NotAnalyzedSymlink (links bounded by
// datamodel.MaxListedSubfiles, linkCount exact). An entry name the core
// refuses (checkEntryName), a duplicate entry, an entry missing once the links
// are removed, or not as many files on disk as members wraps
// plugins.ErrArchiveAnomaly.
func splitExtracted(outputDir string, listed []string) (members []settledMember, links []datamodel.NotAnalyzedFile, linkCount int, err error) {
	root, err := os.OpenRoot(outputDir)
	if err != nil {
		return nil, nil, 0, err
	}
	defer closeRoot(root, outputDir)
	members = make([]settledMember, 0, len(listed))
	memberRels := make([]string, 0, len(listed))
	var linkRels []string
	seen := make(map[string]struct{}, len(listed))
	var outside, unremoved int
	defer func() {
		if outside > maxEntryWarnings || unremoved > maxEntryWarnings {
			logger.Warn("extracted entries ignored or links left on disk", slog.String("folder", outputDir), slog.Int("outside", outside), slog.Int("links_not_removed", unremoved))
		}
	}()
	for _, entry := range listed {
		if isOutputRoot(outputDir, entry) {
			continue
		}
		location := memberLocation(outputDir, entry)
		if location == "" {
			if outside++; outside <= maxEntryWarnings {
				logger.Warn("extracted member listed outside the extraction folder, ignored", slog.String("member", shownName(entry)))
			}
			continue
		}
		rel := innerName(outputDir, location)
		// os.Root refuses a component that leads out of outputDir: a member
		// under such a link is left to the core gate, which lists it as a link.
		info, statErr := root.Lstat(rel)
		if statErr == nil && info.IsDir() {
			continue
		}
		if err = checkEntryName(rel); err != nil {
			return nil, nil, 0, err
		}
		if _, dup := seen[location]; dup {
			return nil, nil, 0, memberAnomaly("members that share a name", rel)
		}
		seen[location] = struct{}{}
		switch {
		case errors.Is(statErr, fs.ErrNotExist):
			return nil, nil, 0, memberAnomaly("listed member not extracted", rel)
		case statErr == nil && info.Mode()&fs.ModeSymlink != 0:
			linkRels = append(linkRels, rel)
		default:
			if statErr != nil {
				if statErr = atLocation(statErr, location); isEnvironmentError(statErr, "", outputDir) {
					return nil, nil, 0, statErr
				}
			}
			member := settledMember{location: location}
			if statErr == nil {
				member.size = info.Size()
			}
			members = append(members, member)
			memberRels = append(memberRels, rel)
		}
	}
	for _, rel := range linkRels {
		if removeErr := root.Remove(rel); removeErr != nil {
			if unremoved++; unremoved <= maxEntryWarnings {
				logger.Warn("cannot remove an extracted link", slog.String("member", shownName(rel)), slog.String(logErrorKey, removeErr.Error()))
			}
		}
		if len(links) < datamodel.MaxListedSubfiles {
			links = append(links, datamodel.NotAnalyzedFile{FileName: rel, Reason: datamodel.NotAnalyzedSymlink})
		}
		linkCount++
	}
	// A member written through a link is gone once the link is removed,
	// so only a removal can make one; two names the file system merged
	// are checkNoCollapse's.
	for i := 0; len(linkRels) > 0 && i < len(memberRels); i++ {
		if _, statErr := root.Lstat(memberRels[i]); errors.Is(statErr, fs.ErrNotExist) {
			return nil, nil, 0, memberAnomaly("member written through a link", memberRels[i])
		}
	}
	if err = checkNoCollapse(outputDir, len(members)); err != nil {
		return nil, nil, 0, err
	}
	return members, links, linkCount, nil
}

// checkEntryName fails, wrapping plugins.ErrArchiveAnomaly, on an entry
// (member or link) whose name rel, relative to the output folder, the extract
// plugin refuses too (extractrule): too long, a component too long, too deep,
// or a control character.
func checkEntryName(rel string) error {
	rel = filepath.ToSlash(rel)
	switch {
	case len(rel) > extractrule.MaxNameLen:
		return memberAnomaly(fmt.Sprintf("a member name is longer than %d bytes", extractrule.MaxNameLen), rel)
	case extractrule.LongComponent(rel):
		return memberAnomaly(fmt.Sprintf("a member name has a component longer than %d bytes", extractrule.MaxNameComponent), rel)
	case extractrule.TooDeep(rel):
		return memberAnomaly(fmt.Sprintf("a member path has %d folders or more", extractrule.MaxDepth), rel)
	case extractrule.HasControl(rel):
		return memberAnomaly("a member name contains a control character", rel)
	}
	return nil
}

// closeRoot closes root, opened on dir, and logs a failure.
func closeRoot(root *os.Root, dir string) {
	if err := root.Close(); err != nil {
		logger.Warn("cannot close the extraction folder", slog.String("folder", dir), slog.String(logErrorKey, err.Error()))
	}
}

// isOutputRoot tells whether entry names outputDir itself ("./" of a tar,
// the folder in full, or an empty name): the root folder, nothing to read.
func isOutputRoot(outputDir, entry string) bool {
	name := filepath.Clean(entry)
	return name == "." || name == filepath.Clean(outputDir)
}

// enforceBudget keeps members in listed order while they fit limits, with the
// selection rule of the extract plugin listing: a member over MaxFileSize, or
// once MaxFiles are kept, or that would bring the kept total over
// MaxTotalSize, is removed from disk and returned as skipped with Reason
// NotAnalyzedExtractLimit and its size (skipped bounded by
// datamodel.MaxListedSubfiles, skippedCount exact), reached telling the limits
// that removed them.
func enforceBudget(outputDir string, members []settledMember, limits plugins.ExtractLimits) (kept []settledMember, skipped []datamodel.NotAnalyzedFile, skippedCount int, reached plugins.LimitsReached, err error) {
	var root *os.Root
	defer func() {
		if root != nil {
			closeRoot(root, outputDir)
		}
	}()
	kept = members[:0:0]
	var keptSize int64
	for _, m := range members {
		if extractrule.FitsBudget(m.bytes(), len(kept), keptSize, limits.MaxFileSize, limits.MaxFiles, limits.MaxTotalSize) {
			kept = append(kept, m)
			keptSize += m.bytes()
			continue
		}
		files, size := extractrule.OverBudget(m.bytes(), len(kept), keptSize, limits.MaxFileSize, limits.MaxFiles, limits.MaxTotalSize)
		reached.Files, reached.Size = reached.Files || files, reached.Size || size
		if root == nil {
			if root, err = os.OpenRoot(outputDir); err != nil {
				return nil, nil, 0, reached, err
			}
		}
		rel := innerName(outputDir, m.location)
		if err = root.Remove(rel); err != nil {
			return nil, nil, 0, reached, atLocation(err, m.location)
		}
		if len(skipped) < datamodel.MaxListedSubfiles {
			skipped = append(skipped, datamodel.NotAnalyzedFile{FileName: shownName(rel), Size: m.bytes(), Reason: datamodel.NotAnalyzedExtractLimit})
		}
		skippedCount = datamodel.AddCount(skippedCount, 1)
	}
	return kept, skipped, skippedCount, reached, nil
}

// atLocation is err with the path of a *fs.PathError replaced by location:
// os.Root reports paths relative to its folder, which isEnvironmentError would
// take for paths outside of it.
func atLocation(err error, location string) error {
	if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
		return &fs.PathError{Op: pathErr.Op, Path: location, Err: pathErr.Err}
	}
	return err
}

// memberAnomaly is the anomaly of the archive found on the member rel.
func memberAnomaly(what, rel string) error {
	return fmt.Errorf("%w: %s: %s", plugins.ErrArchiveAnomaly, what, shownName(rel))
}

// shownName is a name of the archive as it is logged or reported: bounded.
func shownName(name string) string {
	return datamodel.CutText(name, datamodel.MaxListedNameLen)
}

// countFiles counts the entries under outputDir that are neither a directory
// nor a symbolic link, without following any link.
func countFiles(outputDir string) (int, error) {
	count := 0
	err := filepath.WalkDir(outputDir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && d.Type()&fs.ModeSymlink == 0 {
			count++
		}
		return nil
	})
	return count, err
}

// checkNoCollapse fails, wrapping plugins.ErrArchiveAnomaly, when the files
// under outputDir are not as many as the members listed: fewer means that the
// file system merged two names and one member overwrote another ("members
// that share a location"), more that the extractor wrote files it did not
// list ("files not listed by the extractor").
func checkNoCollapse(outputDir string, members int) error {
	count, err := countFiles(outputDir)
	if err != nil {
		return err
	}
	switch {
	case count < members:
		return fmt.Errorf("%w: members that share a location", plugins.ErrArchiveAnomaly)
	case count > members:
		logger.Error("the extractor wrote files it did not list", slog.String("folder", outputDir), slog.Int("files", count), slog.Int("members", members))
		return fmt.Errorf("%w: files not listed by the extractor", plugins.ErrArchiveAnomaly)
	}
	return nil
}

// memberLocation is where the extractor wrote the member it lists as entry,
// or "" if that is outside outputDir. An entry that is not an absolute path
// under outputDir is joined under it, as xtractr writes it (tar names are
// relative or absolute like "/evil.exe"): a path of the host never leads to a
// file outside outputDir.
func memberLocation(outputDir, entry string) string {
	location := filepath.Clean(entry)
	if !filepath.IsAbs(location) || !strictlyUnder(outputDir, location) {
		location = filepath.Join(outputDir, entry)
	}
	if !strictlyUnder(outputDir, location) {
		return ""
	}
	return location
}

// extractedMember is what the core learns of a member, from one descriptor.
type extractedMember struct {
	sha256  string
	size    int64
	mtype   *mimetype.MIME
	typeErr error
}

// checkExtractedFile reads the size, SHA256 and type of the regular file at
// location from one descriptor, opened without crossing any link below
// outputDir. A relative or outside location is errMemberOutside, a link wraps
// safepath.ErrSymlink, another file type wraps safepath.ErrNotRegular. A member
// that fails once opened (empty, unreadable) is deleted.
//
// Once accepted, the member may be read again by its path: outputDir lies in
// the private work dir and the extractor, which no longer writes, is the only
// writer there.
func checkExtractedFile(outputDir, location string) (member extractedMember, err error) {
	if !filepath.IsAbs(location) || !strictlyUnder(outputDir, location) {
		return member, errMemberOutside
	}
	rel, err := filepath.Rel(outputDir, location)
	if err != nil {
		return member, errMemberOutside
	}
	f, err := safepath.Open(outputDir, rel)
	if err != nil {
		return member, err
	}
	defer func() {
		if err != nil {
			if removeErr := f.Remove(); removeErr != nil {
				logger.Warn("could not remove an extracted file", slog.String("file", location), slog.String(logErrorKey, removeErr.Error()))
			}
		}
		if closeErr := f.Close(); closeErr != nil {
			logger.Warn("could not close an extracted file", slog.String("file", location), slog.String(logErrorKey, closeErr.Error()))
		}
	}()
	info, err := f.OS().Stat()
	if err != nil {
		return member, err
	}
	member.size = info.Size()
	if member.size <= 0 {
		return member, errEmptyFile
	}
	if member.sha256, err = hashFile(f.OS()); err != nil {
		return member, err
	}
	member.mtype, member.typeErr = typeReader(f.OS(), member.size)
	return member, nil
}
