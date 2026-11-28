package scanner

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/gabriel-vasile/mimetype"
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

// splitExtracted turns what xtractr lists into members: absolute paths under
// outputDir, directories dropped, symbolic links removed from disk and returned
// as NotAnalyzedSymlink (links bounded by datamodel.MaxListedSubfiles,
// linkCount exact). A duplicate entry, an entry missing once the links are
// removed, or fewer files on disk than members wraps plugins.ErrArchiveAnomaly.
func splitExtracted(outputDir string, listed []string) (members []string, links []datamodel.NotAnalyzedFile, linkCount int, err error) {
	root, err := os.OpenRoot(outputDir)
	if err != nil {
		return nil, nil, 0, err
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil {
			logger.Warn("cannot close the extraction folder", slog.String("folder", outputDir), slog.String(logErrorKey, closeErr.Error()))
		}
	}()
	members = make([]string, 0, len(listed))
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
			members = append(members, location)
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
	// A member written through a link is gone once the link is removed
	// (D-048); two names the file system merged are checkNoCollapse's (D-049).
	for _, rel := range memberRels {
		if _, statErr := root.Lstat(rel); errors.Is(statErr, fs.ErrNotExist) {
			return nil, nil, 0, memberAnomaly("member written through a link", rel)
		}
	}
	if err = checkNoCollapse(outputDir, members); err != nil {
		return nil, nil, 0, err
	}
	return members, links, linkCount, nil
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

// checkNoCollapse fails, wrapping plugins.ErrArchiveAnomaly ("members that
// share a location"), when fewer files lie under outputDir than members were
// listed: the file system merged two names and one member overwrote another.
func checkNoCollapse(outputDir string, members []string) error {
	count, err := countFiles(outputDir)
	if err != nil {
		return err
	}
	// Fewer, not different: a file xtractr left aside, or one it did not list,
	// is not a collision.
	if count < len(members) {
		return fmt.Errorf("%w: members that share a location", plugins.ErrArchiveAnomaly)
	}
	return nil
}

// memberLocation is where xtractr wrote the member it lists as entry, or "" if
// that is outside outputDir. xtractr writes every member to
// Join(outputDir, name) but lists some by that path (cpio) and others by the
// name the archive declares (tar: relative, or absolute like "/evil.exe"), so
// an absolute entry not under outputDir is joined too: dropping it would leave
// a written member unanalyzed. An absolute name that happens to fall under
// outputDir can only end in an anomaly (duplicate or missing member), never in
// a member read from elsewhere.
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
