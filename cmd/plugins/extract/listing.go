//go:build linux

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/glimps-re/host-connector/internal/extractrule"
	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/pkg/plugins"
)

const (
	maxMemberNameLen = extractrule.MaxNameLen
	maxNameComponent = extractrule.MaxNameComponent
	maxMemberDepth   = extractrule.MaxDepth

	szTypePrefix      = "Type = "
	szTailSizePrefix  = "Tail Size ="
	szWarningsPrefix  = "WARNINGS:"
	szWarningsCount   = "Warnings: "
	szErrorsPrefix    = "ERRORS:"
	szErrorsCount     = "Errors: "
	szOpenErrorPrefix = "Open ERROR:"
	szTailWarning     = "There are data after the end of archive"
	// szWarningPrefix is the warning message of a level, szOpenWarningPrefix a type
	// 7z tried and gave up, and szOffsetWarning an archive found after other data:
	// none is in a WARNINGS: block.
	szWarningPrefix      = "WARNING = "
	szOpenWarningPrefix  = "Open WARNING:"
	szOffsetWarning      = "Warning: The archive is open with offset"
	szPhysicalSizePrefix = "Physical Size = "
	szOffsetPrefix       = "Offset = "

	buffSize = 64 * 1024
)

// maxListedEntries bounds the entries read from one listing; a variable for tests.
var maxListedEntries = 1_000_000

var (
	errTooManyEntries = errors.New("the archive lists too many entries")
	errBadListing     = errors.New("unexpected 7z listing")
	// errOffsetArchive refuses a file in which 7-Zip opens the archive at an offset.
	errOffsetArchive = fmt.Errorf("%w: the archive starts after other data", ErrUnsupportedFormat)

	// szSummaryLine matches the last line of a listing: "<date or blanks> <sizes> N files[, M folders]".
	szSummaryLine = regexp.MustCompile(`^[\d: -]{19}[\d ]*\b(\d+) files?(?:, \d+ folders?)?$`)
)

// listSink consumes a 7z listing as a stream and keeps only what the rest of
// the extraction needs: the members to extract (bounded by the limits), a
// bounded list of the skipped ones, hashes of the skipped names, and counters.
type listSink struct {
	maxFileSize int64
	maxFiles    int
	maxTotal    int64

	seed maphash.Seed

	// Per table: the last table of the listing wins.
	table tableState

	tables int
	// tail is set when 7z reports data after the end of the archive.
	tail      bool
	anomalies []string
	// archiveType is the first "Type =" line before the first table: what 7z says
	// the archive is (an archive comment is printed after it, and can forge more).
	archiveType string
	// typeSeen says archiveType was read: an empty one is a Type line with no name,
	// not a line not seen yet.
	typeSeen bool
	// streamSeen is set when any "Type =" line before the first table names a
	// stream: the listed level is the last one (Split, then gzip for a .gz.001),
	// and an archive comment can forge Type lines after the real one, so no single
	// line can be trusted. A forged one is caught by the rule that a stream holds
	// one member (addLine).
	streamSeen bool
	// dataFailure is set when 7z reported a failure on the data of the archive
	// (as opposed to a structural anomaly): errors, a wrong password, a hint of
	// encryption, a failed check.
	dataFailure bool
	complete    bool
	summary     int
	hasSum      bool

	// levels follows the nested levels of the header, before the first table.
	levels archiveLevels
	// warnings is the last WARNINGS: block of the header, held until its level
	// says whether it only reports a tolerated tail.
	warnings warningBlock
	// ignoredWarnings counts the blocks so ignored; countIgnored says that the
	// "Warnings: N" line matching them was read.
	ignoredWarnings int
	countIgnored    bool
	// toleratedTail is the size of the last tolerated tail, logged at Debug: only
	// the last one is logged when several levels have one.
	toleratedTail uint64
	// offsetOpened is set when level 1 was opened after other data (see noteOffset).
	offsetOpened bool
	// levelOneSized ends the lines of level 1 that noteOffset reads: an archive
	// comment, printed after the Physical Size, can forge an Offset line.
	levelOneSized bool
}

// warningBlock is a WARNINGS: block of the header. It is ignored only when its
// one line says there are data after the end of the archive and the tail of its
// level is tolerated; otherwise it is an anomaly once its level ends.
type warningBlock struct {
	pending bool
	// read counts the lines read after "WARNINGS:", up to 2.
	read     int
	onlyTail bool
}

type tableState struct {
	selected []string
	// dataEntries counts, by name, the selected members that carry data: a
	// failed run of 7z names a member once, whichever homonym failed, and says
	// nothing of an empty one.
	dataEntries   map[string]int
	selectedCount int
	selectedSize  int64
	skipped       skipList
	skippedHashes []uint64
	// unexamined counts the members left out as an anomaly (a name, a component or
	// a depth no file system takes): they are neither selected nor skipped, and
	// are never extracted nor tested, so nothing is known of their encryption.
	unexamined int
	// folders counts the folder entries of a zip that the listing shows empty: the
	// listing is the central directory, a local header can say more, so the headers
	// of the zip are walked (see walkZipFolders).
	folders int
	// imageType is set for a file system or a disk image (see imageFormats).
	imageType bool
	// streamType is set for a compressed stream (see streamFormats).
	streamType bool

	entries   int
	files     int
	totalSize int64
	// declared is the sizes the listing gives for the members, each capped at the
	// size limit, and packed what every member packs to, the ones over the limit
	// included (a solid block is listed on its first member). packedGiven says that
	// at least one member has a packed size: bzip2 gives none, Cab and Compound may give none.
	declared    int64
	packed      int64
	packedGiven bool
}

// skipList keeps the first datamodel.MaxListedSubfiles skipped members and the
// exact count of all of them.
type skipList struct {
	entries []datamodel.NotAnalyzedFile
	count   int
	// reached tells the limits that left the members out.
	reached plugins.LimitsReached
}

// reach records limits that left members out.
func (s *skipList) reach(files, size bool) {
	s.reached.Files = s.reached.Files || files
	s.reached.Size = s.reached.Size || size
}

func (s *skipList) add(name string, size int64, reason datamodel.NotAnalyzedReason) {
	s.count++
	if len(s.entries) < datamodel.MaxListedSubfiles {
		s.entries = append(s.entries, datamodel.NotAnalyzedFile{FileName: extractrule.TruncateName(name), Size: max(size, 0), Reason: reason})
	}
}

func newListSink(maxFileSize int64, maxFiles int, maxTotal int64) *listSink {
	return &listSink{maxFileSize: maxFileSize, maxFiles: maxFiles, maxTotal: maxTotal, seed: maphash.MakeSeed()}
}

// reset empties the sink for another run, with the same limits.
func (s *listSink) reset() {
	*s = *newListSink(s.maxFileSize, s.maxFiles, s.maxTotal)
}

type listState int

const (
	beforeTable listState = iota
	afterTableHeader
	inTable
	afterTable
)

// splitLines splits on "\n" only: a member name may end with "\r", which
// bufio.ScanLines would remove.
func splitLines(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// scan reads the listing line by line (a line is at most buffSize bytes) and
// feeds the sink. It never holds more than one line.
//
// An archive comment is printed before the real table and can contain a
// forged one: every header restarts the table, so the last one wins, and
// several tables are an anomaly. The number of entries read must match the
// summary line 7z prints under the table.
func (s *listSink) scan(r io.Reader) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), buffSize)
	sc.Split(splitLines)
	state := beforeTable
	for sc.Scan() {
		line := sc.Text()
		if line == szFileListHeader1 {
			s.startTable()
			state = afterTableHeader
			continue
		}
		switch state {
		case beforeTable:
			s.noteMeta(line)
		case afterTableHeader:
			if line != szFileListHeader2 {
				return fmt.Errorf("%w: line after the header", errBadListing)
			}
			state = inTable
		case inTable:
			if line == szFileListFooter {
				state = afterTable
				continue
			}
			if err := s.addLine(line); err != nil {
				return err
			}
		case afterTable:
			if !s.hasSum {
				if m := szSummaryLine.FindStringSubmatch(line); m != nil {
					s.hasSum = true
					s.summary = atoiOrNegative(m[1])
					continue
				}
			}
			s.noteMeta(line)
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%w: %w", errBadListing, err)
	}
	s.flushWarnings()
	s.complete = state == afterTable
	return nil
}

func atoiOrNegative(v string) int {
	n := 0
	for _, c := range v {
		n = n*10 + int(c-'0')
		if n > maxListedEntries*10 {
			return -1
		}
	}
	return n
}

func (s *listSink) startTable() {
	s.tables++
	if s.tables > 1 {
		s.anomalies = noteAnomaly(s.anomalies, "the listing holds several member tables")
	}
	s.flushWarnings()
	s.table = tableState{imageType: imageFormat(s.archiveType), streamType: s.streamSeen}
	s.hasSum = false
}

// noteMeta records what 7z says outside the member table: data after the end
// of the archive and warnings. The free space of a disk image after its file
// system is not an anomaly (see archiveLevels), nor the warning that says only
// that.
func (s *listSink) noteMeta(line string) {
	if s.tables == 0 && s.noteHeader(line) {
		return
	}
	if s.tables == 0 && strings.HasPrefix(line, szTypePrefix) && streamFormat(strings.TrimPrefix(line, szTypePrefix)) {
		s.streamSeen = true
	}
	switch {
	case strings.HasPrefix(line, szTypePrefix) && !s.typeSeen && s.tables == 0:
		s.archiveType, s.typeSeen = strings.TrimPrefix(line, szTypePrefix), true
	case strings.HasPrefix(line, szTailSizePrefix):
		s.noteTail(strings.TrimSpace(strings.TrimPrefix(line, szTailSizePrefix)))
	case strings.HasPrefix(line, szWarningsPrefix) && s.tables == 0:
		s.flushWarnings()
		s.warnings = warningBlock{pending: true}
	case strings.HasPrefix(line, szWarningsCount) && s.tables > 0 && !s.countIgnored &&
		s.ignoredWarnings > 0 && line == szWarningsCount+strconv.Itoa(s.ignoredWarnings):
		s.countIgnored = true
	case strings.HasPrefix(line, szWarningsPrefix), strings.HasPrefix(line, szWarningsCount),
		strings.HasPrefix(line, szWarningPrefix), strings.HasPrefix(line, szOpenWarningPrefix),
		strings.HasPrefix(line, szOffsetWarning):
		s.anomalies = noteAnomaly(s.anomalies, "7z reported warnings")
	case strings.HasPrefix(line, szErrorsPrefix), strings.HasPrefix(line, szErrorsCount), strings.HasPrefix(line, szOpenErrorPrefix):
		s.anomalies = noteAnomaly(s.anomalies, "7z reported errors")
		s.dataFailure = true
	}
}

// noteHeader feeds a line of the header to the WARNINGS: block being read and to
// the levels, and tells whether the line was the block's own. A level that opens
// ends the pending block.
func (s *listSink) noteHeader(line string) bool {
	if s.readWarningBlock(line) {
		return true
	}
	if s.levels.note(line) {
		s.flushWarnings()
	}
	s.noteOffset(line)
	return false
}

// noteOffset sets offsetOpened when level 1 has an Offset over 0 before its
// Physical Size. The offset warning alone is not enough: 7-Zip prints it
// for a zip at the start of the file behind which a stub is declared, which stays
// an anomaly. A nested level opened at an offset is part of a disk image, and
// keeps the rules of its level.
func (s *listSink) noteOffset(line string) {
	if s.levels.depth != 1 || s.levelOneSized {
		return
	}
	switch {
	case strings.HasPrefix(line, szPhysicalSizePrefix):
		s.levelOneSized = true
	case strings.HasPrefix(line, szOffsetPrefix):
		// A negative or unreadable offset is not data before the archive.
		n, ok := sizeValue(strings.TrimPrefix(line, szOffsetPrefix))
		s.offsetOpened = s.offsetOpened || (ok && n > 0)
	}
}

// readWarningBlock reads the two lines that follow "WARNINGS:", and tells whether
// the line is the block's own. The block says only the tail when its line is
// szTailWarning and the next one the Physical Size that 7-Zip 26.06 prints after
// it: any other line there, a property included, is one more warning.
func (s *listSink) readWarningBlock(line string) bool {
	w := &s.warnings
	if !w.pending || w.read >= 2 {
		return false
	}
	w.read++
	if w.read == 1 && line == szTailWarning {
		w.onlyTail = true
		return true
	}
	if w.read == 1 || !strings.HasPrefix(line, szPhysicalSizePrefix) {
		w.onlyTail = false
	}
	w.read = 2
	return false
}

// noteTail records a Tail Size line of value v. A value sizeValue does not read
// is data after the end of the archive.
func (s *listSink) noteTail(v string) {
	if v == "0" {
		return
	}
	if n, ok := sizeValue(v); ok && n > 0 && s.tables == 0 && s.levels.tailTolerated() {
		s.toleratedTail = n
		if s.warnings.onlyTail {
			s.warnings = warningBlock{}
			s.ignoredWarnings++
		}
		return
	}
	s.tail = true
	s.anomalies = noteAnomaly(s.anomalies, "data after the end of the archive ("+v+" bytes)")
}

// flushWarnings makes the pending WARNINGS: block an anomaly.
func (s *listSink) flushWarnings() {
	if s.warnings.pending {
		s.warnings = warningBlock{}
		s.anomalies = noteAnomaly(s.anomalies, "7z reported warnings")
	}
}

// deflateEmptyPacked is the packed size of an empty deflate stream (the fixed
// block "03 00"): two bytes cannot encode a literal. Only a zip is given it, and
// only when its headers confirm the method (walkZipFolders): the listing has no
// method column.
const deflateEmptyPacked = 2

const (
	zipType           = "zip"
	anomalyFolderData = "a folder entry holds data"
)

// imageFormats are the types 7-Zip reports (the Type line of its listing, exact
// names of 7-Zip 26.06, as `7zzs i` prints them) for the file systems and disk
// images, whose folders may have the size of their own records: that is not hidden
// content. Every other type, an unknown or an empty one included, is held to the
// rule that a folder holds nothing: a new format is covered, not let by.
var imageFormats = []string{
	"APFS", "APM", "CramFS", "Dmg", "Ext", "FAT", "GPT", "HFS", "Iso", "LP", "MBR",
	"NTFS", "QCOW", "Sparse", "SquashFS", "Udf", "VDI", "VHD", "VHDX", "VMDK", "wim",
}

// imageFormat tells whether a type is one of imageFormats.
func imageFormat(archiveType string) bool {
	return slices.Contains(imageFormats, archiveType)
}

// streamFormats are the types, as 7-Zip 26.06 names them, that 7-Zip opens as
// one compressed stream, whose listed Size, when given, is a claim of a header
// the decoder does not hold the output to (gzip ISIZE, the xz index, the lzma
// header, SWFc, SZDD): 7z writes the real bytes, then reports a CRC or data
// error. An SZDD that 7z refuses to open is errRefusedSZDD.
var streamFormats = []string{"gzip", "xz", "lzma", "lzma86", "SWFc", "MsLZ", "bzip2", "zstd", "Z", "Ppmd"}

func streamFormat(archiveType string) bool {
	return slices.Contains(streamFormats, archiveType)
}

func (s *listSink) addLine(line string) error {
	t := &s.table
	t.entries++
	if t.entries > maxListedEntries {
		return errTooManyEntries
	}
	fp, err := parse7ZFileListLine(line)
	if err != nil {
		return fmt.Errorf("%w: %w", errBadListing, err)
	}
	if fp.IsDirectory {
		// A folder holds no data. An entry that is flagged as a folder (a FAT host
		// in a zip, an attribute) and holds some is never extracted by 7z, while
		// other readers extract it as a file, and cut it at the packed size, not at
		// the size the headers declare: it is left out, so the archive is not proven
		// plain.
		if imageFormat(s.archiveType) {
			return nil
		}
		zip := s.archiveType == zipType
		switch {
		case fp.Name == "" || len(fp.Name) > maxMemberNameLen || extractrule.LongComponent(fp.Name):
			s.anomalies = noteAnomaly(s.anomalies, "a folder entry has a name no file system takes")
			t.unexamined++
		case fp.Size > 0 || (fp.CompressedSize > 0 && (!zip || fp.CompressedSize != deflateEmptyPacked)):
			s.anomalies = noteAnomaly(s.anomalies, anomalyFolderData)
			t.unexamined++
		case zip:
			t.folders++
		}
		return nil
	}
	t.files++
	if t.streamType && t.files > 1 {
		// 7-Zip lists one member for a stream: a second one means a Type line was
		// forged (an archive comment can print one), so neither the stream rule
		// nor the listed sizes can be trusted.
		s.anomalies = noteAnomaly(s.anomalies, "a stream lists several members")
		t.unexamined++
		return nil
	}
	// A size the listing does not give, or one a stream header claims, is unknown,
	// never small: it weighs the largest a member may be, so the member is
	// extracted and its real bytes are measured against the limit (fileLimitFor,
	// guard). A forged ISIZE cannot get a gzip skipped unread as too big.
	size := int64(fp.Size)
	if fp.Size < 0 || t.streamType {
		size = min(s.maxFileSize, s.maxTotal)
	}
	// A blank column is unknown, not 0. The packed size of every member counts,
	// the ones over the size limit included: a solid block is listed on its first
	// member, which may be over the limit. A declared size is weighed up to the limit
	// (the remaining budget, which the core gives as MaxFileSize), as what the archive
	// claims it decompresses to: an archive whose members announce more than the
	// budget at a bomb's ratio is refused at the listing, with nothing written (D-143
	// for a stream, E-7 for any member). A member over the limit that is not a stream
	// is still skipped unread.
	if fp.CompressedSize >= 0 {
		t.packed = addClamped(t.packed, int64(fp.CompressedSize))
		t.packedGiven = true
	}
	if fp.Size >= 0 {
		t.declared = addClamped(t.declared, min(int64(fp.Size), s.maxFileSize))
	}
	if size <= s.maxFileSize {
		t.totalSize = addClamped(t.totalSize, max(size, 0))
	}
	if len(fp.Name) > maxMemberNameLen {
		s.anomalies = noteAnomaly(s.anomalies, fmt.Sprintf("a member name is longer than %d bytes", maxMemberNameLen))
		t.unexamined++
		return nil
	}
	if extractrule.LongComponent(fp.Name) {
		// 7z lists it, the extraction cannot create it (NAME_MAX): left alone it
		// would fail and be retried for ever.
		s.anomalies = noteAnomaly(s.anomalies, fmt.Sprintf("a member name has a component longer than %d bytes", maxNameComponent))
		t.unexamined++
		return nil
	}
	if extractrule.TooDeep(fp.Name) {
		// Not extracted: a path of that depth only serves to create folders.
		s.anomalies = noteAnomaly(s.anomalies, fmt.Sprintf("a member path has %d folders or more", maxMemberDepth))
		t.unexamined++
		return nil
	}
	if extractrule.HasControl(fp.Name) {
		s.anomalies = noteAnomaly(s.anomalies, "a member name contains a control character")
	}
	switch {
	case !extractrule.FitsBudget(size, t.selectedCount, t.selectedSize, s.maxFileSize, s.maxFiles, s.maxTotal):
		t.skipped.add(fp.Name, int64(fp.Size), datamodel.NotAnalyzedExtractLimit)
		t.skipped.reach(extractrule.OverBudget(size, t.selectedCount, t.selectedSize, s.maxFileSize, s.maxFiles, s.maxTotal))
		t.skippedHashes = append(t.skippedHashes, maphash.String(s.seed, fp.Name))
	default:
		t.selectedSize += max(size, 0)
		t.selectedCount++
		t.selected = append(t.selected, fp.Name)
		if size != 0 {
			if t.dataEntries == nil {
				t.dataEntries = map[string]int{}
			}
			t.dataEntries[fp.Name]++
		}
	}
	return nil
}

// finish runs the checks that need the whole listing: the entry count against
// 7z's summary, and skipped members sharing the name of a selected one (the
// extraction is by name, so the skipped one would be written too).
func (s *listSink) finish() {
	t := &s.table
	switch {
	case !s.hasSum:
		s.anomalies = noteAnomaly(s.anomalies, "the listing has no summary line")
	case s.summary != t.files:
		s.anomalies = noteAnomaly(s.anomalies, fmt.Sprintf("the listing holds %d files, 7z announced %d", t.files, s.summary))
	}
	if len(t.skippedHashes) == 0 || len(t.selected) == 0 {
		return
	}
	slices.Sort(t.skippedHashes)
	for _, name := range t.selected {
		if _, found := slices.BinarySearch(t.skippedHashes, maphash.String(s.seed, name)); found {
			s.anomalies = noteAnomaly(s.anomalies, "a skipped member has the name of a member to extract")
			return
		}
	}
}

// maxAnomalies bounds the anomalies kept for one archive: each kind is kept
// once, so an archive with a million booby-trapped members costs nothing more
// than one with a single one.
const maxAnomalies = 100

// noteAnomaly adds msg to list unless it is already there or the list is full.
func noteAnomaly(list []string, msg string) []string {
	if len(list) >= maxAnomalies || slices.Contains(list, msg) {
		return list
	}
	return append(list, msg)
}

// batchNames cuts names in groups of at most maxCount names and maxBytes
// bytes of arguments.
func batchNames(names []string, maxCount, maxBytes int) [][]string {
	var batches [][]string
	start, size := 0, 0
	for i, n := range names {
		if i > start && (i-start >= maxCount || size+len(n)+1 > maxBytes) {
			batches = append(batches, names[start:i])
			start, size = i, 0
		}
		size += len(n) + 1
	}
	if start < len(names) {
		batches = append(batches, names[start:])
	}
	return batches
}

// isBomb tells whether the members declare far more than the archive holds. What
// is weighed is what the listing gives: the sizes declared by the members, each
// capped at the size limit, over what every member packs to, capped at the size of the
// archive file (see packedForRatio). A bomb needs a packed size from the listing;
// the rule itself is extractrule.IsBomb(declared, packedForRatio). The file
// systems and the disk images (imageType, keyed on a type the archive chooses) are
// exempt: a sparse image of a few kilobytes declares gigabytes honestly. The type
// is the container's own choice, and some of those types are real compressors
// (wim, Dmg, SquashFS, CramFS, QCOW), so a bomb can be written in them: what they
// hold is bounded by the remaining budget of the extraction and its guard, and by
// nothing else. A listing that gives no packed size (bzip2, and Cab or Compound
// when they give none: MSI, .doc, .xls) has no ratio and is no bomb here: what a
// forged one declares is bounded by the failure of 7z and the guard of the
// extraction. A blank packed size is not 0.
func (t *tableState) isBomb(archiveSize int64) bool {
	if !t.packedGiven || t.imageType {
		return false
	}
	return extractrule.IsBomb(t.declared, t.packedForRatio(archiveSize))
}

// weigh reads the size of the archive file at archivePath and says whether the
// table is a bomb for it, with the text of what it packs to. An archive file whose
// size cannot be read is an error: the clamp would be skipped, and a forged packed
// size could then hide a bomb.
func (t *tableState) weigh(archivePath string) (bomb bool, text string, err error) {
	size, err := fileSize(archivePath)
	if err != nil {
		return false, "", err
	}
	return t.isBomb(size), t.packedText(size), nil
}

// packedForRatio is what the members pack to, never more than the archive file
// holds: a forged entry that declares tens of gigabytes of packed bytes cannot be
// told apart by the listing, and would dilute the ratio of the honest ones.
func (t *tableState) packedForRatio(archiveSize int64) int64 {
	return min(t.packed, archiveSize)
}

// bombAnomaly is the anomaly of a bomb, with packed the text weigh gave.
func (t *tableState) bombAnomaly(packed string) string {
	return fmt.Sprintf("%s (declared: %d, %s)", zipBombAnomaly, t.declared, packed)
}

// packedText says what the archive packs to and the ratio, for the message of a bomb.
func (t *tableState) packedText(archiveSize int64) string {
	packed := t.packedForRatio(archiveSize)
	if packed == 0 {
		return "no packed byte"
	}
	return fmt.Sprintf("packed: %d, ratio: %d", packed, t.declared/packed)
}

// addClamped is a + b, kept at the largest int64 instead of wrapping: the sizes of
// a hostile listing are not bounded by what an archive can hold.
func addClamped(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}
