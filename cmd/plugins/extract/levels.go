//go:build linux

package main

import (
	"slices"
	"strconv"
	"strings"
)

// maxArchiveLevels bounds the levels followed: 7-Zip nests 2 or 3. Past it no
// tail is tolerated, so a header forged with thousands of "--" lines costs one
// counter.
const maxArchiveLevels = 8

// szLevelStart is the line that starts a level of the header of a listing.
const szLevelStart = "--"

// virtualDiskFormats are the types 7-Zip 26.06 reports for a container that
// exposes one virtual disk, which 7-Zip then opens as a nested level.
var virtualDiskFormats = []string{"QCOW", "VDI", "VHD", "VHDX", "VMDK"}

// nestedImageFormats are the types a nested level may have for its tail to be
// tolerated: file systems and partition tables only. A container nested in a
// virtual disk has its own end, so its tail is data appended to a file.
var nestedImageFormats = []string{
	"APFS", "APM", "CramFS", "Ext", "FAT", "GPT", "HFS", "Iso", "MBR", "NTFS", "SquashFS", "Udf",
}

// levelState is what one level of the header said of its type.
type levelState struct {
	typeSeen bool
	// expected is set when the level has one "Type = " line, in virtualDiskFormats
	// (level 1) or nestedImageFormats (nested levels). A second one clears it: a
	// Path that spans lines can forge one before the real one, at any level
	// (namesOnly gives 7z the name of the depositor).
	expected bool
}

// archiveLevels follows the levels 7z opens one inside the other in the header
// of a listing (plain or technical): a level starts at a "--" line, its type is
// its "Type = " line.
type archiveLevels struct {
	// depth is the number of "--" lines seen, up to maxArchiveLevels+1.
	depth  int
	levels [maxArchiveLevels]levelState
}

// note feeds one header line; only "--" and "Type = " lines count. It reports
// whether the line opened a level.
func (a *archiveLevels) note(line string) (opened bool) {
	switch {
	case line == szLevelStart:
		if a.depth <= maxArchiveLevels {
			a.depth++
		}
		return true
	case a.depth >= 1 && a.depth <= maxArchiveLevels && strings.HasPrefix(line, szTypePrefix):
		l := &a.levels[a.depth-1]
		if l.typeSeen {
			l.expected = false
			return false
		}
		formats := nestedImageFormats
		if a.depth == 1 {
			formats = virtualDiskFormats
		}
		l.typeSeen = true
		l.expected = slices.Contains(formats, strings.TrimPrefix(line, szTypePrefix))
	}
	return false
}

// tailTolerated tells whether a non-zero "Tail Size" read now is the free space
// of a disk image after its file system: the current level is nested (level 2 or
// deeper, at most maxArchiveLevels), level 1 is in virtualDiskFormats, every
// nested level up to the current one is in nestedImageFormats, and every level
// has exactly one "Type = " line.
func (a *archiveLevels) tailTolerated() bool {
	if a.depth < 2 || a.depth > maxArchiveLevels {
		return false
	}
	for _, l := range a.levels[:a.depth] {
		if !l.expected {
			return false
		}
	}
	return true
}

// sizeValue reads the value of a size line, already trimmed. Only a canonical
// decimal is read: leading zeros or a sign are not what 7-Zip prints, and such a
// value is never taken for a tolerated tail.
func sizeValue(v string) (uint64, bool) {
	n, err := strconv.ParseUint(v, 10, 64)
	return n, err == nil && strconv.FormatUint(n, 10) == v
}
