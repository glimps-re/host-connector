// Package extractrule holds the rules on extracted entries that the core and
// the extract plugin must apply alike: names refused, the length of an entry
// list, the selection of members within a budget, the bomb rule, and the names
// and reads of an archive.
package extractrule

import (
	"math"
	"strings"
	"unicode"
)

const (
	// MaxNameLen is the longest entry name accepted: no path is longer.
	MaxNameLen = 4096
	// MaxNameComponent is the longest name a file system takes (NAME_MAX).
	MaxNameComponent = 255
	// MaxDepth is the number of "/" separators from which an entry name is an
	// anomaly: nothing legitimate is nested that deep.
	MaxDepth = 64
	// MaxDirSlack is how many folders an extraction may hold beyond twice the
	// file budget: folders cost inodes, and RAM on a memory file system.
	MaxDirSlack = 1000
)

// HasControl tells whether name holds a control character.
func HasControl(name string) bool {
	return strings.ContainsFunc(name, unicode.IsControl)
}

// LongComponent tells whether a component of the "/"-separated name is longer
// than MaxNameComponent.
func LongComponent(name string) bool {
	for part := range strings.SplitSeq(name, "/") {
		if len(part) > MaxNameComponent {
			return true
		}
	}
	return false
}

// TooDeep tells whether the "/"-separated name holds MaxDepth folders or more.
func TooDeep(name string) bool {
	return strings.Count(name, "/") >= MaxDepth
}

// TooManyEntries tells whether entries, files and folders together, exceed
// twice maxFiles plus MaxDirSlack. A negative maxFiles counts as 0; one too
// large for that sum is never exceeded.
func TooManyEntries(entries, maxFiles int) bool {
	maxFiles = max(maxFiles, 0)
	if maxFiles > (math.MaxInt-MaxDirSlack)/2 {
		return false
	}
	return entries > 2*maxFiles+MaxDirSlack
}

// FitsBudget tells whether a member of size bytes is selected once count
// members of total bytes are: it is not over maxFileSize, fewer than maxFiles
// are selected, and the total stays within maxTotal. A negative size counts
// as 0; total must not exceed maxTotal.
func FitsBudget(size int64, count int, total, maxFileSize int64, maxFiles int, maxTotal int64) bool {
	size = max(size, 0)
	return size <= maxFileSize && count < maxFiles && size <= maxTotal-total
}

// OverBudget tells which limits a member that does not fit the budget
// (FitsBudget) is over: files once maxFiles members are selected, size when it
// is over maxFileSize or what is left of maxTotal.
func OverBudget(size int64, count int, total, maxFileSize int64, maxFiles int, maxTotal int64) (files, bytes bool) {
	size = max(size, 0)
	return count >= maxFiles, size > maxFileSize || size > maxTotal-total
}
