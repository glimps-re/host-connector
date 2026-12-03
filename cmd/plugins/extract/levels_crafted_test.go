//go:build linux

package main

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	tailWarning = "There are data after the end of archive"
	freeTail    = "30720"
)

// level is one level of a forged header, in the order 7-Zip 25.01 prints it.
type level struct {
	types    []string
	errors   []string
	warnings []string
	tail     string
	props    []string
	// openWarn is printed after Path, extra after the warnings block, and
	// physical replaces the Physical Size line that ends the block.
	openWarn string
	extra    []string
	physical string
}

func lv(typ, tail string, warnings ...string) level {
	return level{types: []string{typ}, tail: tail, warnings: warnings}
}

func (l level) with(props ...string) level {
	l.props = props
	return l
}

func (l level) lines(index int) []string {
	out := []string{"--", "Path = level" + strconv.Itoa(index)}
	if l.openWarn != "" {
		out = append(out, l.openWarn)
	}
	for _, typ := range l.types {
		out = append(out, "Type = "+typ)
	}
	if len(l.errors) > 0 {
		out = append(out, "ERRORS:")
		out = append(out, l.errors...)
	}
	if len(l.warnings) > 0 {
		out = append(out, "WARNINGS:")
		out = append(out, l.warnings...)
	}
	out = append(out, l.extra...)
	if l.physical == "" {
		l.physical = "Physical Size = 1048576"
	}
	out = append(out, l.physical)
	if l.tail != "" {
		out = append(out, "Tail Size = "+l.tail)
	}
	return append(out, l.props...)
}

func header(levels ...level) []string {
	out := []string{"Listing archive: disk", ""}
	for i, l := range levels {
		if i > 0 {
			out = append(out, "----", "Size = 1079296")
		}
		out = append(out, l.lines(i+1)...)
	}
	return out
}

type verdict struct {
	anomalies   []string
	tail        bool
	failure     bool
	attached    bool
	attachedErr error
}

// analyse gives the header and the count line to both analyzers: the listing of
// the member table (listSink) and the technical listing (encryptionInfo).
func analyse(t *testing.T, head []string, afterTable ...string) verdict {
	t.Helper()
	plain := slices.Concat(head, []string{
		"", szFileListHeader1, szFileListHeader2,
		"2026-01-26 15:04:04 .....        10000        10240  test1", szFileListFooter,
		"2026-01-26 15:04:04              10000        10240  1 files",
	}, afterTable)
	s := newListSink(1<<20, 10, 1<<30)
	if err := s.scan(strings.NewReader(strings.Join(plain, "\n") + "\n")); err != nil {
		t.Fatal(err)
	}
	s.finish()
	technical := slices.Concat(head, []string{technicalSeparator, "Path = test1", "Folder = -", "Encrypted = -", "Method = Store", ""})
	info, err := listingSevenZip(t, strings.Join(technical, "\n")+"\n").encryptionInfo(t.Context(), "disk", 1)
	return verdict{s.anomalies, s.tail, s.dataFailure, info.attached, err}
}

func (v verdict) clean() bool {
	return len(v.anomalies) == 0 && !v.tail && !v.failure && !v.attached && v.attachedErr == nil
}

// analyseLevels analyses a header whose final warnings count is the number of
// levels that have a warnings block.
func analyseLevels(t *testing.T, levels ...level) verdict {
	t.Helper()
	count := ""
	if n := countWarnings(levels); n > 0 {
		count = "Warnings: " + strconv.Itoa(n)
	}
	return analyse(t, header(levels...), "", count)
}

func (v verdict) hasAnomaly(substr string) bool {
	return slices.ContainsFunc(v.anomalies, func(a string) bool { return strings.Contains(a, substr) })
}

const (
	dataAfter = "data after the end of the archive"
	warned    = "7z reported warnings"
)

// The free space of a disk image after its file system is not an
// anomaly, whatever the virtual disk container and the partitioning.
func TestLevels_aToleratedTailIsNotAnAnomaly(t *testing.T) {
	tests := map[string][]level{
		"VHD then Ext, the warning of 7-Zip":        {lv("VHD", ""), lv("Ext", freeTail, tailWarning)},
		"VHD then Ext, no warning block":            {lv("VHD", ""), lv("Ext", freeTail)},
		"VHDX then Ext":                             {lv("VHDX", ""), lv("Ext", freeTail, tailWarning)},
		"VDI then Ext":                              {lv("VDI", ""), lv("Ext", freeTail, tailWarning)},
		"VMDK then NTFS":                            {lv("VMDK", ""), lv("NTFS", "512", tailWarning)},
		"QCOW then Ext":                             {lv("QCOW", ""), lv("Ext", "1", tailWarning)},
		"VHD, MBR then FAT":                         {lv("VHD", ""), lv("MBR", ""), lv("FAT", freeTail, tailWarning)},
		"VHD, GPT then NTFS, the tail of both":      {lv("VHD", ""), lv("GPT", "512", tailWarning), lv("NTFS", freeTail, tailWarning)},
		"eight levels":                              append([]level{lv("VHD", "")}, repeat(lv("MBR", ""), 6, lv("Ext", freeTail, tailWarning))...),
		"the largest tail a uint64 holds":           {lv("VHD", ""), lv("Ext", "18446744073709551615", tailWarning)},
		"a tail with a blank around its value":      {lv("VHD", ""), lv("Ext", " 30720 ", tailWarning)},
		"properties of the level after its warning": {lv("VHD", ""), lv("Ext", freeTail, tailWarning).with("Free Space = 954368")},
		"GPT with no tail then NTFS":                {lv("VHD", ""), lv("GPT", ""), lv("NTFS", freeTail, tailWarning)},
	}
	for name, levels := range tests {
		t.Run(name, func(t *testing.T) {
			v := analyseLevels(t, levels...)
			if !v.clean() {
				t.Errorf("verdict = %+v, want a clean listing: the free space of a disk image is not data after an archive", v)
			}
		})
	}
}

func repeat(l level, n int, last level) []level {
	out := make([]level, 0, n+1)
	for range n {
		out = append(out, l)
	}
	return append(out, last)
}

func countWarnings(levels []level) int {
	n := 0
	for _, l := range levels {
		if len(l.warnings) > 0 {
			n++
		}
	}
	return n
}

// Whatever is not the free space of a disk image after its
// file system stays data after the end of the archive.
func TestLevels_aTailThatIsNotToleratedStaysAnAnomaly(t *testing.T) {
	zeroTail := lv("Ext", "")
	tests := map[string][]level{
		"VHD, tail of the container itself":     {lv("VHD", "20", tailWarning)},
		"zip, tail of the archive":              {lv("zip", "22", tailWarning)},
		"7z, tail of the archive":               {lv("7z", "28", tailWarning)},
		"tail of the container and of its disk": {lv("VHD", "20"), lv("Ext", freeTail, tailWarning)},
		"tail of the container, clean file sys": {lv("VHD", "20"), zeroTail},
		"VHD then zip":                          {lv("VHD", ""), lv("zip", freeTail, tailWarning)},
		"VHD then 7z":                           {lv("VHD", ""), lv("7z", freeTail, tailWarning)},
		"VHD then Rar":                          {lv("VHD", ""), lv("Rar", freeTail, tailWarning)},
		"VHD, MBR then zip":                     {lv("VHD", ""), lv("MBR", ""), lv("zip", freeTail, tailWarning)},
		"VHD, Ext then zip":                     {lv("VHD", ""), zeroTail, lv("zip", freeTail, tailWarning)},
		"VHD, zip then Ext":                     {lv("VHD", ""), lv("zip", ""), lv("Ext", freeTail, tailWarning)},
		"VHD then an unknown type":              {lv("VHD", ""), lv("Mystery", freeTail, tailWarning)},
		"VHD then an empty type":                {lv("VHD", ""), lv("", freeTail, tailWarning)},
		"VHD then a type in another case":       {lv("VHD", ""), lv("ext", freeTail, tailWarning)},
		"VHD, Ext then a level with no type":    {lv("VHD", ""), zeroTail, {tail: "5"}},
		"zip then Ext":                          {lv("zip", ""), lv("Ext", freeTail, tailWarning)},
		"Iso then Ext":                          {lv("Iso", ""), lv("Ext", freeTail, tailWarning)},
		"Dmg then HFS":                          {lv("Dmg", ""), lv("HFS", freeTail, tailWarning)},
		"wim then NTFS":                         {lv("wim", ""), lv("NTFS", freeTail, tailWarning)},
		"MBR then Ext":                          {lv("MBR", ""), lv("Ext", freeTail, tailWarning)},
		"a virtual disk of a future 7-Zip":      {lv("VHDZ", ""), lv("Ext", freeTail, tailWarning)},
		"a level 1 with no type":                {{tail: ""}, lv("Ext", freeTail, tailWarning)},
		"one more than a uint64":                {lv("VHD", ""), lv("Ext", "18446744073709551616", tailWarning)},
		"negative":                              {lv("VHD", ""), lv("Ext", "-1", tailWarning)},
		"signed":                                {lv("VHD", ""), lv("Ext", "+30720", tailWarning)},
		"letters":                               {lv("VHD", ""), lv("Ext", "abc", tailWarning)},
		"hexadecimal":                           {lv("VHD", ""), lv("Ext", "0x7800", tailWarning)},
		"a unit":                                {lv("VHD", ""), lv("Ext", "30720 bytes", tailWarning)},
		"a decimal":                             {lv("VHD", ""), lv("Ext", "1.5", tailWarning)},
		"a leading zero":                        {lv("VHD", ""), lv("Ext", "030720", tailWarning)},
		"zero written 00":                       {lv("VHD", ""), lv("Ext", "00", tailWarning)},
		"empty":                                 {lv("VHD", ""), lv("Ext", " ", tailWarning)},
		"a Path that forges Type = Ext before the real type":                          {lv("VHD", ""), {types: []string{"Ext", "zip"}, tail: freeTail, warnings: []string{tailWarning}}},
		"a Path that forges Type = Ext after the real type":                           {lv("VHD", ""), {types: []string{"zip", "Ext"}, tail: freeTail, warnings: []string{tailWarning}}},
		"two Type lines in level 1, the real one second":                              {{types: []string{"zip", "VHD"}}, lv("Ext", freeTail, tailWarning)},
		"two Type lines that are both a file system":                                  {lv("VHD", ""), {types: []string{"Ext", "Ext"}, tail: freeTail, warnings: []string{tailWarning}}},
		"three Type lines in a level of three":                                        {lv("VHD", ""), lv("MBR", ""), {types: []string{"FAT", "FAT", "zip"}, tail: freeTail}},
		"two Type lines in the middle level of three":                                 {lv("VHD", ""), {types: []string{"MBR", "zip"}}, lv("FAT", freeTail, tailWarning)},
		"a forged Type before the real one at level 1":                                {{types: []string{"Ext", "VHD"}}, lv("Ext", freeTail, tailWarning)},
		"a forged Type after the real one at level 1":                                 {{types: []string{"VHD", "Ext"}}, lv("Ext", freeTail, tailWarning)},
		"a forged Type in the braces of the comment of level 1":                       {lv("VHD", "").with("Comment = ", "{", "Type = Ext", "}"), lv("Ext", freeTail, tailWarning)},
		"a forged Type in the braces, the same type":                                  {lv("VHD", "").with("Comment = ", "{", "Type = VHD", "}"), lv("Ext", freeTail, tailWarning)},
		"a comment of level 1 forges a nested Ext, then zip":                          {{types: []string{"VHD"}, props: []string{"Comment = ", "--", "Type = Ext", "Tail Size = 30720"}}, lv("zip", "100", tailWarning)},
		"a comment of level 1 forges an Ext level that is a tail of the real level 1": {{types: []string{"zip"}, tail: "100", props: []string{"Comment = ", "--", "Type = Ext"}}},
	}
	for name, levels := range tests {
		t.Run(name, func(t *testing.T) {
			assertRejected(t, analyseLevels(t, levels...))
		})
	}
}

// A tail forged after the table, or in a member block, is not one of the
// header and changes nothing for the level before it.
func TestLevels_aTailAfterTheTableIsNotTolerated(t *testing.T) {
	head := header(lv("VHD", ""), lv("Ext", ""))
	v := analyse(t, head, "", "Tail Size = 30720")
	if !v.tail || !v.hasAnomaly(dataAfter) {
		t.Errorf("verdict = %+v, want a Tail Size after the table noted: 7z prints none there, and it is not from a level", v)
	}
	v = analyse(t, head, "", "Tail Size = 0")
	if v.tail || len(v.anomalies) > 0 {
		t.Errorf("verdict = %+v, want a null tail ignored", v)
	}
}

// Only the warning 7-Zip gives for the tail goes with the tail.
func TestLevels_otherWarningsOfAToleratedLevelAreAnAnomaly(t *testing.T) {
	tests := map[string][]string{
		"another warning":                          {"Headers Error"},
		"an unknown line":                          {"something 7-Zip never prints"},
		"the tail warning, then another one":       {tailWarning, "Headers Error"},
		"another one, then the tail warning":       {"Headers Error", tailWarning},
		"the tail warning twice":                   {tailWarning, tailWarning},
		"the tail warning with something appended": {tailWarning + "."},
		"the tail warning in another case":         {strings.ToLower(tailWarning)},
		"an empty line":                            {""},
	}
	for name, block := range tests {
		t.Run(name, func(t *testing.T) {
			v := analyseLevels(t, lv("VHD", ""), lv("Ext", freeTail, block...))
			if !v.hasAnomaly(warned) {
				t.Errorf("anomalies = %q, want %q: the block says more than the tail", v.anomalies, warned)
			}
			if v.attached || v.tail {
				t.Errorf("tail = %v, attached = %v, want the tail itself still tolerated", v.tail, v.attached)
			}
		})
	}
}

// A block of a level whose tail is not tolerated, and a block with no tail.
func TestLevels_aWarningBlockWithoutAToleratedTailIsAnAnomaly(t *testing.T) {
	tests := map[string][]level{
		"the block of a level with no tail":      {lv("VHD", ""), lv("Ext", "", tailWarning)},
		"the block of a zip with a tail":         {lv("zip", "22", tailWarning)},
		"the block of a first level":             {lv("VHD", "", tailWarning), lv("Ext", freeTail, tailWarning)},
		"the block of the level before the tail": {lv("VHD", ""), lv("MBR", "", tailWarning), lv("Ext", freeTail)},
	}
	for name, levels := range tests {
		t.Run(name, func(t *testing.T) {
			v := analyseLevels(t, levels...)
			if !v.hasAnomaly(warned) {
				t.Errorf("anomalies = %q, want %q", v.anomalies, warned)
			}
		})
	}
}

// The final count must be the number of blocks ignored.
func TestLevels_theWarningsCountMustMatchTheBlocksIgnored(t *testing.T) {
	one := header(lv("VHD", ""), lv("Ext", freeTail, tailWarning))
	none := header(lv("VHD", ""), lv("Ext", freeTail))
	two := header(lv("VHD", ""), lv("MBR", "512", tailWarning), lv("FAT", freeTail, tailWarning))
	tests := []struct {
		name    string
		head    []string
		count   []string
		anomaly bool
	}{
		{"one block, count 1", one, []string{"Warnings: 1"}, false},
		{"one block, count 2", one, []string{"Warnings: 2"}, true},
		{"one block, count 0", one, []string{"Warnings: 0"}, true},
		{"one block, the count twice", one, []string{"Warnings: 1", "Warnings: 1"}, true},
		{"one block, count 1 and another count", one, []string{"Warnings: 1", "Warnings: 2"}, true},
		{"one block, count unreadable", one, []string{"Warnings: one"}, true},
		{"one block, count with a suffix", one, []string{"Warnings: 1 "}, true},
		{"no block, count 1", none, []string{"Warnings: 1"}, true},
		{"no block, count 0", none, []string{"Warnings: 0"}, true},
		{"two blocks, count 2", two, []string{"Warnings: 2"}, false},
		{"two blocks, count 1", two, []string{"Warnings: 1"}, true},
		{"two blocks, count 3", two, []string{"Warnings: 3"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := analyse(t, tt.head, slices.Concat([]string{""}, tt.count)...)
			if got := v.hasAnomaly(warned); got != tt.anomaly {
				t.Errorf("anomalies = %q, want a warning anomaly: %v", v.anomalies, tt.anomaly)
			}
		})
	}
}

// A header of thousands of levels costs a counter and tolerates nothing.
func TestLevels_aHeaderOfManyLevelsToleratesNothing(t *testing.T) {
	head := make([]string, 0, 3+3*10_000+3)
	head = append(head, "--", "Path = a", "Type = VHD")
	for range 10_000 {
		head = append(head, "--", "Path = b", "Type = Ext")
	}
	head = append(head, "WARNINGS:", tailWarning, "Tail Size = "+freeTail)
	assertRejected(t, analyse(t, head, "", "Warnings: 1"))
}

func TestArchiveLevels_theCostDoesNotGrowWithTheLevels(t *testing.T) {
	allocs := func(levels int) float64 {
		lines := make([]string, 0, 2*levels)
		for range levels {
			lines = append(lines, "--", "Type = Ext")
		}
		return testing.AllocsPerRun(5, func() {
			var a archiveLevels
			for _, line := range lines {
				a.note(line)
			}
			_ = a.tailTolerated()
		})
	}
	if few, many := allocs(100), allocs(10_000); many > few {
		t.Errorf("allocations = %v for 10 000 levels, %v for 100: the cost must not depend on their number", many, few)
	}
}

func TestLevels_theBoundOfLevels(t *testing.T) {
	eight := append([]level{lv("VHD", "")}, repeat(lv("MBR", ""), 6, lv("Ext", freeTail))...)
	nine := append([]level{lv("VHD", "")}, repeat(lv("MBR", ""), 7, lv("Ext", freeTail))...)
	if v := analyse(t, header(eight...)); !v.clean() {
		t.Errorf("eight levels: verdict = %+v, want the tail tolerated", v)
	}
	assertRejected(t, analyse(t, header(nine...)))
}

// ERRORS: at a tolerated level is a failure of the data, as before.
func withErrors(l level, errs ...string) level {
	l.errors = errs
	return l
}

func TestLevels_errorsAtAToleratedLevelAreAFailure(t *testing.T) {
	tests := map[string][]level{
		"ERRORS block with the tail warning": {lv("VHD", ""), withErrors(lv("Ext", freeTail, tailWarning), "Headers Error")},
		"ERRORS block of the virtual disk":   {withErrors(lv("VHD", ""), "Headers Error"), lv("Ext", freeTail, tailWarning)},
	}
	for name, levels := range tests {
		t.Run(name, func(t *testing.T) {
			v := analyseLevels(t, levels...)
			if !v.failure {
				t.Errorf("verdict = %+v, want a failure of the data: a tolerated tail hides no error", v)
			}
		})
	}
	for _, line := range []string{"Errors: 1", "Open ERROR: Cannot open the file as archive"} {
		v := analyse(t, header(lv("VHD", ""), lv("Ext", freeTail, tailWarning)), "", "Warnings: 1", line)
		if !v.failure {
			t.Errorf("%q after the table: verdict = %+v, want a failure of the data", line, v)
		}
	}
}

func TestLevels_offsetAndStubStayAnAttachment(t *testing.T) {
	for _, prop := range []string{"Offset = 2560", "Embedded Stub Size = 100"} {
		t.Run(prop, func(t *testing.T) {
			v := analyseLevels(t, lv("VHD", ""), lv("Ext", freeTail, tailWarning).with(prop))
			if !v.attached {
				t.Errorf("attached = false with %q, want it set: only the free space of an image is tolerated", prop)
			}
		})
	}
}

var (
	virtualDisks   = []string{"VHD", "VHDX", "VDI", "VMDK", "QCOW"}
	notFileSystem  = slices.Concat(virtualDisks, []string{"Dmg", "wim", "Sparse", "LP"})
	toleratedTypes = []string{"APFS", "APM", "CramFS", "Ext", "FAT", "GPT", "HFS", "Iso", "MBR", "NTFS", "SquashFS", "Udf"}
)

func assertRejected(t *testing.T, v verdict) {
	t.Helper()
	if !v.tail || !v.hasAnomaly(dataAfter) {
		t.Errorf("verdict = %+v, want the tail noted as data after the end of the archive", v)
	}
	if !v.attached || v.attachedErr != nil {
		t.Errorf("attached = %v (error %v), want it set", v.attached, v.attachedErr)
	}
}

// A container nested in a virtual disk is a file, whose tail is data
// appended to it: only a file system or a partition table has a free space.
func TestLevels_aTailOfANestedContainerIsAnAnomaly(t *testing.T) {
	for _, outer := range virtualDisks {
		for _, inner := range notFileSystem {
			t.Run(outer+" then "+inner, func(t *testing.T) {
				assertRejected(t, analyseLevels(t, lv(outer, ""), lv(inner, "1049108", tailWarning), lv("Ext", "")))
			})
		}
	}
	t.Run("VHD, MBR then VHD", func(t *testing.T) {
		assertRejected(t, analyseLevels(t, lv("VHD", ""), lv("MBR", ""), lv("VHD", "4096", tailWarning)))
	})
	t.Run("VDI, VHD with a tail then Ext with a tail", func(t *testing.T) {
		assertRejected(t, analyseLevels(t, lv("VDI", ""), lv("VHD", "4096", tailWarning), lv("Ext", freeTail, tailWarning)))
	})
}

func TestLevels_theTailOfEachFileSystemIsTolerated(t *testing.T) {
	for _, typ := range toleratedTypes {
		t.Run(typ, func(t *testing.T) {
			if v := analyseLevels(t, lv("VHD", ""), lv(typ, freeTail, tailWarning)); !v.clean() {
				t.Errorf("verdict = %+v, want the free space after a %s tolerated", v, typ)
			}
		})
	}
}

// The warnings of 7-Zip that are not the tail are always an
// anomaly: the final count cannot be told apart from forged blocks.
func TestLevels_aWarningMessageIsAlwaysAnAnomaly(t *testing.T) {
	const warnMsg = "WARNING = Unsupported feature"
	tolerated := func(extra ...string) level {
		return level{types: []string{"Ext"}, warnings: []string{tailWarning}, extra: extra, tail: freeTail}
	}
	tests := []struct {
		name   string
		levels []level
		count  string
	}{
		{"WARNING after the tail block, count 2", []level{lv("VHD", ""), tolerated(warnMsg)}, "Warnings: 2"},
		{"WARNING after the tail block, count 1", []level{lv("VHD", ""), tolerated(warnMsg)}, "Warnings: 1"},
		{"WARNING after the tail block, no count", []level{lv("VHD", ""), tolerated(warnMsg)}, ""},
		{"WARNING alone in level 1", []level{{types: []string{"VHD"}, extra: []string{warnMsg}}}, "Warnings: 1"},
		{"WARNING alone in level 1, no count", []level{{types: []string{"VHD"}, extra: []string{warnMsg}}, lv("Ext", "")}, ""},
		{"WARNING alone in a level that has no tail", []level{lv("VHD", ""), {types: []string{"Ext"}, extra: []string{warnMsg}}}, "Warnings: 1"},
		{"WARNING followed by a block", []level{lv("VHD", ""), {types: []string{"Ext"}, extra: []string{"WARNING = ", "{", "text", "}"}}}, "Warnings: 1"},
		{"Open WARNING at level 1", []level{{types: []string{"VHD"}, openWarn: "Open WARNING: Cannot open the file as [zip] archive"}, lv("Ext", "")}, "Warnings: 1"},
		{"Open WARNING at level 1, a tolerated tail", []level{{types: []string{"VHD"}, openWarn: "Open WARNING: Cannot open the file as [zip] archive"}, lv("Ext", freeTail, tailWarning)}, "Warnings: 2"},
		{"Open WARNING at level 1, a tolerated tail, count of the blocks", []level{{types: []string{"VHD"}, openWarn: "Open WARNING: Cannot open the file as [zip] archive"}, lv("Ext", freeTail, tailWarning)}, "Warnings: 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := analyse(t, header(tt.levels...), "", tt.count)
			if !v.hasAnomaly(warned) {
				t.Errorf("anomalies = %q, want %q", v.anomalies, warned)
			}
		})
	}
}

func TestLevels_theTailBlockEndsAtThePhysicalSize(t *testing.T) {
	tests := []struct {
		name     string
		physical string
		anomaly  bool
	}{
		{"Physical Size follows", "Physical Size = 1048576", false},
		{"another property follows", "Foo = bar", true},
		{"a property that looks like it", "Physical Sizes = 1", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := lv("Ext", freeTail, tailWarning)
			l.physical = tt.physical
			v := analyseLevels(t, lv("VHD", ""), l)
			if got := v.hasAnomaly(warned); got != tt.anomaly {
				t.Errorf("anomalies = %q, want a warning anomaly: %v", v.anomalies, tt.anomaly)
			}
		})
	}
}

// A multi-line comment of level 1 (a VMDK descriptor is printed
// raw between braces) forges a tolerated level with its block, to inflate the
// number of blocks ignored.
func TestLevels_aForgedLevelInTheCommentCoversNoWarning(t *testing.T) {
	forged := []string{"Comment = ", "{", "--", "Type = Ext", "WARNINGS:", tailWarning, "Tail Size = 1", "}"}
	vmdk := func(openWarn string) level {
		return level{types: []string{"VMDK"}, openWarn: openWarn, props: forged}
	}
	const openWarn = "Open WARNING: Cannot open the file as [zip] archive"
	tests := []struct {
		name   string
		levels []level
		count  string
	}{
		{"a WARNING of the real level hidden by the forged block", []level{vmdk(""), {types: []string{"Ext"}, warnings: []string{tailWarning}, extra: []string{"WARNING = Unsupported feature"}, tail: freeTail}}, "Warnings: 2"},
		{"an Open WARNING of level 1 hidden by the forged block", []level{vmdk(openWarn), lv("Ext", "")}, "Warnings: 1"},
		{"the count of 7-Zip does not count the forged block", []level{vmdk(""), lv("Ext", freeTail, tailWarning)}, "Warnings: 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := analyse(t, header(tt.levels...), "", tt.count)
			if !v.hasAnomaly(warned) {
				t.Errorf("anomalies = %q, want %q: the forged block must not make the listing clean", v.anomalies, warned)
			}
		})
	}
}
