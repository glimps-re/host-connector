//go:build linux

package main

import (
	"strings"
	"testing"
)

func diskListing(level1, level2, block, count string) string {
	lines := []string{
		"Listing archive: disk",
		"",
		"--",
		"Path = disk",
		"Type = " + level1,
		"Physical Size = 2100224",
		"----",
		"Size = 1079296",
		"--",
		"Path = disk.img",
		"Type = " + level2,
	}
	if block != "" {
		lines = append(lines, "WARNINGS:", block)
	}
	lines = append(lines,
		"Physical Size = 1048576",
		"Tail Size = 30720",
		"",
		szFileListHeader1,
		szFileListHeader2,
		"2026-01-26 15:04:04 .....        10000        10240  test1",
		szFileListFooter,
		"2026-01-26 15:04:04              10000        10240  1 files",
	)
	if count != "" {
		lines = append(lines, "", count)
	}
	return strings.Join(lines, "\n") + "\n"
}

// offsetWarningListing is a VMDK whose comment forges a tolerated level, so that
// its one ignored block covers, in "Warnings: 1", the offset warning of the real
// level 2.
func offsetWarningListing() string {
	return strings.Join([]string{
		"Listing archive: disk.vmdk", "",
		"--", "Path = disk.vmdk", "Type = VMDK", "Physical Size = 2100224",
		"Comment = ", "{",
		"--", "Type = Ext", "WARNINGS:", szTailWarning, "Physical Size = 1", "Tail Size = 1",
		"}",
		"----", "Size = 1079296",
		"--", "Path = disk.img", szOffsetWarning, "Type = GPT", "Offset = 1048576", "",
		szFileListHeader1,
		szFileListHeader2,
		"2026-01-26 15:04:04 .....        10000        10240  test1",
		szFileListFooter,
		"2026-01-26 15:04:04              10000        10240  1 files",
		"", "Warnings: 1",
	}, "\n") + "\n"
}

func TestListSink_nestedDiskImageTail(t *testing.T) {
	const tailLine = "There are data after the end of archive"
	for name, tt := range map[string]struct {
		listing string
		ok      bool
	}{
		"VHD then Ext":                    {diskListing("VHD", "Ext", tailLine, "Warnings: 1"), true},
		"VMDK then NTFS, no warning":      {diskListing("VMDK", "NTFS", "", ""), true},
		"zip at level 1":                  {diskListing("zip", "Ext", tailLine, "Warnings: 1"), false},
		"zip nested in a VHD":             {diskListing("VHD", "zip", tailLine, "Warnings: 1"), false},
		"another warning in the block":    {diskListing("VHD", "Ext", "Headers Error", "Warnings: 1"), false},
		"count beyond the ignored blocks": {diskListing("VHD", "Ext", tailLine, "Warnings: 2"), false},
		"count without an ignored block":  {diskListing("VHD", "Ext", "", "Warnings: 1"), false},
		"two Type lines in the image":     {strings.Replace(diskListing("VHD", "Ext", tailLine, "Warnings: 1"), "Type = Ext", "Type = Ext\nType = zip", 1), false},
		"tail of the virtual disk itself": {strings.Replace(diskListing("VHD", "Ext", "", ""), "Physical Size = 2100224", "Tail Size = 20", 1), false},
		"tail value that cannot be read":  {strings.Replace(diskListing("VHD", "Ext", tailLine, "Warnings: 1"), "30720", "-1", 1), false},
		"tail with a leading zero":        {strings.Replace(diskListing("VHD", "Ext", tailLine, "Warnings: 1"), "30720", "030720", 1), false},
		"tail forged after the table":     {diskListing("VHD", "Ext", "", "Tail Size = 5"), false},
		"VHD nested in a VDI":             {diskListing("VDI", "VHD", tailLine, "Warnings: 1"), false},
		"warning message of the image":    {strings.Replace(diskListing("VHD", "Ext", tailLine, "Warnings: 1"), "Type = Ext", "Type = Ext\nWARNING = x", 1), false},
		"block not ended by its size":     {strings.Replace(diskListing("VHD", "Ext", tailLine, "Warnings: 1"), "Physical Size = 1048576", "Offset = 0", 1), false},
		"offset warning behind a comment": {offsetWarningListing(), false},
	} {
		t.Run(name, func(t *testing.T) {
			s := newListSink(1<<20, 10, 1<<30)
			if err := s.scan(strings.NewReader(tt.listing)); err != nil {
				t.Fatal(err)
			}
			s.finish()
			if got := len(s.anomalies) == 0 && !s.tail; got != tt.ok {
				t.Errorf("clean = %v, want %v (anomalies %q, tail %v)", got, tt.ok, s.anomalies, s.tail)
			}
		})
	}
}

func TestArchiveLevels_depthIsBounded(t *testing.T) {
	var a archiveLevels
	a.note("--")
	a.note("Type = VHD")
	for range 10_000 {
		a.note("--")
		a.note("Type = Ext")
	}
	if a.tailTolerated() {
		t.Error("tailTolerated() = true past maxArchiveLevels")
	}
	if a.depth != maxArchiveLevels+1 {
		t.Errorf("depth = %d, want it held at %d", a.depth, maxArchiveLevels+1)
	}
}

func TestAttachedTail(t *testing.T) {
	var disk, plain archiveLevels
	for _, l := range []string{"--", "Type = VHD", "--", "Type = Ext"} {
		disk.note(l)
	}
	plain.note("--")
	plain.note("Type = zip")
	for _, tt := range []struct {
		levels *archiveLevels
		value  string
		want   bool
	}{
		{&disk, "30720", false},
		{&disk, " 0", false},
		{&disk, "abc", true},
		{&disk, "030720", true},
		{&disk, "+30720", true},
		{&disk, "18446744073709551616", true},
		{&plain, "30720", true},
		{&plain, "0", false},
	} {
		if got := attachedTail([]byte(tt.value), tt.levels); got != tt.want {
			t.Errorf("attachedTail(%q) = %v, want %v", tt.value, got, tt.want)
		}
	}
}
