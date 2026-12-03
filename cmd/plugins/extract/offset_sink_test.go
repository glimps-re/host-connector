//go:build linux

package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// offsetTable is the table of one member that ends every listing below.
const offsetTable = "\n" + szFileListHeader1 + "\n" + szFileListHeader2 + "\n" +
	"                    .....           12           52  snb\n" + szFileListFooter + "\n" +
	"                                    12           52  1 files\n"

func scanOffset(t *testing.T, head string) *listSink {
	t.Helper()
	s := newListSink(1<<20, 10, 1<<30)
	if err := s.scan(strings.NewReader(head + offsetTable)); err != nil {
		t.Fatalf("scan() error = %v", err)
	}
	return s
}

// The headers are the ones 7zzs 25.01 prints; the forged ones put the offset
// lines where an archive comment is printed, after the Physical Size.
func TestListSink_offsetOpened(t *testing.T) {
	tests := map[string]struct {
		head string
		want bool
	}{
		"bzip2 after 4 KiB": {"--\nPath = snb\nType = bzip2\nOffset = 4096\nPhysical Size = 52\nStreams = 1\n", true},
		"bzip2 after 4 KiB, with a tail": {
			"--\nPath = snb\nType = bzip2\nERRORS:\nThere are data after the end of archive\nOffset = 4096\nPhysical Size = 52\nTail Size = 70\n", true,
		},
		"warning after the path":      {"--\nPath = snb\n" + szOffsetWarning + "\nType = zip\nPhysical Size = 52\n", false},
		"offset 0":                    {"--\nPath = snb\nType = zip\nOffset = 0\nPhysical Size = 52\n", false},
		"negative offset":             {"--\nPath = snb\nType = zip\nOffset = -12\nPhysical Size = 52\n", false},
		"unreadable offset":           {"--\nPath = snb\nType = zip\nOffset = 0x10\nPhysical Size = 52\n", false},
		"no offset":                   {"--\nPath = snb\nType = zip\nPhysical Size = 52\n", false},
		"embedded stub":               {"--\nPath = snb\nType = zip\nPhysical Size = 52\nEmbedded Stub Size = 502\n", false},
		"zip behind a stub":           {"--\nPath = snb\n" + szOffsetWarning + "\nType = zip\nPhysical Size = 612\nEmbedded Stub Size = 502\n", false},
		"warning and offset":          {"--\nPath = snb\n" + szOffsetWarning + "\nType = zip\nOffset = 12\nPhysical Size = 52\n", true},
		"offset line and a stub":      {"--\nPath = snb\nType = 7z\nOffset = 4096\nPhysical Size = 52\nEmbedded Stub Size = 502\n", true},
		"offset forged by a comment":  {"--\nPath = snb\nType = zip\nPhysical Size = 52\nComment = \n{\nOffset = 7\n}\n", false},
		"warning forged by a comment": {"--\nPath = snb\nType = zip\nPhysical Size = 52\nComment = \n{\n" + szOffsetWarning + "\n}\n", false},
		"offset of level 2": {
			"--\nPath = d\nType = VHD\nPhysical Size = 52\n----\nSize = 9\n--\nPath = d.img\nType = GPT\nOffset = 1048576\nPhysical Size = 9\n", false,
		},
		"warning of level 2": {
			"--\nPath = d\nType = VHD\nPhysical Size = 52\n--\nPath = d.img\n" + szOffsetWarning + "\nType = GPT\nPhysical Size = 9\n", false,
		},
		"offset before the first level": {"Offset = 4096\n--\nPath = snb\nType = zip\nPhysical Size = 52\n", false},
		"offset after the table":        {"--\nPath = snb\nType = zip\nPhysical Size = 52\n" + offsetTable + "Offset = 4096\n", false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := scanOffset(t, tt.head).offsetOpened; got != tt.want {
				t.Errorf("offsetOpened = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestOffsetRefused_priority(t *testing.T) {
	opened := &listSink{offsetOpened: true}
	tests := map[string]struct {
		sink   *listSink
		failed bool
		err    error
		want   bool
	}{
		"clean listing":                    {opened, false, nil, true},
		"listing with errors":              {opened, false, errSevenZipRecoverable, true},
		"listing not as expected":          {opened, false, errBadListing, true},
		"too many entries":                 {opened, false, errTooManyEntries, true},
		"no offset":                        {&listSink{}, false, nil, false},
		"wrong password in this run":       {opened, false, ErrInvalidPassword, false},
		"encryption hint in this run":      {opened, false, errEncryptionHint, false},
		"wrong password in an earlier run": {opened, true, nil, false},
		"timeout":                          {opened, false, context.DeadlineExceeded, false},
		"extractor down":                   {opened, false, errors.New("7z cannot run"), false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := offsetRefused(tt.sink, tt.failed, tt.err); got != tt.want {
				t.Errorf("offsetRefused() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestErrOffsetArchive_isUnsupportedFormat(t *testing.T) {
	if !errors.Is(errOffsetArchive, ErrUnsupportedFormat) || !errors.Is(classifyFailure(errOffsetArchive), ErrUnsupportedFormat) {
		t.Errorf("errOffsetArchive = %v, want it to stay ErrUnsupportedFormat through classifyFailure", errOffsetArchive)
	}
}
