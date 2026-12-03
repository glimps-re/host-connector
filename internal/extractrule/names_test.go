package extractrule

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/glimps-re/host-connector/pkg/datamodel"
)

func TestStagedName(t *testing.T) {
	tests := []struct {
		name string
		base string
		want string
	}{
		{"plain", "a.zip", "a.zip"},
		{"kept characters", "My file_1+2@3=4,5~(6)-7.lz4", "My file_1+2@3=4,5~(6)-7.lz4"},
		{"non ASCII rune is one underscore", "é.lz4", "_.lz4"},
		{"control character", "a\x00b\n.lz4", "a_b_.lz4"},
		{"invalid UTF-8", "a\xff\xfe.lz4", "a__.lz4"},
		{"bidirectional mark", "a\u202eb.lz4", "a_b.lz4"},
		{"separator is replaced", "a/b\\c.lz4", "a_b_c.lz4"},
		{"leading dash", "-rf.lz4", "archive-rf.lz4"},
		{"empty", "", "archive"},
		{"dots only", "...", "archive..."},
		{"single dot", ".", "archive."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := StagedName(tt.base); got != tt.want {
				t.Errorf("StagedName(%q) = %q, want %q", tt.base, got, tt.want)
			}
		})
	}
}

func TestStagedNameIsBoundedAndKeepsTheExtensions(t *testing.T) {
	long := strings.Repeat("a", 300)
	tests := []struct {
		name    string
		base    string
		wantEnd string
	}{
		{"one extension", long + ".lz4", ".lz4"},
		{"two extensions", long + ".tar.gz", ".tar.gz"},
		{"long extension is dropped", "a." + strings.Repeat("e", 40), ""},
		{"long inner extension is dropped", long + "." + strings.Repeat("i", 30) + ".gz", ".gz"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := StagedName(tt.base)
			if len(got) > maxStagedName {
				t.Errorf("len = %d, want at most %d", len(got), maxStagedName)
			}
			if !strings.HasSuffix(got, tt.wantEnd) {
				t.Errorf("StagedName() = %q, want it to end with %q", got, tt.wantEnd)
			}
			if strings.ContainsAny(got, "/\\\x00") || got == "" || strings.HasPrefix(got, "-") {
				t.Errorf("StagedName() = %q is not a safe name", got)
			}
		})
	}
	t.Run("the name is stable", func(t *testing.T) {
		once := StagedName(long + ".lz4")
		if twice := StagedName(once); twice != once {
			t.Errorf("StagedName(StagedName(x)) = %q, want %q", twice, once)
		}
	})
}

func TestTruncateName(t *testing.T) {
	limit := datamodel.MaxListedNameLen
	if got := TruncateName(strings.Repeat("a", limit)); len(got) != limit || strings.HasSuffix(got, "...") {
		t.Errorf("a name of exactly the limit must stay as it is, got %d bytes", len(got))
	}
	if got := TruncateName(""); got != "" {
		t.Errorf("TruncateName(\"\") = %q", got)
	}
	got := TruncateName(strings.Repeat("a", limit+1))
	if len(got) != limit || !strings.HasSuffix(got, "...") {
		t.Errorf("got %d bytes ending %q, want %d bytes ending with ...", len(got), got[len(got)-3:], limit)
	}
	for _, r := range []string{"é", "€", "😀"} {
		for pad := range 4 {
			name := strings.Repeat("a", pad) + strings.Repeat(r, limit)
			cut := TruncateName(name)
			if len(cut) > limit || !utf8.ValidString(cut) || !strings.HasSuffix(cut, "...") {
				t.Errorf("pad %d, rune %q: %d bytes, valid %v, ends %q", pad, r, len(cut), utf8.ValidString(cut), cut[limit-5:])
			}
		}
	}
}
