package extractrule

import (
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/glimps-re/host-connector/pkg/datamodel"
)

const (
	// maxStagedName bounds the name given to an archive.
	maxStagedName = 100
	// truncationMarker ends a name TruncateName cut.
	truncationMarker = "..."
)

// StagedName is the name an archive is given for its extractor: base with every
// character that is not a plain ASCII one made an underscore, at most 100 bytes,
// never empty, dots only or starting with "-". A single-file compressor names its
// member after the archive (x.txt.gz holds x.txt), so the name is kept as far as
// it can be; 7z prints a control character, an invalid UTF-8 sequence or a
// bidirectional mark in another form than the one it was given.
func StagedName(base string) string {
	var b strings.Builder
	for _, r := range base {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune(" ._+@=,~()-", r):
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	name := b.String()
	if len(name) > maxStagedName {
		// Up to two extensions are kept (x.exe.gz, x.tar.gz): 7z reads them.
		ext := filepath.Ext(name)
		if inner := filepath.Ext(strings.TrimSuffix(name, ext)); len(inner)+len(ext) <= 32 {
			ext = inner + ext
		} else if len(ext) > 16 {
			ext = ""
		}
		name = name[:maxStagedName-len(ext)] + ext
	}
	if name == "" || strings.Trim(name, ".") == "" || strings.HasPrefix(name, "-") {
		name = "archive" + name
	}
	return name
}

// TruncateName cuts name to datamodel.MaxListedNameLen bytes, on a rune
// boundary, ending with "...".
func TruncateName(name string) string {
	if len(name) <= datamodel.MaxListedNameLen {
		return name
	}
	cut := datamodel.MaxListedNameLen - len(truncationMarker)
	for cut > 0 && !utf8.RuneStart(name[cut]) {
		cut--
	}
	return name[:cut] + truncationMarker
}
