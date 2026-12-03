//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

// offsetFake is a 7z that prints table for `l`, technical for `l -slt`, and
// writes a.txt for `x`. A non-empty listErr is printed on stderr by `l` and
// makes it fail (exit 2), as 7-Zip does for a wrong password.
func offsetFake(t *testing.T, table, technical, listErr string) *SevenZipExtractPlugin {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{"table": table, "tech": technical, "lerr": listErr} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	body := `for a in "$@"; do case "$a" in -o*) out="${a#-o}";; esac; done
for a in "$@"; do [ "$a" = -slt ] && { cat ` + filepath.Join(dir, "tech") + `; exit 0; }; done
for a in "$@"; do [ "$a" = l ] && { cat ` + filepath.Join(dir, "table") + `; [ -s ` + filepath.Join(dir, "lerr") + ` ] && { cat ` + filepath.Join(dir, "lerr") + ` >&2; exit 2; }; exit 0; }; done
[ -s ` + filepath.Join(dir, "lerr") + ` ] && { cat ` + filepath.Join(dir, "lerr") + ` >&2; exit 2; }
printf abc > "$out/a.txt"
exit 0`
	sze := fakeSevenZip(t, body)
	bigConfig(sze)
	return &SevenZipExtractPlugin{sze: sze, logger: sze.logger, consoleLogger: sze.logger}
}

// offsetListings builds the table and the technical listing of one header.
func offsetListings(levels ...level) (table, technical string) {
	head := header(levels...)
	table = listing(append(append([]string{}, head...), ""), listingLine("a.txt", 3))
	technical = strings.Join(head, "\n") + "\n" + technicalSeparator + "\nPath = a.txt\nFolder = -\nEncrypted = -\nMethod = Store\n\n"
	return table, technical
}

// offsetLevel1 is an archive opened after other data: 7-Zip prints its warning
// and its offset.
func offsetLevel1(typ string) level {
	l := lv(typ, "")
	l.openWarn = szOffsetWarning
	l.extra = []string{"Offset = 4096"}
	return l
}

// offsetOnly is a level that prints its Offset before its Physical Size, as
// 7-Zip does, and no warning line.
func offsetOnly(typ, offset string) level {
	l := lv(typ, "")
	l.extra = []string{"Offset = " + offset}
	return l
}

// offsetModes are the three ways the core calls the plugin.
var offsetModes = map[string]plugins.ExtractLimits{
	"extract":    openLimits,
	"check only": {MaxFileSize: 1 << 20, MaxFiles: 100, MaxTotalSize: 1 << 30, CheckOnly: true},
	"names only": {MaxFileSize: 1 << 20, MaxFiles: 100, MaxTotalSize: 1 << 30, NamesOnly: true},
}

func offsetExtract(t *testing.T, p *SevenZipExtractPlugin, limits plugins.ExtractLimits) error {
	t.Helper()
	_, err := p.ExtractFile(fakeArchive(t), t.TempDir(), limits)
	return err
}

// An archive found after other data is no archive at the start of the file:
// whatever else is reported about it, in the three modes.
func TestOffsetArchive_levelOneOpenedAtAnOffsetIsUnsupported(t *testing.T) {
	tailed := offsetLevel1("7z")
	tailed.warnings = []string{tailWarning}
	tailed.tail = "12"
	noWarningLine := offsetOnly("bzip2", "4096")
	withErrors := offsetLevel1("zip")
	withErrors.errors = []string{"Headers Error"}
	tests := map[string]level{
		"offset and its warning":      offsetLevel1("bzip2"),
		"offset and a tail":           tailed,
		"offset line alone":           noWarningLine,
		"offset of the largest value": offsetOnly("7z", "18446744073709551615"),
		"offset and a header error":   withErrors,
	}
	for name, l := range tests {
		for mode, limits := range offsetModes {
			t.Run(name+"/"+mode, func(t *testing.T) {
				table, technical := offsetListings(l)
				err := offsetExtract(t, offsetFake(t, table, technical, ""), limits)
				if !errors.Is(err, plugins.ErrUnsupportedFormat) {
					t.Errorf("ExtractFile() error = %v, want ErrUnsupportedFormat: the file is not an archive at its start", err)
				}
				if errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, plugins.ErrEncrypted) {
					t.Errorf("ExtractFile() error = %v, must not be an anomaly or an encryption", err)
				}
			})
		}
	}
}

// The offset of a level that is not the first one keeps its rules: the warning
// stays an anomaly. Applying the rule at level 2 would turn a damaged disk image
// into a file analyzed whole.
func TestOffsetArchive_nestedOffsetIsStillAnAnomaly(t *testing.T) {
	nested := lv("GPT", "")
	nested.openWarn = szOffsetWarning
	nested.extra = []string{"Offset = 1048576"}
	noSize := lv("VHD", "")
	noSize.physical = "Headers Size = 512"
	tests := map[string][]level{
		"a first level that prints no Physical Size": {noSize, nested},
		"VHD then GPT at an offset":                  {lv("VHD", ""), nested},
		"VMDK then GPT at an offset":                 {lv("VMDK", ""), nested},
		"VHD, MBR then NTFS at an offset":            {lv("VHD", ""), lv("MBR", ""), func() level { l := nested; l.types = []string{"NTFS"}; return l }()},
		"level 1 clean, level 2 offset":              {lv("zip", ""), nested},
	}
	for name, levels := range tests {
		for mode, limits := range offsetModes {
			t.Run(name+"/"+mode, func(t *testing.T) {
				table, technical := offsetListings(levels...)
				err := offsetExtract(t, offsetFake(t, table, technical, ""), limits)
				if errors.Is(err, plugins.ErrUnsupportedFormat) {
					t.Errorf("ExtractFile() error = %v: an offset at level 2 must not make the file unsupported", err)
				}
				if mode == "names only" {
					return
				}
				if !errors.Is(err, plugins.ErrArchiveAnomaly) {
					t.Errorf("ExtractFile() error = %v, want ErrArchiveAnomaly (unchanged)", err)
				}
			})
		}
	}
}

// A wrong password and an encryption hint explain the failure better than an
// offset: the archive is encrypted, not "not an archive".
func TestOffsetArchive_aWrongPasswordWinsOverTheOffset(t *testing.T) {
	table, technical := offsetListings(offsetLevel1("7z"))
	for mode, limits := range offsetModes {
		t.Run(mode, func(t *testing.T) {
			err := offsetExtract(t, offsetFake(t, table, technical, "ERROR: Wrong password : a.txt\n"), limits)
			if !errors.Is(err, plugins.ErrEncrypted) {
				t.Errorf("ExtractFile() error = %v, want ErrEncrypted", err)
			}
			if errors.Is(err, plugins.ErrUnsupportedFormat) {
				t.Errorf("ExtractFile() error = %v, must not be ErrUnsupportedFormat", err)
			}
		})
	}
}

func TestOffsetArchive_anEncryptionHintWinsOverTheOffset(t *testing.T) {
	table, technical := offsetListings(offsetLevel1("7z"))
	err := offsetExtract(t, offsetFake(t, table, technical, "ERROR: Data Error in encrypted file. Wrong password? : a.txt\n"), openLimits)
	if errors.Is(err, plugins.ErrUnsupportedFormat) {
		t.Errorf("ExtractFile() error = %v: a possibly encrypted archive is never a plain file", err)
	}
	if err == nil {
		t.Error("ExtractFile() error = nil, want a refusal")
	}
}

// What is not an offset of the level 1 is left as it was.
func TestOffsetArchive_whatIsNotAnOffsetIsUnchanged(t *testing.T) {
	tail := lv("7z", "28", tailWarning)
	t.Run("data after the archive is an anomaly", func(t *testing.T) {
		table, technical := offsetListings(tail)
		err := offsetExtract(t, offsetFake(t, table, technical, ""), openLimits)
		if errors.Is(err, plugins.ErrUnsupportedFormat) || !errors.Is(err, plugins.ErrArchiveAnomaly) {
			t.Errorf("ExtractFile() error = %v, want ErrArchiveAnomaly only: a tail is not an offset", err)
		}
	})
	t.Run("a member named like an offset is no offset", func(t *testing.T) {
		clean := lv("7z", "")
		head := header(clean)
		table := listing(append(append([]string{}, head...), ""), listingLine("Offset = 4096", 3))
		technical := strings.Join(head, "\n") + "\n" + technicalSeparator + "\nPath = Offset = 4096\nFolder = -\nEncrypted = -\nMethod = Store\n\n"
		for mode, limits := range offsetModes {
			err := offsetExtract(t, offsetFake(t, table, technical, ""), limits)
			if errors.Is(err, plugins.ErrUnsupportedFormat) {
				t.Errorf("%s: ExtractFile() error = %v: a member name is not a header line", mode, err)
			}
		}
	})
}

// A zip behind an SFX stub is printed with the offset warning and its stub
// size, and no Offset line: it stays an anomaly, never a refusal.
func TestOffsetArchive_aStubZipIsAnAnomaly(t *testing.T) {
	stubbed := lv("zip", "")
	stubbed.openWarn = szOffsetWarning
	stubbed.props = []string{"Embedded Stub Size = 502"}
	table, technical := offsetListings(stubbed)
	err := offsetExtract(t, offsetFake(t, table, technical, ""), openLimits)
	if !errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, plugins.ErrUnsupportedFormat) {
		t.Errorf("ExtractFile() error = %v, want ErrArchiveAnomaly only", err)
	}
}

// The documented exception: a wrong password in an earlier run wins over the
// offset the next password lists. The archive is encrypted, never a plain file.
func TestOffsetArchive_anOffsetListedAfterAWrongPasswordIsNotRefused(t *testing.T) {
	table, technical := offsetListings(offsetOnly("7z", "4096"))
	dir := t.TempDir()
	for name, text := range map[string]string{"table": table, "tech": technical} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sze := fakeSevenZip(t, `for a in "$@"; do case "$a" in -o*) out="${a#-o}";; esac; done
for a in "$@"; do [ "$a" = -slt ] && { cat `+filepath.Join(dir, "tech")+`; exit 0; }; done
ok=no; for a in "$@"; do [ "$a" = "-Pinfected" ] && ok=yes; done
for a in "$@"; do [ "$a" = l ] && {
  [ $ok = no ] && { echo "ERROR: Wrong password : a.txt" >&2; exit 2; }
  cat `+filepath.Join(dir, "table")+`; exit 0; }; done
printf abc > "$out/a.txt"
exit 0`)
	sze.config = extractorConfig{DefaultPasswords: []string{"infected"}}
	p := &SevenZipExtractPlugin{sze: sze, logger: sze.logger, consoleLogger: sze.logger}
	ex, err := p.ExtractFile(fakeArchive(t), t.TempDir(), openLimits)
	if errors.Is(err, plugins.ErrUnsupportedFormat) {
		t.Fatalf("ExtractFile() error = %v: an archive that needed a password is never a plain file", err)
	}
	if err == nil && len(ex.Files) == 0 {
		t.Errorf("ExtractFile() = %+v, nil: want the archive extracted", ex)
	}
}
