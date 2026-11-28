//go:build linux

package main

import (
	"errors"
	"log/slog"
	"strings"
	"testing"
)

const (
	openAsLine = "Open ERROR: Cannot open the file as [VMDK] archive"
	chars32    = "abcdefghijklmnopqrstuvwxyz012345"
)

func openAsOf(typ string) string {
	return "Open ERROR: Cannot open the file as [" + typ + "] archive"
}

func TestIsOpenAsTypeError(t *testing.T) {
	tests := []struct {
		name string
		line string
		want bool
	}{
		{"usual type", openAsLine, true},
		{"one character", openAsOf("a"), true},
		{"32 characters", openAsOf(chars32), true},
		{"dot, dash, underscore, digits", openAsOf("Hfs.2-x_9"), true},
		{"lower case type", openAsOf("vmdk"), true},
		{"empty type", openAsOf(""), false},
		{"33 characters", openAsOf(chars32 + "6"), false},
		{"closing bracket in the type", openAsOf("A]B"), false},
		{"opening bracket in the type", openAsOf("A[B"), false},
		{"space in the type", openAsOf("A B"), false},
		{"slash in the type", openAsOf("A/B"), false},
		{"accent in the type", openAsOf("Aé"), false},
		{"newline in the type", openAsOf("A\nB"), false},
		{"nul in the type", openAsOf("A\x00B"), false},
		{"no space before archive", "Open ERROR: Cannot open the file as [VMDK]archive", false},
		{"two spaces before archive", "Open ERROR: Cannot open the file as [VMDK]  archive", false},
		{"suffix capitalised", "Open ERROR: Cannot open the file as [VMDK] ARCHIVE", false},
		{"text after the suffix", openAsLine + ".", false},
		{"space after the suffix", openAsLine + " ", false},
		{"carriage return after the suffix", openAsLine + "\r", false},
		{"text before the prefix", "x" + openAsLine, false},
		{"space before the prefix", " " + openAsLine, false},
		{"error prefix of a member line", "ERROR: " + openAsLine, false},
		{"warning instead of error", "Open WARNING: Cannot open the file as [VMDK] archive", false},
		{"lower case prefix", "open error: Cannot open the file as [VMDK] archive", false},
		{"upper case prefix", "OPEN ERROR: Cannot open the file as [VMDK] archive", false},
		{"no type", "Open ERROR: Cannot open the file as archive", false},
		{"type without brackets", "Open ERROR: Cannot open the file as VMDK archive", false},
		{"missing colon", "Open ERROR Cannot open the file as [VMDK] archive", false},
		{"two lines", openAsLine + "\n" + openAsLine, false},
		{"empty line", "", false},
		{"prefix alone", "Open ERROR: Cannot open the file as [", false},
		{"suffix alone", "] archive", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isOpenAsTypeError(tt.line); got != tt.want {
				t.Errorf("isOpenAsTypeError(%q) = %v, want %v", tt.line, got, tt.want)
			}
		})
	}
}

func TestClassifyStderr_theOpenAsTypeLine(t *testing.T) {
	const archive = "/work/a.vmdk"
	tests := []struct {
		name       string
		stderr     string
		openAsType bool
	}{
		{"alone", openAsLine + "\n", true},
		{"without final newline", openAsLine, true},
		{"after the path line", "ERROR: " + archive + " : " + archive + "\n" + openAsLine + "\n", true},
		{"before the path line", openAsLine + "\nERROR: " + archive + " : " + archive + "\n", true},
		{"with the ERRORS block and Is not archive", "\nERRORS:\nIs not archive\n" + openAsLine + "\n", true},
		{"with Headers Error", openAsLine + "\n\nERRORS:\nHeaders Error\n", true},
		{"between blank lines", "\n" + openAsLine + "\n\n", true},
		{"33 character type, a near-miss", openAsOf(chars32+"6") + "\n", false},
		{"warning, stays an anomaly", "Open WARNING: Cannot open the file as [VMDK] archive\n", false},
		{"nothing", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyStderr(tt.stderr, []string{archive}); got.openAsType != tt.openAsType {
				t.Errorf("classifyStderr(%q).openAsType = %v, want %v", tt.stderr, got.openAsType, tt.openAsType)
			}
		})
	}
}

func TestClassifyStderr_theOpenAsTypeLineDoesNotHideWhatTheOtherLinesSay(t *testing.T) {
	got := classifyStderr(openAsLine+"\n\nERRORS:\nHeaders Error\n", nil)
	if !got.openAsType || !got.recoverable {
		t.Errorf("classifyStderr() = %+v, want openAsType and recoverable both set", got)
	}
}

func TestHandleSevenZipError_theOpenAsTypeLine(t *testing.T) {
	const archive = "/work/a.vmdk"
	tests := []struct {
		name   string
		stderr string
		want   error
	}{
		{"alone", openAsLine + "\n", ErrUnsupportedFormat},
		{"with the path line", "ERROR: " + archive + " : " + archive + "\n" + openAsLine + "\n", ErrUnsupportedFormat},
		{"a wrong password wins", "ERROR: " + archive + " : Cannot open encrypted archive. Wrong password?\n" + openAsLine + "\n", ErrInvalidPassword},
		{"an encrypted refusal on two lines wins", "ERROR: " + archive + "\nCannot open encrypted archive. Wrong password?\n" + openAsLine + "\n", ErrInvalidPassword},
		{"an encryption hint wins", "ERROR: Data Error in encrypted file. Wrong password? : m.txt\n" + openAsLine + "\n", errEncryptionHint},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := handle(t, tt.stderr, archive)
			if !errors.Is(err, tt.want) {
				t.Errorf("handleSevenZipError() error = %v, want %v", err, tt.want)
			}
		})
	}
	t.Run("a near-miss is not a refusal to open", func(t *testing.T) {
		requireRaw(t, handle(t, openAsOf("")+"\n", archive))
	})
}

func TestClassifyStderr_theOpenAsTypeLineAfterARefusedLinkIsDamageNotARefusalToOpen(t *testing.T) {
	for _, label := range []string{"Dangerous link path was ignored", "Dangerous symbolic link path was ignored"} {
		t.Run(label, func(t *testing.T) {
			got := classifyStderr("ERROR: "+label+" : out/l\n"+openAsLine+"\n", nil)
			if got.openAsType || !got.recoverable {
				t.Errorf("classifyStderr() = %+v, want recoverable and not openAsType: a line after a refused link is never believed", got)
			}
		})
	}
}

var errFailedRun = errors.New("exit status 2")

func handle(t *testing.T, stderr string, paths ...string) error {
	t.Helper()
	_, err := handleSevenZipError(errFailedRun, stderr, slog.New(slog.DiscardHandler), paths...)
	return err
}

func requireDamage(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, errSevenZipRecoverable) || errors.Is(err, ErrUnsupportedFormat) {
		t.Errorf("handleSevenZipError() error = %v, want errSevenZipRecoverable and not ErrUnsupportedFormat", err)
	}
}

func requireRaw(t *testing.T, err error) {
	t.Helper()
	if err == nil || errors.Is(err, ErrUnsupportedFormat) || errors.Is(err, errSevenZipRecoverable) {
		t.Errorf("handleSevenZipError() error = %v, want a raw failure: neither ErrUnsupportedFormat nor damage", err)
	}
}

// T90-7ZCUT: the refusal alone is an unreadable file; with a line of damage, the
// archive was recognised and is cut or corrupted.
func TestHandleSevenZipError_theOpenAsTypeLineWithADamageLineIsDamage(t *testing.T) {
	const archive = "/work/a.7z"
	for _, damage := range []string{
		"Unexpected end of archive", "Headers Error", "Data Error",
		"There are some data after the end of the payload data",
	} {
		for name, stderr := range map[string]string{
			"in the ERRORS block": openAsLine + "\n\nERRORS:\n" + damage + "\n",
			"before the refusal":  "ERRORS:\n" + damage + "\n" + openAsLine + "\n",
			"with the path line":  "ERROR: " + archive + " : " + archive + "\n" + openAsLine + "\n\nERRORS:\n" + damage + "\n",
			"as an error label":   openAsLine + "\nERROR: " + damage + "\n",
			"with Is not archive": "\nERRORS:\nIs not archive\n" + openAsLine + "\n\nERRORS:\n" + damage + "\n",
		} {
			t.Run(damage+"/"+name, func(t *testing.T) { requireDamage(t, handle(t, stderr, archive)) })
		}
	}
	t.Run("CRC Failed as an error label", func(t *testing.T) {
		requireDamage(t, handle(t, openAsLine+"\nERROR: CRC Failed : m.txt\n", archive))
	})
}

// An error line that no list knows says that the run failed for a reason that is
// not the archive's: neither a file nobody can open nor a damaged archive.
func TestHandleSevenZipError_theOpenAsTypeLineWithAnUnknownErrorIsNeitherUnsupportedNorDamage(t *testing.T) {
	for _, other := range []string{"ERROR: errno=5 : Input/output error : x\n", "ERROR: Something never seen : x\n"} {
		for name, stderr := range map[string]string{
			"refusal then unknown":       openAsLine + "\n" + other,
			"unknown then refusal":       other + openAsLine + "\n",
			"Is not archive and unknown": "Is not archive\n" + other,
			"unknown, Is not archive":    other + "Is not archive\n",
			"refusal, damage, unknown":   openAsLine + "\nERRORS:\nHeaders Error\n" + other,
		} {
			t.Run(strings.TrimSpace(other)+"/"+name, func(t *testing.T) { requireRaw(t, handle(t, stderr, "/work/a.vmdk")) })
		}
	}
}

func TestHandleSevenZipError_thePathEchoesOfAVolume(t *testing.T) {
	const volume = "/work/x.7z.001"
	damage := "\n" + openAsLine + "\n\nERRORS:\nUnexpected end of archive\n"
	tests := []struct {
		name   string
		path   string
		stderr string
		damage bool
	}{
		{"list form, volume-set name", volume, "ERROR: " + volume + " : x.7z" + damage, true},
		{"test form, volume-set name", volume, "ERROR: " + volume + "\nx.7z" + damage, true},
		{"test form, the path", volume, "ERROR: " + volume + "\n" + volume + damage, true},
		{"list form, a name that is not ours", volume, "ERROR: " + volume + " : other.7z" + damage, false},
		{"test form, a line that is not an echo", volume, "ERROR: " + volume + "\nother.7z" + damage, false},
		{"a path without a numeric extension adds no echo", "/work/x.7z", "ERROR: /work/x.7z : x" + damage, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.damage {
				requireDamage(t, handle(t, tt.stderr, tt.path))
				return
			}
			requireRaw(t, handle(t, tt.stderr, tt.path))
		})
	}
}
