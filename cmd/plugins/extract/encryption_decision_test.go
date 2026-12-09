//go:build linux

package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

// listing is a 7z whose technical listing is the text given.
func listingSevenZip(t *testing.T, listing string) *sevenZipExtract {
	t.Helper()
	dir := t.TempDir()
	text := filepath.Join(dir, "listing.txt")
	if err := os.WriteFile(text, []byte(listing), 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "7z")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ncat "+text+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(script, modeScript); err != nil { //nolint:gosec // G302: the fake 7z must be executable
		t.Fatal(err)
	}
	return &sevenZipExtract{sevenZipPath: script, logger: failingSevenZip(t, "", "-").logger}
}

// The technical listing is read by block: what is before the first separator
// is the archive's, and in a member only the first "Encrypted =" line counts.
func TestEncryptionInfo_readsTheListingByBlock(t *testing.T) {
	member := func(name, enc string) string {
		return "Path = " + name + "\nFolder = -\nEncrypted = " + enc + "\nMethod = Store\n\n"
	}
	header := func(typ, comment string) string {
		return "7-Zip 25.01\n\nListing archive: a\n\n--\nPath = a\nType = " + typ + "\n" + comment + "\n----------\n"
	}
	tests := []struct {
		name      string
		listing   string
		entries   int
		wantEnc   bool
		wantZip   bool
		wantError bool
	}{
		{"a member says encrypted", header("zip", "") + member("a.txt", "+") + member("b.txt", "-"), 2, true, true, false},
		{"no member says it", header("7z", "") + member("a.txt", "-"), 1, false, false, false},
		{"the comment of the archive forges the line", header("zip", "Comment = \n{\nhi\nEncrypted = +\nType = 7z\n}\n") + member("a.txt", "-"), 1, false, true, false},
		{"a second Encrypted line in a block does not count", header("zip", "") + "Path = a.txt\nEncrypted = -\nEncrypted = +\n\n", 1, false, true, false},
		{"a forged separator and Encrypted line in the comment: two separators", header("rar", "Comment = \nx\n----------\nEncrypted = +\n") + member("a.txt", "-"), 0, false, false, true},
		{"a forged separator and a Type line in the comment", header("rar", "Comment = \nx\n----------\nType = rar\n") + member("a.txt", "-"), 0, false, false, true},
		{"an Encrypted line before the first member", header("zip", "") + "Encrypted = +\n" + member("a.txt", "-"), 0, false, false, true},
		{"fewer members than announced", header("zip", "") + member("a.txt", "-"), 3, false, false, true},
		{"no separator", "7-Zip\n\nPath = a\nType = zip\n", 0, false, false, true},
		{"no member at all", header("zip", ""), 0, false, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, err := listingSevenZip(t, tt.listing).encryptionInfo(t.Context(), "a.zip", tt.entries)
			if (err != nil) != tt.wantError {
				t.Fatalf("error = %v, want error %v", err, tt.wantError)
			}
			if err == nil && (info.encrypted != tt.wantEnc || info.zip != tt.wantZip) {
				t.Errorf("info = %+v, want encrypted %v, zip %v", info, tt.wantEnc, tt.wantZip)
			}
		})
	}
}

// Whatever the technical listing is made to say outside of a member, a failure
// that an encryption can explain stays an extraction error unless a member says
// it is encrypted: on the extraction path and on the list path.
func TestDecideEncryption_aForgedListingIsNotEncryption(t *testing.T) {
	listing := "7-Zip\n\n--\nPath = a\nType = rar\nComment = \nx\n----------\nEncrypted = +\n\n----------\nPath = a.txt\nEncrypted = -\n\n"
	sze := listingSevenZip(t, listing)
	archive := filepath.Join(t.TempDir(), "a.rar")
	if err := os.WriteFile(archive, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	hint := &encryptionHintError{members: 1, quoted: "ERROR: Unsupported Method : a.txt"}
	for name, entries := range map[string]int{"extraction path": 1, "list path": 0} {
		t.Run(name, func(t *testing.T) {
			got := sze.decideEncryption(t.Context(), archive, encTrace{hintRuns: 1}, entries, hint)
			if errors.Is(got, ErrInvalidPassword) || !errors.Is(got, errEncryptionHint) {
				t.Errorf("got %v, want an extraction error", got)
			}
		})
	}
}

// A hint run that named fewer members than its batch held extracted the others:
// the password opened the archive.
func TestEncryptionHintError_countsTheMembersItNames(t *testing.T) {
	tests := []struct {
		name, stderr string
		wantMembers  int
	}{
		{
			name:        "two lines of a.txt and one of b.txt",
			stderr:      "ERROR: Data Error in encrypted file. Wrong password? : a.txt\nERROR: CRC Failed in encrypted file. Wrong password? : a.txt\nERROR: Unsupported Method : b.txt\n",
			wantMembers: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := handleSevenZipError(errors.New("exit 2"), tt.stderr, slog.New(slog.DiscardHandler), "a.7z")
			hint, ok := errors.AsType[*encryptionHintError](err)
			if !ok || hint.members != tt.wantMembers {
				t.Errorf("error = %v, want a hint naming %d distinct members", err, tt.wantMembers)
			}
		})
	}
}

// The context ends while the listing is read: its error is what comes back, not
// "the listing is not as expected".
func TestDecideEncryption_theEndOfTheContextIsReturned(t *testing.T) {
	tests := []struct {
		name, listing string
	}{
		{name: "a zip of one plain member", listing: "7-Zip\n\n--\nPath = a\nType = zip\n\n----------\nPath = m\nEncrypted = -\n\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sze := listingSevenZip(t, tt.listing)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			archive := filepath.Join(t.TempDir(), "a.zip")
			if err := os.WriteFile(archive, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			got := sze.decideEncryption(ctx, archive, encTrace{hintRuns: 1}, 1, &encryptionHintError{members: 1})
			if !errors.Is(got, context.Canceled) {
				t.Errorf("got %v, want the end of the context", got)
			}
		})
	}
}

func TestEncTrace_hintOfNoPasswordIsKeptApart(t *testing.T) {
	var trace encTrace
	trace.hint("", true)
	trace.hint("infected", false)
	trace.clean("")
	want := encTrace{hintRuns: 1, probeHints: 1, probeExtracted: true}
	if trace != want {
		t.Errorf("trace = %+v, want %+v", trace, want)
	}
	trace.clean("infected")
	want.extracted = true
	if trace != want {
		t.Errorf("trace = %+v, want %+v", trace, want)
	}
}

// noPassword passes the one-byte check of a ZipCrypto member about once in 256,
// and 7-Zip then fails on its data ("CRC Failed in encrypted file") after the
// plain members of the document were extracted. When a member says it is
// encrypted, that run is a wrong password and the archive is encrypted, as for
// the other draws. A failure under a configured password, which may be the right
// one, stays damage; so does the same run when no member says it is encrypted.
func TestDecideEncryption_aHintOfNoPasswordOnAnEncryptedMember(t *testing.T) {
	member := func(name, enc string) string {
		method := map[string]string{"+": "ZipCrypto Deflate", "-": "Deflate"}[enc]
		return "Path = " + name + "\nFolder = -\nEncrypted = " + enc + "\nMethod = " + method + "\n\n"
	}
	listing := func(secret string) string {
		return "7-Zip 25.01\n\nListing archive: a\n\n--\nPath = a\nType = zip\n\n----------\n" +
			member("[Content_Types].xml", "-") + member("secret.txt", secret)
	}
	_, hint := handleSevenZipError(errors.New("exit 2"), "ERROR: CRC Failed in encrypted file. Wrong password? : secret.txt\n", slog.New(slog.DiscardHandler), "a.docx")
	if !errors.Is(hint, errEncryptionHint) {
		t.Fatalf("7z stderr = %v, want a hint of encryption", hint)
	}
	tests := []struct {
		name, secret  string
		trace         encTrace
		err           error
		wantEncrypted bool
	}{
		{"check only: the hint of noPassword, the member says encrypted", "+", encTrace{probeHints: 1}, hint, true},
		{"extraction: the hint of noPassword, then wrong configured passwords", "+", encTrace{probeHints: 1, probeExtracted: true, wrong: 2}, ErrInvalidPassword, true},
		{"no configured password: noPassword's hint is a method 7-Zip does not know", "+", encTrace{probeHints: 1}, errors.Join(errEncryptionHint, errors.New("ERROR: Unsupported Method : secret.txt")), true},
		{"noPassword extracted a first batch, then a hint on the second", "+", encTrace{probeHints: 1, probeExtracted: true}, hint, true},
		{"the hint of noPassword, no member says encrypted", "-", encTrace{probeHints: 1, probeExtracted: true, wrong: 2}, ErrInvalidPassword, false},
		{"a configured password passed the check then failed: damaged", "+", encTrace{wrong: 1, hintRuns: 1, extracted: true}, hint, false},
		{"hints of noPassword and of a configured password: damaged", "+", encTrace{probeHints: 1, hintRuns: 1}, hint, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sze := listingSevenZip(t, listing(tt.secret))
			archive := filepath.Join(t.TempDir(), "a.docx")
			if err := os.WriteFile(archive, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			got := sze.decideEncryption(t.Context(), archive, tt.trace, 2, tt.err)
			if errors.Is(got, ErrInvalidPassword) != tt.wantEncrypted {
				t.Errorf("got %v, want encrypted %v", got, tt.wantEncrypted)
			}
			if !tt.wantEncrypted && !errors.Is(got, errEncryptionHint) {
				t.Errorf("got %v, want the extraction error", got)
			}
		})
	}
}

// 7z AES and rar check no password: every wrong one, noPassword included, fails
// on the data. A plain member extracted beside a member that says it is
// encrypted, with only noPassword's hint, stays damage outside a zip.
func TestDecideEncryption_aHintOfNoPasswordOutsideAZipStaysDamage(t *testing.T) {
	hint := errors.Join(errEncryptionHint, errors.New("ERROR: Data Error in encrypted file. Wrong password? : secret.txt"))
	for _, typ := range []string{"7z", "rar"} {
		t.Run(typ, func(t *testing.T) {
			listing := "7-Zip 25.01\n\nListing archive: a\n\n--\nPath = a\nType = " + typ + "\n\n----------\n" +
				"Path = plain.txt\nEncrypted = -\nMethod = Copy\n\n" +
				"Path = secret.txt\nEncrypted = +\nMethod = 7zAES:19 Copy\n\n"
			sze := listingSevenZip(t, listing)
			archive := filepath.Join(t.TempDir(), "a."+typ)
			if err := os.WriteFile(archive, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			got := sze.decideEncryption(t.Context(), archive, encTrace{probeHints: 1, probeExtracted: true}, 2, hint)
			if errors.Is(got, ErrInvalidPassword) || !errors.Is(got, errEncryptionHint) {
				t.Errorf("got %v, want the extraction error", got)
			}
		})
	}
}

// The loops feed the trace: the listing of a zip that marks a member encrypted
// fails with a hint under noPassword (it passed the check of ZipCrypto by chance)
// and with "Wrong password" under the configured one. The archive is encrypted.
func TestSevenZipExtractPlugin_aHintOfNoPasswordThenAWrongPasswordIsEncrypted(t *testing.T) {
	script := filepath.Join(t.TempDir(), "7z")
	listing := "printf '%s\\n' '--' 'Path = a' 'Type = zip' '' '----------' 'Path = plain.txt' 'Encrypted = -' '' 'Path = secret.txt' 'Encrypted = +' ''"
	body := "#!/bin/sh\ncase \" $* \" in *\" -slt \"*) " + listing + "; exit 0;; esac\n" +
		"case \"$1\" in -Pinfected) echo 'ERROR: Wrong password : secret.txt' >&2;; *) echo 'ERROR: CRC Failed in encrypted file. Wrong password? : secret.txt' >&2;; esac\nexit 2\n"
	if err := os.WriteFile(script, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(script, modeScript); err != nil { //nolint:gosec // G302: the fake 7z must be executable
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	p := &SevenZipExtractPlugin{sze: &sevenZipExtract{sevenZipPath: script, logger: logger, config: extractorConfig{DefaultPasswords: []string{"infected"}}}, logger: logger, consoleLogger: logger}
	if err := extractFake(t, p); !errors.Is(err, plugins.ErrEncrypted) {
		t.Errorf("error = %v, want plugins.ErrEncrypted", err)
	}
}
