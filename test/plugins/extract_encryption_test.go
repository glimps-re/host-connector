//go:build linux && (e2e || e2e_plugins)

package plugins

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/glimps-re/host-connector/pkg/datamodel"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

// An over-limit document with one encrypted member follows the encrypted
// policy: under error it stays in INPUT, while the same document without the
// encrypted member is delivered in the same run; under pass it is delivered,
// marked encrypted. The encrypted verdict is what holds the document, not its
// size. An AES member whose encryption flag is cleared in both headers does not
// slip the document through: the method says it is encrypted.
func TestE2E_anOverLimitDocumentWithAnEncryptedMemberFollowsTheEncryptedPolicy(t *testing.T) {
	t.Parallel()
	type test struct {
		name   string
		policy string
		files  []harness.File
		want   map[string]harness.Outcome
	}
	kinds := []string{"docx", "jar", "apk"}
	tests := make([]test, 0, len(kinds)+2)
	for _, kind := range kinds {
		tests = append(tests, test{
			name:   kind,
			policy: "error",
			files: []harness.File{
				{Path: "secret." + kind, Content: bigDocument(t, kind, "secret "+kind, overLimitEntries, true)},
				{Path: "control." + kind, Content: bigDocument(t, kind, "control "+kind, overLimitEntries, false)},
			},
			want: map[string]harness.Outcome{
				"secret." + kind:  {In: harness.Input, Error: errEncryptedText, NotAnalyzedMembers: harness.NoMembers()},
				"control." + kind: {In: harness.Output, NotAnalyzedMembers: &harness.MemberList{Reason: datamodel.NotAnalyzedExtractLimit}},
			},
		})
	}
	tests = append(tests,
		test{
			name:   "docx",
			policy: "pass",
			files: []harness.File{
				{Path: "secret.docx", Content: bigDocument(t, "docx", "pass secret", overLimitEntries, true)},
			},
			want: map[string]harness.Outcome{
				"secret.docx": {In: harness.Output, NotAnalyzed: datamodel.NotAnalyzedEncrypted},
			},
		},
		test{
			name:   "an AES member with its flag cleared",
			policy: "error",
			files: []harness.File{
				{Path: "aes.docx", Content: bigDocumentWith(t, "docx", "aes secret", overLimitEntries, build7z(t, []string{"-tzip", "-pnobodyknows", "-mem=AES256"}, map[string]string{"secret.bin": strings.Repeat("an AES encrypted member ", 40)}), true)},
			},
			want: map[string]harness.Outcome{
				"aes.docx": {In: harness.Input, Error: errEncryptedText, NotAnalyzedMembers: harness.NoMembers()},
			},
		},
	)
	for _, tt := range tests {
		t.Run(tt.name+"/"+tt.policy, func(t *testing.T) {
			harness.Run(t, harness.Scenario{
				Plugins: map[string]map[string]any{"extract": nil},
				Config:  map[string]any{"unanalyzable_policy": map[string]any{"encrypted": tt.policy}},
				Files:   tt.files,
				Want:    tt.want,
			})
		})
	}
}

func seenMembers(unique string) (files []harness.File) {
	for n, content := range nestedMembers(unique) {
		files = append(files, harness.File{Path: paddingName(n), Content: content})
	}
	return files
}

// The budget a document gets is what its parent left. An outer zip
// of 9,999 plain files holding a document with an encrypted member leaves the
// document no budget, and the outer archive follows the encrypted policy: under
// error it is held in INPUT, never delivered, while the same outer archive with
// a plain document is delivered with the members of the document listed as not
// analyzed; under pass it is delivered, marked encrypted.
func TestE2E_aDocumentInAFullArchiveFollowsTheEncryptedPolicy(t *testing.T) {
	t.Parallel()
	plain := outerWithDocument(t, "delivered", bigDocument(t, "docx", "delivered inner", 5, false))
	tests := []struct {
		name   string
		policy string
		files  []harness.File
		want   map[string]harness.Outcome
		// reportedOnce is a content that must have exactly one report entry.
		reportedOnce []byte
	}{
		{
			name:   "an encrypted and a plain document in an outer zip of 9,999 files",
			policy: "error",
			files: []harness.File{
				{Path: "secret.zip", Content: outerWithDocument(t, "held", bigDocument(t, "docx", "held inner", 4, true))},
				{Path: "plain.zip", Content: plain, Members: seenMembers("delivered")},
			},
			want: map[string]harness.Outcome{
				"secret.zip": {In: harness.Input, Error: errEncryptedText, NotAnalyzedMembers: harness.NoMembers()},
				"plain.zip":  {In: harness.Output, NotAnalyzedMembers: &harness.MemberList{Reason: datamodel.NotAnalyzedExtractLimit, Includes: "word/document.xml"}},
			},
			reportedOnce: plain,
		},
		{
			name:   "an encrypted document in an outer zip of 9,999 files",
			policy: "pass",
			files: []harness.File{
				{Path: "secret.zip", Content: outerWithDocument(t, "pass nested", bigDocument(t, "docx", "pass nested inner", 4, true)), Members: seenMembers("pass nested")},
			},
			want: map[string]harness.Outcome{
				"secret.zip": {In: harness.Output, NotAnalyzedMembers: &harness.MemberList{Reason: datamodel.NotAnalyzedEncrypted}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name+"/"+tt.policy, func(t *testing.T) {
			in := harness.Run(t, harness.Scenario{
				Plugins: map[string]map[string]any{"extract": nil},
				Config:  map[string]any{"unanalyzable_policy": map[string]any{"encrypted": tt.policy}},
				Files:   tt.files,
				Want:    tt.want,
			})
			if tt.reportedOnce == nil {
				return
			}
			if n := len(in.ReportsOf(t, tt.reportedOnce)); n != 1 {
				t.Errorf("%d report entries for the delivered outer archive, want 1", n)
			}
		})
	}
}

// errEncryptedText is the error a file held for its encryption is reported with.
const errEncryptedText = "file is encrypted and cannot be analyzed"

// An encrypted archive follows the encrypted policy, at the top level and
// nested in a plain zip: error keeps it in INPUT, pass delivers it marked
// encrypted, mitigate quarantines it as encrypted. The fixtures are under
// extract_min_size: a small archive goes through the extraction too. Mirrors
// TestPipeline_realEncryptedArchivesFollowTheEncryptedPolicy,
// TestExtract_realPluginReportsEncryptedArchives and
// TestPipeline_realEncryptedArchiveNestedInAPlainZip.
func TestE2E_anEncryptedArchiveFollowsTheEncryptedPolicy(t *testing.T) {
	t.Parallel()
	zipCrypto := harness.File{Path: "enc_zipcrypto.zip", Content: fixtureOf(t, "enc_zipcrypto.zip")}
	aes := harness.File{Path: "enc_aes.zip", Content: fixtureOf(t, "enc_aes.zip")}
	sevenZ := harness.File{Path: "enc_headers.7z", Content: fixtureOf(t, "enc_headers.7z")}
	sevenZContent := harness.File{Path: "enc_content.7z", Content: fixtureOf(t, "enc_content.7z")}
	mixed := harness.File{Path: "mixed.zip", Content: fixtureOf(t, "mixed.zip")}
	nested := archive(t, "n.zip", zipOf,
		harness.File{Path: "p.txt", Content: []byte(strings.Repeat("a plain member beside an encrypted archive ", 20))},
		harness.File{Path: "inner.zip", Content: fixtureOf(t, "enc_zipcrypto.zip")},
	)
	for _, tt := range []struct {
		file   harness.File
		policy string
		want   harness.Outcome
	}{
		{file: zipCrypto, policy: "error", want: harness.Outcome{In: harness.Input, Error: errEncryptedText}},
		{file: zipCrypto, policy: "pass", want: harness.Outcome{In: harness.Output, NotAnalyzed: datamodel.NotAnalyzedEncrypted}},
		{file: zipCrypto, policy: "mitigate", want: harness.Outcome{In: harness.Quarantine, Malware: datamodel.Encrypted}},
		{file: aes, policy: "error", want: harness.Outcome{In: harness.Input, Error: errEncryptedText}},
		{file: aes, policy: "pass", want: harness.Outcome{In: harness.Output, NotAnalyzed: datamodel.NotAnalyzedEncrypted}},
		{file: aes, policy: "mitigate", want: harness.Outcome{In: harness.Quarantine, Malware: datamodel.Encrypted}},
		{file: sevenZ, policy: "error", want: harness.Outcome{In: harness.Input, Error: errEncryptedText}},
		{file: sevenZ, policy: "pass", want: harness.Outcome{In: harness.Output, NotAnalyzed: datamodel.NotAnalyzedEncrypted}},
		{file: sevenZ, policy: "mitigate", want: harness.Outcome{In: harness.Quarantine, Malware: datamodel.Encrypted}},
		{file: sevenZContent, policy: "error", want: harness.Outcome{In: harness.Input, Error: errEncryptedText}},
		{file: sevenZContent, policy: "pass", want: harness.Outcome{In: harness.Output, NotAnalyzed: datamodel.NotAnalyzedEncrypted}},
		{file: sevenZContent, policy: "mitigate", want: harness.Outcome{In: harness.Quarantine, Malware: datamodel.Encrypted}},
		{file: mixed, policy: "error", want: harness.Outcome{In: harness.Input, Error: errEncryptedText}},
		{file: mixed, policy: "pass", want: harness.Outcome{In: harness.Output, NotAnalyzed: datamodel.NotAnalyzedEncrypted}},
		{file: mixed, policy: "mitigate", want: harness.Outcome{In: harness.Quarantine, Malware: datamodel.Encrypted}},
		{file: nested, policy: "error", want: harness.Outcome{In: harness.Input, Error: "1 extracted file(s) in error, first: inner.zip: " + errEncryptedText}},
		{file: nested, policy: "pass", want: harness.Outcome{In: harness.Output, NotAnalyzedMembers: &harness.MemberList{Reason: datamodel.NotAnalyzedEncrypted, Count: 1, Includes: "inner.zip"}}},
		{file: nested, policy: "mitigate", want: harness.Outcome{In: harness.Quarantine, Malware: datamodel.Encrypted, MaliciousMembers: map[string]datamodel.MalwareReason{"inner.zip": datamodel.Encrypted}}},
	} {
		t.Run(tt.file.Path+"/"+tt.policy, func(t *testing.T) {
			harness.Run(t, harness.Scenario{
				Plugins: map[string]map[string]any{"extract": nil},
				Config:  map[string]any{"unanalyzable_policy": map[string]any{"encrypted": tt.policy}},
				Files:   []harness.File{tt.file},
				Want:    map[string]harness.Outcome{tt.file.Path: tt.want},
			})
		})
	}
}

// Under extract_error as_file, an archive in which damage may hide an
// encryption follows the encrypted policy: with encrypted pass it is delivered
// marked encrypted, never as a plain file marked extract-error. Mirrors
// TestPipeline_asFileFollowsTheEncryptedPolicyWhenEncryptionIsPossible and
// TestTruncatedZipIsNeverAPlainFile.
func TestE2E_extractErrorAsFileWithEncryptedPass(t *testing.T) {
	t.Parallel()
	plain := zipOf(t, map[string]string{"a.txt": strings.Repeat("a plain member ", 100)})
	aes := fixtureOf(t, "enc_aes.zip")
	type test struct {
		name    string
		path    string
		content []byte
	}
	fixed := []test{
		{name: "an AES zip cut at 50%", path: "a.zip", content: aes[:len(aes)*50/100]},
		{name: "a plain zip followed by an AES zip", path: "a.zip", content: append(append([]byte(nil), plain...), aes...)},
		{name: "a member with a path component over 255 bytes", path: "a.zip", content: zipOf(t, map[string]string{"d/" + strings.Repeat("a", 300) + "/x.txt": "member"})},
	}
	encrypted := []string{
		"cut66-enc_zipcrypto.zip", "cut50-enc_content.7z", "homonym_mixed.7z", "zc_collision.zip", "aes_one_corrupt.zip",
		"bit0.zip", "damaged.zip", "cut50-enc_headers.7z", "cut90-enc_headers.7z", "cut25-enc_content.7z", "cut90-enc_content.7z",
		"plain_then_enc7.zip", "plain_then_zc.zip", "longname.zip", "deep.zip",
		"folderdata.zip", "slashfolder.zip", "folderdata.tar", "plain7_then_enc7.7z",
	}
	tests := make([]test, 0, len(fixed)+len(encrypted))
	tests = append(tests, fixed...)
	damaged := map[string]damagedArchive{}
	for _, f := range damagedArchives(t) {
		damaged[f.path] = f
	}
	for _, path := range encrypted {
		f, ok := damaged[path]
		if !ok {
			t.Fatalf("%s is not among the damaged archives", path)
		}
		tests = append(tests, test{name: f.about, path: f.path, content: f.content})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			harness.Run(t, harness.Scenario{
				Plugins: map[string]map[string]any{"extract": nil},
				Config:  map[string]any{"unanalyzable_policy": map[string]any{"extract_error": "as_file", "encrypted": "pass"}},
				Files:   []harness.File{{Path: tt.path, Content: tt.content}},
				Want: map[string]harness.Outcome{
					tt.path: {In: harness.Output, NotAnalyzed: datamodel.NotAnalyzedEncrypted},
				},
			})
		})
	}
}

// localFlagsOf returns the general purpose flags of the local header of the
// entry with the name, found by its signature.
func localFlagsOf(t *testing.T, doc []byte, name string) uint16 {
	t.Helper()
	sig := []byte("PK\x03\x04")
	for off := 0; off+30 <= len(doc); off++ {
		if !bytes.HasPrefix(doc[off:], sig) {
			continue
		}
		nameLen := int(binary.LittleEndian.Uint16(doc[off+26:]))
		if off+30+nameLen <= len(doc) && string(doc[off+30:off+30+nameLen]) == name {
			return binary.LittleEndian.Uint16(doc[off+6:])
		}
	}
	t.Fatalf("no local header named %q", name)
	return 0
}

// The document the AES test builds really has what it claims: an AES member
// (method 99) whose encryption flag is clear in the local and the central header.
func TestAESDocumentHasNoEncryptionFlag(t *testing.T) {
	aes := build7z(t, []string{"-tzip", "-pnobodyknows", "-mem=AES256"}, map[string]string{"secret.bin": strings.Repeat("an AES encrypted member ", 40)})
	doc := bigDocumentWith(t, "docx", "aes", 10, aes, true)
	zr, err := zip.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 10 {
		t.Fatalf("%d entries, want 10", len(zr.File))
	}
	f := zr.File[len(zr.File)-1]
	if f.Name != "secret.bin" || f.Method != 99 {
		t.Errorf("last entry = %q method %d, want secret.bin method 99 (AES)", f.Name, f.Method)
	}
	if f.Flags&1 != 0 {
		t.Error("the central header still says encrypted")
	}
	if got := localFlagsOf(t, doc, "secret.bin"); got&1 != 0 {
		t.Errorf("the local header still says encrypted (flags %#x)", got)
	}
	plain := bigDocumentWith(t, "docx", "aes", 10, aes, false)
	if got := localFlagsOf(t, plain, "secret.bin"); got&1 == 0 {
		t.Errorf("without clearing, the local header says not encrypted (flags %#x)", got)
	}
}
