//go:build linux

package main

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func firstVolume(t *testing.T, plugin *SevenZipExtractPlugin, format string) []byte {
	t.Helper()
	dir := t.TempDir()
	data := randomFile(t, "data.bin", 40*1024)
	archive := filepath.Join(dir, "split."+format)
	if out, err := runCmd(t.Context(), plugin.sze.sevenZipPath, "a", "-t"+format, "-v8k", archive, data); err != nil {
		t.Fatalf("cannot build the archive: %v %s", err, out)
	}
	return mustReadFile(t, archive+".001")
}

func cutEncryptedHeaders7z(t *testing.T, plugin *SevenZipExtractPlugin) []byte {
	t.Helper()
	raw := mustReadFile(t, headerEncrypted7z(t, plugin, map[string]string{"a.txt": "plain"}))
	return raw[:len(raw)-10]
}

func cutZip(t *testing.T, plugin *SevenZipExtractPlugin) []byte {
	t.Helper()
	data := randomFile(t, "data.bin", 40*1024)
	full := filepath.Join(t.TempDir(), "full.zip")
	if out, err := runCmd(t.Context(), plugin.sze.sevenZipPath, "a", "-tzip", full, data); err != nil {
		t.Fatalf("cannot build the archive: %v %s", err, out)
	}
	raw := mustReadFile(t, full)
	return raw[:len(raw)-10]
}

// eachNameAndMode writes raw under each name and runs the check once per mode of the
// plugin, with the extraction of the file.
func eachNameAndMode(t *testing.T, raw []byte, names []string, check func(t *testing.T, path, mode string, ex plugins.Extraction, err error)) {
	t.Helper()
	plugin := realPlugin(t)
	for _, name := range names {
		for mode, limits := range realModes() {
			t.Run(name+"/"+mode, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), name)
				rewriteFile(t, path, raw)
				ex, err := plugin.ExtractFile(path, t.TempDir(), limits)
				check(t, path, mode, ex, err)
			})
		}
	}
}

// requireDamagedUnlessNames: the names only mode may answer nothing, as it does when
// it cannot list; it must never call the file unsupported.
func requireDamagedUnlessNames(t *testing.T, path, mode string, ex plugins.Extraction, err error) {
	t.Helper()
	requireNotUnsupported(t, ex, err)
	if mode != "names" {
		requireDamaged(t, ex, err, path)
	}
}

// A recognised but unopenable archive cannot be hidden by a name: 7z says no
// more than "Cannot open the file as archive" for a name it does not know, and
// the signature at the head of the file is what tells the archive is there.
func TestRealSevenZip_aRecognisedButUnopenableArchiveKeepsItsVerdictWhateverItsName(t *testing.T) {
	plugin := realPlugin(t)
	samples := map[string][]byte{
		"7z split volume 1":       firstVolume(t, plugin, "7z"),
		"7z cut, headers crypted": cutEncryptedHeaders7z(t, plugin),
	}
	for sample, raw := range samples {
		t.Run(sample, func(t *testing.T) {
			eachNameAndMode(t, raw, []string{"split.7z.001", "vol.bin", "vol", "vol.7z", "vol.txt"}, requireDamagedUnlessNames)
		})
	}
}

// What 7z opens as a zip is listed whatever the name: damage stays damage.
func TestRealSevenZip_aZipCutOrSplitKeepsItsVerdictWhateverItsName(t *testing.T) {
	plugin := realPlugin(t)
	samples := map[string][]byte{
		"zip split volume 1": firstVolume(t, plugin, "zip"),
		"zip cut":            cutZip(t, plugin),
	}
	for sample, raw := range samples {
		t.Run(sample, func(t *testing.T) {
			eachNameAndMode(t, raw, []string{"vol.bin", "vol"}, requireDamagedUnlessNames)
		})
	}
}

// Random bytes behind a signature are not that archive: nothing opens, it stays a
// file nobody can read.
func TestRealSevenZip_randomBytesBehindASignatureAreStillUnsupported(t *testing.T) {
	signatures := map[string][]byte{
		"7z":         {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C},
		"rar4":       []byte("Rar!\x1a\x07\x00"),
		"rar5":       []byte("Rar!\x1a\x07\x01\x00"),
		"zip":        []byte("PK\x03\x04"),
		"zip volume": []byte("PK\x07\x08"),
	}
	plugin := realPlugin(t)
	for sig, head := range signatures {
		body := make([]byte, 20*1024)
		if _, err := rand.Read(body); err != nil {
			t.Fatal(err)
		}
		raw := append(append([]byte{}, head...), body...)
		for _, name := range []string{"x.bin", "x", "x.7z"} {
			for mode, limits := range realModes() {
				t.Run(sig+"/"+name+"/"+mode, func(t *testing.T) {
					path := filepath.Join(t.TempDir(), name)
					rewriteFile(t, path, raw)
					ex, err := plugin.ExtractFile(path, t.TempDir(), limits)
					if errors.Is(err, plugins.ErrArchiveAnomaly) || errors.Is(err, plugins.ErrEncryptionPossible) {
						t.Fatalf("ExtractFile() = %+v, error %v, must not be an anomaly", ex, err)
					}
					if mode == "names" {
						return
					}
					if !errors.Is(err, plugins.ErrUnsupportedFormat) {
						t.Fatalf("ExtractFile() = %+v, error %v, want ErrUnsupportedFormat", ex, err)
					}
				})
			}
		}
	}
}
