package handler

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/glimps-re/connector-integration/sdk"
)

// A share watched without move holds more files than the table: the files
// already processed stay in INPUT and fill it. A file that appears and a file
// that is rewritten must still be submitted.
func TestMonitor_shareLargerThanTheTableSubmitsNewAndRewrittenFiles(t *testing.T) {
	root := t.TempDir()
	const files = 60
	for i := range files {
		writeTestFile(t, filepath.Join(root, "share", fmt.Sprintf("f%02d.bin", i)))
	}
	om := newOutcomeMonitor(t, Config{
		MaxTrackedBytes: 4000,
		ModDelay:        sdk.Duration(time.Millisecond),
		DisableWatcher:  true,
		Period:          sdk.Duration(10 * time.Millisecond),
		Watched:         []string{root},
	}, final)
	om.Start()
	if err := om.Add(root); err != nil {
		t.Fatal(err)
	}
	rewritten := filepath.Join(root, "share", "f30.bin")
	waitFor(t, "the first analyses", func() bool { return om.count(rewritten) > 0 })
	before := om.count(rewritten)

	fresh := filepath.Join(root, "share", "zzz-new.bin")
	writeTestFile(t, fresh)
	if err := os.WriteFile(rewritten, []byte("a longer content, the file changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the new file", func() bool { return om.count(fresh) > 0 })
	waitFor(t, "the rewritten file", func() bool { return om.count(rewritten) > before })
}
