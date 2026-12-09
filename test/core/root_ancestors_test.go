//go:build linux && (e2e || e2e_core)

package core

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/glimps-re/host-connector/internal/pathutil"
	"github.com/glimps-re/host-connector/internal/pathutil/trustedtest"
	"github.com/glimps-re/host-connector/test/internal/fakes/gmalware"
	"github.com/glimps-re/host-connector/test/internal/harness"
)

// openToAll is the mode of the grandparent of the refused root. A constant:
// gosec flags a literal mode above 0600.
const openToAll os.FileMode = 0o777

// rootUnderOpenGrandparent returns <base>/open/share/in, open being 0777, and
// the refusal the connector must log for it.
func rootUnderOpenGrandparent(t *testing.T) (root, refusal string) {
	t.Helper()
	open := filepath.Join(trustedtest.Base(t, pathutil.CheckRootAncestors), "open")
	root = filepath.Join(open, "share", "in")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, openToAll); err != nil { //nolint:gosec // G302: the loose mode is the case under test
		t.Fatal(err)
	}
	return root, "chmod go-w " + open
}

func TestE2E_aRootUnderAGrandparentOpenToAllIsRefusedAtStart(t *testing.T) {
	t.Parallel()
	root, refusal := rootUnderOpenGrandparent(t)
	in := harness.Start(t, gmalware.New(t), harness.Options{Config: map[string]any{"paths": []string{root}}})
	if _, err := in.Wait(t, 20*time.Second); err == nil {
		t.Fatal("the connector started, want it refused")
	}
	for _, want := range []string{pathutil.ErrUnsafeAncestor.Error(), refusal} {
		if !in.LogHas(want) {
			t.Fatalf("the log does not give %q:\n%s", want, in.Stderr.String())
		}
	}
}

func TestE2E_aRootUnderAGrandparentOpenToAllIsRefusedByTheConsoleUpdate(t *testing.T) {
	root, refusal := rootUnderOpenGrandparent(t)
	harness.Run(t, harness.Scenario{
		Agent: true,
		Files: []harness.File{{Path: "before.txt", Content: []byte("before the refused watched path")}},
		Steps: []harness.Step{
			harness.Await("before.txt", harness.Outcome{In: harness.Output}),
			harness.UpdateConfig(map[string]any{"paths": []string{root}}, refusal),
			harness.AwaitConsoleError("host-config-rejected"),
			harness.AddFileToInput(harness.File{Path: "after.txt", Content: []byte("after the refused watched path")}),
		},
		Want: map[string]harness.Outcome{
			"before.txt": {In: harness.Output},
			"after.txt":  {In: harness.Output},
		},
		WantConsoleErrors: []string{"host-config-rejected"},
	})
}
