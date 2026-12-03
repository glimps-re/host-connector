package safepath

import (
	"os"
	"path/filepath"

	"github.com/glimps-re/host-connector/internal/pathutil"
)

// Base is a folder the connector writes below while others may change what is
// there (a move destination, a session export): its deepest existing part,
// resolved once with system links only, and the part still to create.
type Base struct {
	anchor, rest string
}

// ResolveBase resolves path (pathutil.ResolveExisting with
// pathutil.TrustedLink). A link that is not a system one is refused.
func ResolveBase(path string) (Base, error) {
	anchor, rest, err := pathutil.ResolveExisting(path, pathutil.TrustedLink)
	if err != nil {
		return Base{}, err
	}
	return Base{anchor: anchor, rest: rest}, nil
}

// Open opens rel below the folder as OpenDir does, from the resolved part:
// nothing below it is followed if it is a link, and the missing folders are
// created with mode when create is true.
func (b Base) Open(rel string, create bool, mode os.FileMode) (*os.Root, error) {
	return OpenDir(b.anchor, filepath.Join(b.rest, rel), create, mode)
}
