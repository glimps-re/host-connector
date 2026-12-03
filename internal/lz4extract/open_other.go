//go:build !unix

package lz4extract

import (
	"os"
	"path/filepath"
)

// openFile opens path for reading.
func openFile(path string) (*os.File, error) {
	return os.Open(filepath.Clean(path))
}
