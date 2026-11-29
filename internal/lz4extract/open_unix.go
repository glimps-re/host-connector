//go:build unix

package lz4extract

import (
	"os"
	"path/filepath"
	"syscall"
)

// openFile opens path for reading. O_NONBLOCK: a FIFO put in place of the file
// must not hang the open; Extract then refuses it as not a regular file.
func openFile(path string) (*os.File, error) {
	return os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
