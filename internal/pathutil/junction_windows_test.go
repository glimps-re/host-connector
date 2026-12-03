//go:build windows

package pathutil

import (
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// junctionHeaderLen is the fixed part of a REPARSE_DATA_BUFFER for a mount
// point: tag, data length, reserved, then the four offsets and lengths.
const junctionHeaderLen = 16

// mkJunction makes link a junction to the folder target, through
// FSCTL_SET_REPARSE_POINT: no administrator right needed, unlike a symlink.
func mkJunction(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Mkdir(link, 0o700); err != nil {
		t.Fatal(err)
	}
	sub := utf16.Encode([]rune(`\??\` + target))
	printName := utf16.Encode([]rune(target))
	names := make([]uint16, 0, len(sub)+len(printName)+2)
	names = append(append(append(append(names, sub...), 0), printName...), 0)
	buf := make([]byte, junctionHeaderLen+2*len(names))
	binary.LittleEndian.PutUint32(buf[0:], windows.IO_REPARSE_TAG_MOUNT_POINT)
	binary.LittleEndian.PutUint16(buf[4:], toUint16(t, len(buf)-8))
	binary.LittleEndian.PutUint16(buf[8:], 0)
	binary.LittleEndian.PutUint16(buf[10:], toUint16(t, 2*len(sub)))
	binary.LittleEndian.PutUint16(buf[12:], toUint16(t, 2*len(sub)+2))
	binary.LittleEndian.PutUint16(buf[14:], toUint16(t, 2*len(printName)))
	for i, c := range names {
		binary.LittleEndian.PutUint16(buf[junctionHeaderLen+2*i:], c)
	}
	p, err := windows.UTF16PtrFromString(link)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := windows.CloseHandle(h); err != nil {
			t.Error(err)
		}
	}()
	var n uint32
	if err := windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &buf[0], uint32(toUint16(t, len(buf))), nil, 0, &n, nil); err != nil {
		if errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Skipf("cannot make a junction: %v", err)
		}
		t.Fatalf("FSCTL_SET_REPARSE_POINT: %v", err)
	}
}

func toUint16(t *testing.T, n int) uint16 {
	t.Helper()
	if n >= 0 && n <= math.MaxUint16 {
		return uint16(n)
	}
	t.Fatalf("junction target too long: %d bytes", n)
	return 0
}

func TestCheckRootAncestors_junctionOnThePath(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "data")
	if err := os.MkdirAll(filepath.Join(data, "sub", "in"), 0o700); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(base, "j")
	mkJunction(t, data, junction)
	if fi, err := os.Lstat(junction); err != nil || !IsLinkLike(fi.Mode()) {
		t.Fatalf("Lstat(junction) = %v, %v: want a link-like entry", fi, err)
	}
	tests := []struct {
		name string
		path string
		ok   bool
	}{
		{"real path", filepath.Join(data, "sub", "in"), true},
		{"junction as the parent", filepath.Join(junction, "in"), false},
		{"junction above the parent", filepath.Join(junction, "sub", "in"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckRootAncestors(tt.path)
			if tt.ok {
				if err != nil {
					t.Fatalf("CheckRootAncestors(%q) = %v, want it accepted", tt.path, err)
				}
				return
			}
			if !errors.Is(err, ErrUnsafeAncestor) || !errors.Is(err, ErrSymlinkInPath) {
				t.Fatalf("CheckRootAncestors(%q) = %v, want ErrUnsafeAncestor and ErrSymlinkInPath", tt.path, err)
			}
		})
	}
}
