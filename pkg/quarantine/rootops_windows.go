//go:build windows

package quarantine

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"strconv"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// File information classes of NtSetInformationFile (wdm.h): x/sys/windows has
// FileLinkInformation as 72, which is FileLinkInformationEx.
const (
	fileRenameInformation = 10
	fileLinkInformation   = 11
)

// setNameAt gives the entry oldname of from the name newname of to, as a hard
// link or by a rename (class), through handles: a junction or link on either
// side is neither followed nor replaced by a path.
func setNameAt(from *os.Root, oldname string, to *os.Root, newname string, class uint32, replace bool) error {
	fromDir, err := from.Open(".")
	if err != nil {
		return err
	}
	defer closeQuietly(fromDir, "directory")
	toDir := fromDir
	if to != from {
		if toDir, err = to.Open("."); err != nil {
			return err
		}
		defer closeQuietly(toDir, "directory")
	}
	h, err := ntOpenEntry(windows.Handle(fromDir.Fd()), oldname)
	if err != nil {
		return &os.LinkError{Op: "open", Old: oldname, New: newname, Err: err}
	}
	defer func() {
		if e := windows.CloseHandle(h); e != nil {
			logger.Error("cannot close a file handle", slog.String("error", e.Error()))
		}
	}()
	info, size, err := linkRenameInfo(replace, uint64(toDir.Fd()), utf16.Encode([]rune(newname)), strconv.IntSize/8)
	if err != nil {
		return err
	}
	var iosb windows.IO_STATUS_BLOCK
	if err := windows.NtSetInformationFile(h, &iosb, &info[0], size, class); err != nil {
		return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: ntError(err)}
	}
	return nil
}

// ntOpenEntry opens the entry name of dir itself, a reparse point included,
// with the access a rename or a link needs.
func ntOpenEntry(dir windows.Handle, name string) (windows.Handle, error) {
	objName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: dir, ObjectName: objName, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var (
		h    windows.Handle
		iosb windows.IO_STATUS_BLOCK
	)
	err = windows.NtCreateFile(&h, windows.DELETE|windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE, &oa, &iosb, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_NON_DIRECTORY_FILE, 0, 0)
	if err != nil {
		return 0, ntError(err)
	}
	return h, nil
}

// ntError turns an NTSTATUS into the Win32 error the rest of the package knows.
func ntError(err error) error {
	if st, ok := errors.AsType[windows.NTStatus](err); ok {
		if st == windows.STATUS_OBJECT_NAME_COLLISION {
			return fs.ErrExist
		}
		return st.Errno()
	}
	return err
}

func rootLinkOS(from *os.Root, oldname string, to *os.Root, newname string) error {
	return setNameAt(from, oldname, to, newname, fileLinkInformation, false)
}

func rootRenameOS(from *os.Root, oldname string, to *os.Root, newname string) error {
	return setNameAt(from, oldname, to, newname, fileRenameInformation, true)
}

// renameAtNoReplaceOS renames without replacing: the system refuses an existing
// name.
func renameAtNoReplaceOS(from *os.Root, oldname string, to *os.Root, newname string) (handled bool, err error) {
	return true, setNameAt(from, oldname, to, newname, fileRenameInformation, false)
}

// syncRoot does nothing: Windows has no way to flush a directory.
func syncRoot(*os.Root) error { return nil }
