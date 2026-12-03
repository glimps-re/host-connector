package quarantine

import (
	"encoding/binary"
	"fmt"
)

// maxNameBytes bounds a name in UTF-16 bytes: the length field of an NT name is
// 16 bits.
const maxNameBytes = 0xfffe

// linkRenameInfo encodes FILE_RENAME_INFORMATION / FILE_LINK_INFORMATION for a
// system whose pointers are ptr bytes: a ULONG (ReplaceIfExists, a BOOLEAN
// followed by padding), the handle of the directory the new name is relative
// to (so no path is resolved), the length in bytes and the UTF-16 name. The
// handle and the length are aligned on ptr. The buffer is never smaller than
// the C struct (FileName[1] included, rounded to ptr), as the system checks.
// Built on every system so that the layout is tested on Linux.
func linkRenameInfo(replace bool, dir uint64, name []uint16, ptr int) (info []byte, size uint32, err error) {
	var p uint32
	switch ptr {
	case 4:
		p = 4
	case 8:
		p = 8
	default:
		return nil, 0, fmt.Errorf("%w: pointers of %d bytes", ErrBadTarget, ptr)
	}
	units := len(name)
	if units == 0 {
		return nil, 0, fmt.Errorf("%w: empty name", ErrBadTarget)
	}
	if units > maxNameBytes/2 {
		return nil, 0, fmt.Errorf("%w: name of %d UTF-16 units", ErrBadTarget, units)
	}
	// Bounded by the check above: at most maxNameBytes.
	nameLen := uint32(units) * 2
	rootOff, lenOff := p, 2*p
	nameOff := lenOff + 4
	structSize := (nameOff + 2 + p - 1) / p * p
	size = max(nameOff+nameLen, structSize)
	info = make([]byte, size)
	if replace {
		info[0] = 1
	}
	var handle [8]byte
	binary.LittleEndian.PutUint64(handle[:], dir)
	copy(info[rootOff:lenOff], handle[:p])
	binary.LittleEndian.PutUint32(info[lenOff:], nameLen)
	for i, c := range name {
		binary.LittleEndian.PutUint16(info[int(nameOff)+2*i:], c)
	}
	return info, size, nil
}
