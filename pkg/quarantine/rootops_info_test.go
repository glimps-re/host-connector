package quarantine

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestLinkRenameInfo_layout(t *testing.T) {
	tests := []struct {
		ptr, nameOff, minSize int
	}{
		{ptr: 8, nameOff: 20, minSize: 24},
		{ptr: 4, nameOff: 12, minSize: 16},
	}
	for _, tt := range tests {
		info, size, err := linkRenameInfo(true, 0x1122334455667788, []uint16{'a'}, tt.ptr)
		if err != nil {
			t.Fatal(err)
		}
		if int(size) != len(info) || len(info) != tt.minSize {
			t.Errorf("ptr %d: size %d (buffer %d), want the size of the C struct %d", tt.ptr, size, len(info), tt.minSize)
		}
		if info[0] != 1 {
			t.Errorf("ptr %d: ReplaceIfExists not set", tt.ptr)
		}
		var want [8]byte
		binary.LittleEndian.PutUint64(want[:], 0x1122334455667788)
		if got := info[tt.ptr : 2*tt.ptr]; string(got) != string(want[:tt.ptr]) {
			t.Errorf("ptr %d: handle bytes %x", tt.ptr, got)
		}
		if got := binary.LittleEndian.Uint32(info[2*tt.ptr:]); got != 2 {
			t.Errorf("ptr %d: name length %d, want 2", tt.ptr, got)
		}
		if got := binary.LittleEndian.Uint16(info[tt.nameOff:]); got != 'a' {
			t.Errorf("ptr %d: name %x", tt.ptr, got)
		}
	}
	long := make([]uint16, 40)
	if info, size, err := linkRenameInfo(false, 1, long, 8); err != nil || int(size) != 20+2*len(long) || len(info) != int(size) {
		t.Errorf("long name: size %d, error %v", size, err)
	}
}

func TestLinkRenameInfo_refusesEmptyOrTooLongNames(t *testing.T) {
	for _, n := range []int{0, maxNameBytes/2 + 1} {
		if _, _, err := linkRenameInfo(false, 1, make([]uint16, n), 8); !errors.Is(err, ErrBadTarget) {
			t.Errorf("%d units: error = %v, want ErrBadTarget", n, err)
		}
	}
	if _, _, err := linkRenameInfo(false, 1, []uint16{'a'}, 2); !errors.Is(err, ErrBadTarget) {
		t.Errorf("pointer size 2: error = %v", err)
	}
}
