//go:build linux

package main

import (
	byteorder "encoding/binary"
	"math"
)

// toInt64 is v, or -1 when v is over math.MaxInt64.
func toInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return -1
	}
	return int64(v)
}

// allZero tells whether every byte of b is zero.
func allZero(b []byte) bool {
	for len(b) >= 8 {
		if byteorder.NativeEndian.Uint64(b) != 0 {
			return false
		}
		b = b[8:]
	}
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
