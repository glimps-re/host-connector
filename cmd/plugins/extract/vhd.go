//go:build linux

package main

import (
	byteorder "encoding/binary"
	"math"
)

const (
	vhdFooterSize = 512
	vhdVersion    = 0x00010000
)

// vhdFixedFooter is the footer of a fixed VHD of diskSize bytes (a multiple of
// 512): "conectix", disk type 2, CHS geometry of the VHD specification, checksum.
func vhdFixedFooter(diskSize uint64) [vhdFooterSize]byte {
	var f [vhdFooterSize]byte
	be := byteorder.BigEndian
	copy(f[0:], "conectix")
	be.PutUint32(f[8:], 2)           // features: reserved bit, always set
	be.PutUint32(f[12:], vhdVersion) // file format version
	be.PutUint64(f[16:], ^uint64(0)) // data offset: none for a fixed disk
	copy(f[28:], "hcon")
	be.PutUint32(f[32:], vhdVersion)
	copy(f[36:], "Wi2k")
	be.PutUint64(f[40:], diskSize)
	be.PutUint64(f[48:], diskSize)
	cylinders, heads, sectors := vhdGeometry(diskSize / vmdkSector)
	be.PutUint16(f[56:], cylinders)
	f[58], f[59] = heads, sectors
	be.PutUint32(f[60:], 2) // disk type: fixed
	var sum uint32
	for _, v := range f {
		sum += uint32(v)
	}
	be.PutUint32(f[64:], ^sum)
	return f
}

// vhdGeometry is the CHS geometry of a disk of totalSectors, as computed by
// the appendix of the VHD specification.
func vhdGeometry(totalSectors uint64) (cylinders uint16, heads, sectorsPerTrack uint8) {
	const maxCHS = 65535 * 16 * 255
	totalSectors = min(totalSectors, maxCHS)
	var spt, h, cth uint64
	if totalSectors >= 65535*16*63 {
		spt, h = 255, 16
		cth = totalSectors / spt
	} else {
		spt = 17
		cth = totalSectors / spt
		h = max((cth+1023)/1024, 4)
		if cth >= h*1024 || h > 16 {
			spt, h = 31, 16
			cth = totalSectors / spt
		}
		if cth >= h*1024 {
			spt, h = 63, 16
			cth = totalSectors / spt
		}
	}
	// The branches above keep cth/h within 65535, h within 16 and spt within 255.
	return uint16(min(cth/h, math.MaxUint16)), uint8(min(h, math.MaxUint8)), uint8(min(spt, math.MaxUint8))
}
