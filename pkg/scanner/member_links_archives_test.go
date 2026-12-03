//go:build linux

package scanner

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"testing"
)

const (
	cpioRegular = 0o100644
	cpioSymlink = 0o120777
	cpioDir     = 0o040755
)

// cpioEntry is a member of a newc cpio archive; a symbolic link carries its
// target in data.
type cpioEntry struct {
	name  string
	mode  uint32
	data  string
	ino   uint32
	nlink uint32
}

func cpioRegularFile(name, data string) cpioEntry {
	return cpioEntry{name: name, mode: cpioRegular, data: data}
}

func cpioLink(name, target string) cpioEntry {
	return cpioEntry{name: name, mode: cpioSymlink, data: target}
}

func cpioDirectory(name string) cpioEntry {
	return cpioEntry{name: name, mode: cpioDir}
}

func padTo4(b *bytes.Buffer) {
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
}

func cpioNewc(entries ...cpioEntry) []byte {
	var b bytes.Buffer
	write := func(e cpioEntry, ino uint32) {
		nlink := max(e.nlink, 1)
		fmt.Fprintf(&b, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
			ino, e.mode, 0, 0, nlink, 1700000000, len(e.data), 0, 0, 0, 0, len(e.name)+1, 0)
		b.WriteString(e.name)
		b.WriteByte(0)
		padTo4(&b)
		b.WriteString(e.data)
		padTo4(&b)
	}
	for i, e := range entries {
		ino := e.ino
		if ino == 0 {
			ino = uint32(i) + 1
		}
		write(e, ino)
	}
	write(cpioEntry{name: "TRAILER!!!"}, 0)
	return b.Bytes()
}

// tarEntry is a member of a tar archive.
type tarEntry struct {
	name     string
	typeflag byte
	data     string
	linkname string
}

func tarFile(name, data string) tarEntry {
	return tarEntry{name: name, typeflag: tar.TypeReg, data: data}
}

func tarSymlink(name, target string) tarEntry {
	return tarEntry{name: name, typeflag: tar.TypeSymlink, linkname: target}
}

func tarHardlink(name, target string) tarEntry {
	return tarEntry{name: name, typeflag: tar.TypeLink, linkname: target}
}

func tarOf(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typeflag, Mode: 0o644, Linkname: e.linkname}
		if e.typeflag == tar.TypeReg {
			h.Size = int64(len(e.data))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(e.data)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gzipOf(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

type rpmTag struct {
	id    uint32
	value string
}

// rpmHeader is a header structure holding string tags only.
func rpmHeader(tags ...rpmTag) []byte {
	var index, store []byte
	for _, tag := range tags {
		index = binary.BigEndian.AppendUint32(index, tag.id)
		index = binary.BigEndian.AppendUint32(index, 6)
		index = binary.BigEndian.AppendUint32(index, uint32(len(store)&0xffff))
		index = binary.BigEndian.AppendUint32(index, 1)
		store = append(append(store, tag.value...), 0)
	}
	b := []byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0}
	b = binary.BigEndian.AppendUint32(b, uint32(len(tags)&0xffff))
	b = binary.BigEndian.AppendUint32(b, uint32(len(store)&0xffff))
	return append(append(b, index...), store...)
}

// rpmOf is a package whose payload is the gzip-compressed cpio of entries.
func rpmOf(t *testing.T, entries ...cpioEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	lead := make([]byte, 96)
	copy(lead, []byte{0xed, 0xab, 0xee, 0xdb, 3, 0})
	binary.BigEndian.PutUint16(lead[8:], 1)
	copy(lead[10:], "t102b-1.0-1")
	binary.BigEndian.PutUint16(lead[76:], 5)
	b.Write(lead)
	b.Write(rpmHeader())
	for b.Len()%8 != 0 {
		b.WriteByte(0)
	}
	b.Write(rpmHeader(rpmTag{1124, "cpio"}, rpmTag{1125, "gzip"}))
	b.Write(gzipOf(t, cpioNewc(entries...)))
	return b.Bytes()
}
