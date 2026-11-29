//go:build linux

package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	byteorder "encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/glimps-re/host-connector/pkg/plugins"
)

// Case 22: no panic and nothing left, whatever the file.
func FuzzStreamVMDKToVHD(f *testing.F) {
	sample := loadSample(f)
	for _, seed := range [][]byte{
		sample,
		sample[:vmdkHeaderSize],
		sample[:len(sample)/2],
		twImage{capacity: soCapacity, grain: tcGrain, gen: sampleGrains(f, sample), vmware: true}.build().data,
		multi4(2).data,
		twImage{capacity: 300, grain: tcGrain, grains: []twGrain{{lba: 256, data: patterned(44*vmdkSector, 1)}}}.build().data,
		twImage{capacity: 2 * tcPerGT, grain: 8, gteOne: []int64{0, tcPerGT}}.build().data,
		twImage{capacity: tcCapacity, grain: tcGrain, vmware: true}.build().data,
		nil,
	} {
		f.Add(seed)
	}
	dir := f.TempDir()
	dst := filepath.Join(dir, "disk.vhd")
	f.Fuzz(func(t *testing.T, data []byte) {
		err := streamVMDKToVHD(t.Context(), bytes.NewReader(data), int64(len(data)), dst, 8<<20)
		_, statErr := os.Stat(dst)
		switch {
		case err == nil:
			fi, e := os.Stat(dst)
			if e != nil || fi.Size() < vhdFooterSize || fi.Size()%vmdkSector != 0 {
				t.Fatalf("success, but the disk is %v (%v)", fi, e)
			}
			if want := int64(min(byteorder.LittleEndian.Uint64(data[12:]), math.MaxInt64))*vmdkSector + vhdFooterSize; fi.Size() != want {
				t.Fatalf("success, but the disk is %d bytes, the header says %d", fi.Size(), want)
			}
			var tail [vhdFooterSize]byte
			df, e := os.Open(filepath.Clean(dst))
			if e != nil {
				t.Fatal(e)
			}
			_, e = df.ReadAt(tail[:], fi.Size()-vhdFooterSize)
			if ce := df.Close(); e != nil || ce != nil || tail != vhdFixedFooter(toU64(fi.Size()-vhdFooterSize)) {
				t.Fatalf("success, but the disk does not end with its footer (%v, %v)", e, ce)
			}
			if rm := os.Remove(dst); rm != nil {
				t.Fatal(rm)
			}
		case errors.Is(err, plugins.ErrArchiveAnomaly), errors.Is(err, errVMDKOverBudget):
			if !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("error %v, but the disk is left (stat: %v)", err, statErr)
			}
		default:
			t.Fatalf("a plain failure on a memory source: %v", err)
		}
	})
}

// loadSample is the unzipped qemu sample, checked against the hash of the
// README, for fuzz targets and benchmarks that have no *testing.T.
func loadSample(tb testing.TB) []byte {
	tb.Helper()
	in, err := os.Open(filepath.Join("testdata", streamOptimizedSample.name+".gz"))
	if err != nil {
		tb.Fatal(err)
	}
	defer func() {
		if e := in.Close(); e != nil {
			tb.Error(e)
		}
	}()
	zr, err := gzip.NewReader(in)
	if err != nil {
		tb.Fatal(err)
	}
	b := make([]byte, streamOptimizedSample.size)
	if _, err = io.ReadFull(zr, b); err != nil {
		tb.Fatal(err)
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != streamOptimizedSample.sha {
		tb.Fatalf("sample sha256 = %x", sum)
	}
	return b
}

func BenchmarkStreamVMDKSample(b *testing.B) {
	data := loadSample(b)
	dir := b.TempDir()
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		dst := filepath.Join(dir, "disk.vhd")
		if err := streamVMDKToVHD(b.Context(), bytes.NewReader(data), int64(len(data)), dst, 1<<30); err != nil {
			b.Fatal(err)
		}
		if err := os.Remove(dst); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkStreamVMDK256MiB converts a disk of 256 MiB, half of its grains
// holding data that deflates about 2:1, the other half zero.
func BenchmarkStreamVMDK256MiB(b *testing.B) {
	const capacity = 256 << 20 / vmdkSector
	im := twImage{capacity: capacity, grain: tcGrain, gen: func(lba int64) []byte {
		if lba/tcGrain%2 == 1 {
			return nil
		}
		return patterned(tcGrainBytes, toByte(int(lba/tcGrain)))
	}}
	lay := im.build()
	dir := b.TempDir()
	src := filepath.Join(dir, "disk.vmdk")
	if err := os.WriteFile(src, lay.data, 0o600); err != nil {
		b.Fatal(err)
	}
	f, err := os.Open(filepath.Clean(src))
	if err != nil {
		b.Fatal(err)
	}
	defer func() {
		if e := f.Close(); e != nil {
			b.Error(e)
		}
	}()
	b.SetBytes(capacity * vmdkSector)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		dst := filepath.Join(dir, "disk.vhd")
		if err := streamVMDKToVHD(b.Context(), f, int64(len(lay.data)), dst, 1<<30); err != nil {
			b.Fatal(err)
		}
		if err := os.Remove(dst); err != nil {
			b.Fatal(err)
		}
	}
}
