package extractrule

import (
	"math"
	"testing"
)

func TestIsBomb(t *testing.T) {
	tests := []struct {
		name    string
		written int64
		packed  int64
		want    bool
	}{
		{"at the threshold, huge ratio", ZipBombThreshold, 1, false},
		{"over the threshold, ratio 101", ZipBombThreshold + 1, 29_702_970, true},
		{"over the threshold, ratio exactly 100", ZipBombThreshold + 1, 30_000_001, false},
		{"over the threshold, ratio 100 (integer division)", 3_100_000_000, 31_000_000, false},
		{"over the threshold, ratio 99", ZipBombThreshold + 1, 30_303_031, false},
		{"over the threshold, ratio 1", ZipBombThreshold + 1, ZipBombThreshold + 1, false},
		{"under the threshold, huge ratio", ZipBombThreshold - 1, 1, false},
		{"nothing written", 0, 1, false},
		{"nothing written, nothing packed", 0, 0, false},
		{"over the threshold, packed 0", ZipBombThreshold + 1, 0, true},
		{"over the threshold, packed negative", ZipBombThreshold + 1, -1, true},
		{"negative written", -1, 1, false},
		{"max written, packed 1", math.MaxInt64, 1, true},
		{"max written, max packed", math.MaxInt64, math.MaxInt64, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsBomb(tt.written, tt.packed); got != tt.want {
				t.Errorf("IsBomb(%d, %d) = %v, want %v", tt.written, tt.packed, got, tt.want)
			}
		})
	}
}

func TestBombConstants(t *testing.T) {
	if ZipBombThreshold != 3_000_000_000 || ZipBombRatio != 100 {
		t.Errorf("threshold %d, ratio %d: the bomb rule of the extractors changed", ZipBombThreshold, ZipBombRatio)
	}
}
