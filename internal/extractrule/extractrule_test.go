package extractrule

import (
	"math"
	"strings"
	"testing"
)

func TestNameRules(t *testing.T) {
	tests := []struct {
		name                string
		control, long, deep bool
	}{
		{name: "dir/a.bin"},
		{name: "été/日本.txt"},
		{name: "x\n.exe", control: true},
		{name: "a\u0085b", control: true},
		{name: strings.Repeat("n", MaxNameComponent)},
		{name: "d/" + strings.Repeat("n", MaxNameComponent+1), long: true},
		{name: strings.Repeat("d/", MaxDepth-1) + "f"},
		{name: strings.Repeat("d/", MaxDepth) + "f", deep: true},
	}
	for _, tt := range tests {
		if HasControl(tt.name) != tt.control || LongComponent(tt.name) != tt.long || TooDeep(tt.name) != tt.deep {
			t.Errorf("%q: control %t long %t deep %t, want %t %t %t", tt.name, HasControl(tt.name), LongComponent(tt.name), TooDeep(tt.name), tt.control, tt.long, tt.deep)
		}
	}
}

func TestTooManyEntries(t *testing.T) {
	tests := []struct {
		entries, maxFiles int
		want              bool
	}{
		{entries: 2*3 + MaxDirSlack, maxFiles: 3},
		{entries: 2*3 + MaxDirSlack + 1, maxFiles: 3, want: true},
		{entries: MaxDirSlack, maxFiles: -MaxDirSlack / 2},
		{entries: MaxDirSlack + 1, maxFiles: -1, want: true},
		{entries: MaxDirSlack, maxFiles: math.MinInt},
		{entries: math.MaxInt, maxFiles: math.MaxInt},
	}
	for _, tt := range tests {
		if got := TooManyEntries(tt.entries, tt.maxFiles); got != tt.want {
			t.Errorf("TooManyEntries(%d, %d) = %t, want %t", tt.entries, tt.maxFiles, got, tt.want)
		}
	}
}

func TestFitsBudget(t *testing.T) {
	tests := []struct {
		name                         string
		size, total, maxSize, maxTot int64
		count, maxFiles              int
		want                         bool
	}{
		{name: "fits", size: 5, total: 5, maxSize: 10, maxTot: 10, count: 1, maxFiles: 2, want: true},
		{name: "member too big", size: 11, maxSize: 10, maxTot: 100, maxFiles: 2},
		{name: "files used up", size: 1, maxSize: 10, maxTot: 100, count: 2, maxFiles: 2},
		{name: "total over", size: 6, total: 5, maxSize: 10, maxTot: 10, maxFiles: 5},
		{name: "negative size counts as 0", size: -100, total: 10, maxSize: 10, maxTot: 10, maxFiles: 5, want: true},
		{name: "no budget", size: 0, maxSize: 0, maxTot: 0, maxFiles: 0},
		{name: "huge total does not overflow", size: math.MaxInt64, total: 1, maxSize: math.MaxInt64, maxTot: math.MaxInt64, maxFiles: 5},
	}
	for _, tt := range tests {
		if got := FitsBudget(tt.size, tt.count, tt.total, tt.maxSize, tt.maxFiles, tt.maxTot); got != tt.want {
			t.Errorf("%s: FitsBudget = %t, want %t", tt.name, got, tt.want)
		}
	}
}

func TestOverBudget(t *testing.T) {
	tests := []struct {
		name                         string
		size, total, maxSize, maxTot int64
		count, maxFiles              int
		wantFiles, wantSize          bool
	}{
		{name: "member too big", size: 11, maxSize: 10, maxTot: 100, maxFiles: 2, wantSize: true},
		{name: "files used up", size: 1, maxSize: 10, maxTot: 100, count: 2, maxFiles: 2, wantFiles: true},
		{name: "total over", size: 6, total: 5, maxSize: 10, maxTot: 10, maxFiles: 5, wantSize: true},
		{name: "both", size: 11, maxSize: 10, maxTot: 100, count: 2, maxFiles: 2, wantFiles: true, wantSize: true},
		{name: "no budget", size: 0, maxSize: 0, maxTot: 0, maxFiles: 0, wantFiles: true},
	}
	for _, tt := range tests {
		files, size := OverBudget(tt.size, tt.count, tt.total, tt.maxSize, tt.maxFiles, tt.maxTot)
		if files != tt.wantFiles || size != tt.wantSize {
			t.Errorf("%s: OverBudget = %t, %t, want %t, %t", tt.name, files, size, tt.wantFiles, tt.wantSize)
		}
	}
}

func TestLongComponent(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "short", path: "a/b/c.txt"},
		{name: "255 bytes", path: "d/" + strings.Repeat("n", MaxNameComponent)},
		{name: "256 bytes", path: strings.Repeat("n", MaxNameComponent+1), want: true},
		{name: "long folder", path: strings.Repeat("n", 300) + "/a.txt", want: true},
		{name: "254 bytes", path: strings.Repeat("n", MaxNameComponent-1)},
		{name: "128 two-byte runes are 256 bytes", path: strings.Repeat("é", 128), want: true},
		{name: "127 two-byte runes and a letter are 255 bytes", path: strings.Repeat("é", 127) + "x"},
		{name: "long path of short components", path: strings.Repeat("dir/", 200) + "a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := LongComponent(tt.path); got != tt.want {
				t.Errorf("LongComponent(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}
