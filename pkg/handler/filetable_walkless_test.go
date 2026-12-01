package handler

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestWalkLess(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"a/x", "a.txt", true},
		{"a.txt", "a/x", false},
		{"a/b/c", "a/bc", true},
		{"a/bc", "a/b/c", false},
		{"a", "a0", true},
		{"a0", "a", false},
		{"a", "a", false},
		{"", "", false},
		{"", "a", true},
		{"a/x", "a-b/y", true},
		{"a-b/y", "a/x", false},
		{"a/z", "a\x01", true},
		{"a\x01", "a/z", false},
		{"a\x01", "a\x02", true},
		{"a\x7f", "a\xff", true},
		{"a\xff", "a\x7f", false},
		{"/in/u0/f9", "/in/u1/f0", true},
		{"/in/u1/f0", "/in/u10/f0", true},
		{"/in/u10/f0", "/in/u1/f0", false},
		{"/in/é/x", "/in/z/x", false},
		{"/in/z/x", "/in/é/x", true},
	}
	for _, tt := range tests {
		if got := walkLess(tt.a, tt.b); got != tt.want {
			t.Errorf("walkLess(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

// walkLess must give the order filepath.WalkDir walks a real tree in, for
// names that a plain comparison of the paths orders differently.
func TestWalkLess_matchesWalkDir(t *testing.T) {
	root := t.TempDir()
	names := []string{
		"a", "a-b", "a.b", "a0", "a\x01", "a\xff", "a!", "ab", "b", "é", "éa", "e",
		"-", "..a", "0", "a b", strings.Repeat("x", 200),
	}
	for _, d := range names {
		for _, sub := range []string{"a", "a-b", "a.b", "a0"} {
			dir := filepath.Join(root, d, sub)
			if err := os.MkdirAll(dir, 0o750); err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{"x", "x.txt", "x-y", "x0", "é"} {
				if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, f := range []string{"a.txt", "a-c", "a1", "\x02"} {
			if err := os.WriteFile(filepath.Join(root, d, f), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	deep := root
	for range 15 {
		deep = filepath.Join(deep, strings.Repeat("d", 250))
	}
	if err := os.MkdirAll(deep, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deep, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	var walked []string
	err := filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		walked = append(walked, path)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(walked) < 500 {
		t.Fatalf("setup: %d paths walked, want the whole tree", len(walked))
	}
	for i := 1; i < len(walked); i++ {
		if !walkLess(walked[i-1], walked[i]) || walkLess(walked[i], walked[i-1]) {
			t.Fatalf("walkLess disagrees with WalkDir on %q then %q", walked[i-1], walked[i])
		}
	}
	sorted := slices.Clone(walked)
	slices.Reverse(sorted)
	slices.SortFunc(sorted, func(a, b string) int {
		switch {
		case walkLess(a, b):
			return -1
		case walkLess(b, a):
			return 1
		}
		return 0
	})
	if !slices.Equal(sorted, walked) {
		t.Error("sorting the walked paths by walkLess does not give the order of WalkDir")
	}
	plain := slices.Clone(walked)
	slices.Sort(plain)
	if slices.Equal(plain, walked) {
		t.Error("setup: the tree does not tell walkLess from a plain comparison of the paths")
	}
}

func BenchmarkWalkLess(b *testing.B) {
	prefix := "/in/" + strings.Repeat("d/", (maxCursorPath-len("/in/"))/2)
	a, c := prefix+"f-1", prefix+"f/1"
	b.ReportAllocs()
	for b.Loop() {
		if walkLess(a, c) {
			b.Fatal("walkLess(f-1, f/1) = true")
		}
	}
}
