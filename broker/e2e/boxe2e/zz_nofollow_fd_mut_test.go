//go:build linux

package main

import (
	"errors"
	"path/filepath"
	"testing"
)

// REQ: HW-10. The file gate's helpers close every descriptor they open, on
// success and on refusal: writeNoFollow's Close (nofollow_linux.go 291),
// readNoFollow's and symlink's deferred closes, and inDir's close of a
// refused directory. Each runs many times so a leak shows in the count.
func TestFileGateHelpersCloseWhatTheyOpen(t *testing.T) {
	mine, other := t.TempDir(), t.TempDir()
	writeHere(t, mine)
	p := filepath.Join(mine, "f")
	for i := 0; i < 8; i++ {
		if err := writeNoFollow(p, []byte("x"), 0o600); err != nil {
			t.Fatalf("writeNoFollow: %v", err)
		}
	}
	if n := openFDs(t, mine); n != 0 {
		t.Errorf("writeNoFollow left %d descriptors open under its directory, want 0", n)
	}
	for i := 0; i < 8; i++ {
		if b, err := readNoFollow(p); err != nil || string(b) != "x" {
			t.Fatalf("readNoFollow = %q, %v; want x", b, err)
		}
	}
	if n := openFDs(t, mine); n != 0 {
		t.Errorf("readNoFollow left %d descriptors open, want 0", n)
	}
	for i := 0; i < 8; i++ {
		if err := symlink("f", filepath.Join(mine, "l"+string(rune('a'+i)))); err != nil {
			t.Fatalf("symlink: %v", err)
		}
	}
	if n := openFDs(t, mine); n != 0 {
		t.Errorf("symlink left %d descriptors open, want 0", n)
	}
	for i := 0; i < 8; i++ {
		if err := symlink("f", filepath.Join(other, "l")); !errors.Is(err, errWrite) {
			t.Fatalf("symlink outside the written directories = %v, want errWrite", err)
		}
	}
	if n := openFDs(t, other); n != 0 {
		t.Errorf("a refused symlink left %d descriptors open on its directory, want 0", n)
	}
}
