package privfile

// REQ: KRN-2

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// WriteAtomicMode sets name.tmp to its mode as it makes it, whatever the
// umask, so a crash after any step leaves name, if it is there, at that mode
// and never a step short of it (MUT-6368-fu, #6511). WriteAtomic's files are
// 0600 under any umask. A mode another uid could write, or one with a bit
// outside the permission bits, is refused before anything is written.
func TestWriteAtomicModeSetsTheModeBeforeTheRename(t *testing.T) {
	old := syscall.Umask(0o177) // would make a 0600 create 0400 and a 0644 one 0400
	defer syscall.Umask(old)
	mode := func(path string) (os.FileMode, bool) {
		fi, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return 0, false
		}
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode(), true
	}
	for _, prior := range []bool{false, true} {
		for i := range 6 {
			dir := t.TempDir()
			path := filepath.Join(dir, "f")
			if prior {
				if err := WriteAtomicMode(dir, "f", []byte("old"), 0o644, nil); err != nil {
					t.Fatal(err)
				}
			}
			err := WriteAtomicMode(dir, "f", []byte("new"), 0o644, func(at int) bool { return at == i })
			if !errors.Is(err, ErrStopped) {
				t.Fatalf("stop after step %d: %v", i, err)
			}
			m, ok := mode(path)
			if want := prior || i >= 4; ok != want {
				t.Fatalf("prior %v, stop after step %d: the file is there %v, want %v", prior, i, ok, want)
			}
			if ok && m != 0o644 {
				t.Errorf("prior %v, stop after step %d: the file is at %v, want -rw-r--r--", prior, i, m)
			}
			if m, ok := mode(path + ".tmp"); ok != (i < 4) || ok && m != 0o644 {
				t.Errorf("prior %v, stop after step %d: the temporary is there %v at %v", prior, i, ok, m)
			}
		}
	}
	dir := t.TempDir()
	if err := WriteAtomic(dir, "p", []byte("canary"), nil); err != nil {
		t.Fatal(err)
	}
	if m, _ := mode(filepath.Join(dir, "p")); m != 0o600 {
		t.Errorf("WriteAtomic under umask 0177: %v, want -rw-------", m)
	}
	for _, m := range []os.FileMode{0o755, 0o644, 0o600, 0o400, 0} {
		if err := WriteAtomicMode(dir, "ok", []byte("canary"), m, nil); err != nil {
			t.Errorf("mode %v: %v", m, err)
		} else if got, _ := mode(filepath.Join(dir, "ok")); got != m {
			t.Errorf("mode %v: the file is at %v", m, got)
		}
	}
	for _, m := range []os.FileMode{0o664, 0o646, 0o777, 0o1755, os.ModeSetuid | 0o755, os.ModeDir | 0o755} {
		if err := WriteAtomicMode(dir, "bad", []byte("canary"), m, nil); err == nil {
			t.Errorf("mode %v was taken", m)
		}
		if _, ok := mode(filepath.Join(dir, "bad.tmp")); ok {
			t.Fatalf("mode %v made a temporary", m)
		}
	}
}
