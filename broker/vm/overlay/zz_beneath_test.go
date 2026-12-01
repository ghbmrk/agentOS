package overlay_test

// REQ: PLN-6
//
// IMG-layer-ops-beneath (#6834): a machine escapee owns its layer and may
// swap any directory in it for a symlink while the broker works there. No
// layer operation may then act on, or read from, anything outside the
// layer. Each test races a swapper against the operation and checks the
// directory the symlink points at.

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"

	"github.com/ghbmrk/agentos/broker/vm/overlay"
)

const raceRounds = 3000

// swapper exchanges dir with a symlink to outside, atomically
// (renameat2 RENAME_EXCHANGE, from a Python child: the standard library
// has no renameat2), as fast as it can until stopped.
func swapper(t *testing.T, dir, outside string) (stop func()) {
	t.Helper()
	link := dir + ".link"
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 drives the swap:", err)
	}
	cmd := exec.Command(py, "-I", "-c", swapPy, dir, link)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			cmd.Process.Kill()
			cmd.Wait()
			// Leave the directory, not the link, at dir.
			if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				os.Rename(dir, dir+".gone")
				os.Rename(link, dir)
			}
		})
	}
}

const swapPy = `
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
a, b = os.fsencode(sys.argv[1]), os.fsencode(sys.argv[2])
while True:
    libc.renameat2(-100, a, -100, b, 2)  # fails while an operation removed one
`

// resetSwap empties a's directory, wherever the swap left it, and puts back
// what an operation removed or replaced: one directory and one symlink
// to outside between a and its link.
func resetSwap(a, outside string) {
	link := a + ".link"
	kind := func(p string) string {
		// Emptied through a handle opened without following p, so a
		// swap mid-reset never removes anything outside.
		fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err == nil {
			os.RemoveAll("/proc/self/fd/" + strconv.Itoa(fd) + "/b")
			syscall.Close(fd)
			return "dir"
		}
		if _, err := os.Lstat(p); err != nil {
			return ""
		}
		return "link"
	}
	switch ka, kl := kind(a), kind(link); {
	case ka == "dir" && kl == "dir":
		os.RemoveAll(link)
		os.Symlink(outside, link)
	case ka == "dir" && kl == "":
		os.Symlink(outside, link)
	case ka == "" && kl == "dir":
		os.Symlink(outside, a)
	case kl == "link" && ka != "dir":
		os.Remove(a)
		os.Mkdir(a, 0o755)
	case ka == "link" && kl != "dir":
		os.Remove(link)
		os.Mkdir(link, 0o755)
	}
}

func onlySecretIn(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() != "secret" {
			t.Fatalf("a layer operation acted outside the layer: %s holds %s", dir, e.Name())
		}
	}
}

func outsideWithSecret(t *testing.T) string {
	t.Helper()
	out := t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "secret"), []byte("host secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPutNeverWritesOutsideTheLayer(t *testing.T) {
	out := outsideWithSecret(t)
	lower := t.TempDir()
	src := overlay.View{Lower: lower, Upper: t.TempDir()}
	if err := os.MkdirAll(filepath.Join(src.Upper, "a", "b", "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src.Upper, "a", "b", "f"), []byte("guest"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := overlay.View{Lower: lower, Upper: t.TempDir()}
	a := filepath.Join(dst.Upper, "a")
	if err := os.Mkdir(a, 0o755); err != nil {
		t.Fatal(err)
	}
	stop := swapper(t, a, out)
	for range raceRounds {
		for _, rel := range []string{"a/b/f", "a/b/d", "a/b"} {
			overlay.Put(dst, src, rel)
		}
		onlySecretIn(t, out) // before reset, so nothing an op wrote outside is cleared first
		resetSwap(a, out)
	}
	stop()
	onlySecretIn(t, out)
	if b, err := os.ReadFile(filepath.Join(out, "secret")); err != nil || string(b) != "host secret" {
		t.Fatalf("outside file changed: %q, %v", b, err)
	}
}

func TestPutReplacesAHardlinkRatherThanWritingThroughIt(t *testing.T) {
	out := outsideWithSecret(t)
	lower := t.TempDir()
	src := overlay.View{Lower: lower, Upper: t.TempDir()}
	if err := os.WriteFile(filepath.Join(src.Upper, "f"), []byte("guest"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := overlay.View{Lower: lower, Upper: t.TempDir()}
	if err := os.Link(filepath.Join(out, "secret"), filepath.Join(dst.Upper, "f")); err != nil {
		t.Skip("no hardlink across these directories:", err)
	}
	if err := overlay.Put(dst, src, "f"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "secret"))
	if err != nil || string(b) != "host secret" {
		t.Fatalf("Put wrote through a hardlink: %q, %v", b, err)
	}
	if fi, _ := os.Stat(filepath.Join(out, "secret")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("Put changed a hardlinked outside file's mode to %v", fi.Mode())
	}
}

func TestCopyNeverReadsOutsideTheLayer(t *testing.T) {
	out := outsideWithSecret(t)
	src := t.TempDir()
	a := filepath.Join(src, "a")
	if err := os.MkdirAll(filepath.Join(a, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a, "f"), []byte("guest"), 0o644); err != nil {
		t.Fatal(err)
	}
	dsts := t.TempDir()
	stop := swapper(t, a, out)
	for i := range raceRounds / 3 {
		dst := filepath.Join(dsts, "c", string(rune('a'+i%26)))
		os.RemoveAll(dst)
		os.MkdirAll(filepath.Dir(dst), 0o700)
		overlay.Copy(src, dst)
		filepath.Walk(dst, func(p string, fi os.FileInfo, err error) error {
			if err == nil && fi.Mode().IsRegular() {
				if b, _ := os.ReadFile(p); bytes.Equal(b, []byte("host secret")) {
					stop()
					t.Fatalf("Copy read %s from outside the layer", p)
				}
			}
			return nil
		})
	}
	stop()
	onlySecretIn(t, out)
}

func TestCopyRefusesASymlinkedLayer(t *testing.T) {
	out := outsideWithSecret(t)
	link := filepath.Join(t.TempDir(), "upper")
	if err := os.Symlink(out, link); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "copy")
	if err := overlay.Copy(link, dst); err == nil {
		t.Fatal("Copy copied a layer that is a symlink")
	}
	if _, err := os.Stat(filepath.Join(dst, "secret")); err == nil {
		t.Fatal("Copy followed a symlinked layer")
	}
}

func TestStatAndScanNeverReadOutsideTheLayer(t *testing.T) {
	out := outsideWithSecret(t)
	upper := t.TempDir()
	a := filepath.Join(upper, "a")
	if err := os.Mkdir(a, 0o755); err != nil {
		t.Fatal(err)
	}
	stop := swapper(t, a, out)
	defer stop()
	for range raceRounds {
		if e, err := overlay.Stat(upper, "a/secret"); err == nil && e.Kind != overlay.Absent {
			t.Fatalf("Stat saw %v through a symlinked parent", e.Kind)
		}
		ents, _ := overlay.Scan(upper)
		for rel := range ents {
			if filepath.Base(rel) == "secret" {
				t.Fatalf("Scan listed %s from outside the layer", rel)
			}
		}
	}
}

func TestWriteNewNeverWritesOutsideTheLayer(t *testing.T) {
	out := outsideWithSecret(t)
	upper := t.TempDir()
	a := filepath.Join(upper, "a")
	if err := os.Mkdir(a, 0o755); err != nil {
		t.Fatal(err)
	}
	stop := swapper(t, a, out)
	for range raceRounds {
		overlay.WriteNew(upper, "a/b/seed", []byte("seed"))
		onlySecretIn(t, out) // before reset, so nothing an op wrote outside is cleared first
		resetSwap(a, out)
	}
	stop()
	onlySecretIn(t, out)
	// The race may leave a link at a: start the plain checks afresh.
	os.Remove(a)
	os.RemoveAll(a)
	os.Remove(a + ".link")
	os.RemoveAll(a + ".link")
	if err := os.Mkdir(a, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := overlay.WriteNew(upper, "a/b/seed", []byte("seed")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(upper, "a", "b", "seed")); err != nil || string(b) != "seed" {
		t.Fatalf("seed not written: %q, %v", b, err)
	}
	if err := overlay.WriteNew(upper, "a/b/seed", []byte("again")); err == nil {
		t.Fatal("WriteNew replaced an existing file")
	}
	if err := overlay.WriteNew(upper, "../escape", []byte("x")); err == nil {
		t.Fatal("WriteNew took a .. path")
	}
}

// A guest can nest directories without end, and Scan, Diff and Copy hold
// a handle per level: past MaxTreeDepth they stop with ErrTooDeep, as
// Measure does, rather than spend the broker's fds (L3 2 on #6837).
func TestScanAndCopyStopPastMaxTreeDepth(t *testing.T) {
	for _, levels := range []int{overlay.MaxTreeDepth, overlay.MaxTreeDepth + 1} {
		upper := t.TempDir()
		p := upper
		for range levels {
			p = filepath.Join(p, "a")
			if err := os.Mkdir(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		_, scanErr := overlay.Scan(upper)
		_, diffErr := overlay.Diff(overlay.View{Lower: t.TempDir(), Upper: upper}, overlay.View{Lower: t.TempDir(), Upper: t.TempDir()})
		copyErr := overlay.Copy(upper, filepath.Join(t.TempDir(), "copy"))
		for name, err := range map[string]error{"Scan": scanErr, "Diff": diffErr, "Copy": copyErr} {
			if deep := levels > overlay.MaxTreeDepth; deep != errors.Is(err, overlay.ErrTooDeep) || !deep && err != nil {
				t.Errorf("%s of %d levels: %v", name, levels, err)
			}
		}
	}
}
