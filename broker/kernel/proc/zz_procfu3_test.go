package proc

// REQ: LOG-4, BAK-1
//
// KRN-proc-fu3 (#6427): release findings from the #6391 reviews.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ghbmrk/agentos/broker/clerk/handoff"
	"github.com/ghbmrk/agentos/broker/kernel"
	"github.com/ghbmrk/agentos/broker/kernel/secret"
)

// A key file that opens under the log key but holds a plaintext whose
// length is not a key's is ErrKeyFile, never a key cut or padded from it.
func TestFileKeysGetRefusesAPlaintextNotAKeyLong(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	logKey := [32]byte{1}
	f, err := OpenFileKeys(dir, logKey)
	if err != nil {
		t.Fatal(err)
	}
	// No plaintext of a refused file is ever made (KRN-proc-fu4, #6866):
	// the length is refused before the file is opened.
	seen := &openSeen{AEAD: f.aead}
	f.aead = seen
	var k kernel.SubjectKey
	for _, n := range []int{0, len(k) - 1, len(k) + 1, 2 * len(k)} {
		pt := make([]byte, n)
		for i := range pt {
			pt[i] = 0x42
		}
		ct := sealer(logKey).Seal(nil, nil, pt, keyAAD(subA))
		if err := os.WriteFile(filepath.Join(dir, subA+keyExt), ct, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, ok, err := f.Get(subA); !errors.Is(err, ErrKeyFile) || ok || got != (kernel.SubjectKey{}) {
			t.Fatalf("get of a sealed %d-byte plaintext: %x %v %v; want ErrKeyFile", n, got, ok, err)
		}
		if len(seen.pts) != 0 {
			t.Fatalf("a sealed %d-byte plaintext was opened: %x", n, seen.pts)
		}
	}
	// The same file at a key's length opens: the refusal above is the
	// length, not the seal.
	pt := make([]byte, len(k))
	pt[0] = 9
	if err := os.WriteFile(filepath.Join(dir, subA+keyExt), sealer(logKey).Seal(nil, nil, pt, keyAAD(subA)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := f.Get(subA); err != nil || !ok || got != (kernel.SubjectKey{9}) {
		t.Fatalf("get of a sealed key: %x %v %v", got, ok, err)
	}
	// Get clears the one plaintext it opened once the key is copied out.
	if len(seen.pts) != 1 || kernel.SubjectKey(seen.pts[0]) != (kernel.SubjectKey{}) {
		t.Fatalf("Get left its plaintext: %x", seen.pts)
	}
}

// A left snapshot the start cannot remove fails the start with the
// removal's error, and stays on disk for the next start to drop.
func TestALeftSnapshotThatWillNotGoFailsTheStart(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes from any directory; CI runs these as a plain user")
	}
	b := newBBox(t, recipientWire(t, testRK))
	locked := filepath.Join(b.cfg.BackupDir, snapPrefix+"123", "vision")
	if err := os.MkdirAll(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "item"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o700)
	b.h.Close()
	h, err := OpenKernel(b.cfg, b.now)
	if !errors.Is(err, os.ErrPermission) {
		if h != nil {
			h.Close()
		}
		t.Fatalf("a start over a snapshot it cannot remove: %v", err)
	}
	if _, err := os.Stat(filepath.Join(locked, "item")); err != nil {
		t.Fatalf("the snapshot after the failed start: %v", err)
	}
	if err := os.Chmod(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	b.open()
	if _, err := os.Stat(filepath.Dir(locked)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the snapshot after the next start: %v", err)
	}
}

// The kernel copies the clerk root only for a run that hands clerks
// their keys.
func TestClerkRootIsCopiedOnlyForClerkRuns(t *testing.T) {
	keys := handoff.KernelKeys{ClerkRoot: secret.Hide([32]byte{5})}
	if got := clerkRoot(nil, &keys); got != ([32]byte{}) {
		t.Fatalf("a run with no clerk-key socket copied the root: %x", got)
	}
	if got := clerkRoot(map[string]KeyClerk{"mail": {}}, &keys); got != ([32]byte{5}) {
		t.Fatalf("a clerk run's copy: %x", got)
	}
}
