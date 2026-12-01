package main

// REQ: STO-2, CLK-1

// MUT-6368-fu (#6511): the anchors file is at its mode before the rename,
// and unlock closes the store it opened, wiping its key, on every return.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/ghbmrk/agentos/broker/clerk/handoff"
	"github.com/ghbmrk/agentos/broker/clerk/seal"
	"github.com/ghbmrk/agentos/broker/kernel/key"
	"github.com/ghbmrk/agentos/broker/kernel/privfile"
	"github.com/ghbmrk/agentos/broker/kernel/secret"
)

// unlockWiped runs unlock and fails t unless the store it opened, when it
// opened one, is closed once it returns: a closed seal.Store refuses LogKey
// with ErrClosed, since Close wipes and drops its key (that the wipe zeroes
// the buffer is seal's own wipe tests'). Every unlock call in this package's
// tests goes through it, so each return path they reach, success and each
// error after the open, is checked.
func unlockWiped(t *testing.T, c config, pins pinSource) ([]byte, error) {
	t.Helper()
	var st *seal.Store
	c.test.opened = func(s *seal.Store) { st = s }
	b, err := unlock(c, pins)
	if st != nil {
		if _, kerr := st.LogKey(); !errors.Is(kerr, seal.ErrClosed) {
			t.Errorf("unlock returned (err %v) with its store open, its key not wiped: LogKey %v", err, kerr)
		}
	}
	return b, err
}

// unlock hands the store it opened to the seam, and closes it on the way
// out, on success and on an error after the open (a counter entry that does
// not read): a mutant that drops the seam, or the close, fails here.
func TestUnlockWipesItsStoreKeyOnEveryReturn(t *testing.T) {
	r := newRig(t, true)
	c := r.role(&r.policy.PublicKey, r.anchor).Config()
	run := func(name string, wantErr string) {
		t.Helper()
		var st *seal.Store
		c.test.opened = func(s *seal.Store) { st = s }
		b, err := unlock(c, r.role(&r.policy.PublicKey, r.anchor).pins)
		clear(b)
		switch {
		case wantErr == "" && err != nil, wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)):
			t.Fatalf("%s: unlock %v, want %q", name, err, wantErr)
		case st == nil:
			t.Fatalf("%s: unlock opened no store for the seam", name)
		}
		if _, err := st.LogKey(); !errors.Is(err, seal.ErrClosed) {
			t.Errorf("%s: the store unlock opened is still open after it returned: LogKey %v", name, err)
		}
		r.reboot()
	}
	run("success", "")
	st, err := seal.Unlock(r.store, seal.Recovery{Key: secret.Hide(r.recovery)})
	must(t, err)
	must(t, st.Put(handoff.CounterEntry, []byte("garbled")))
	st.Close()
	run("a counter that does not read", "counter")
}

// The anchors file is written at 0644 through privfile.WriteAtomicMode, so
// wherever a crash stops the write (stop after each of its six steps) the
// final path is either the earlier boot's file or absent, or the new one,
// and at 0644 every time, whatever the umask: never the 0600 a
// chmod-after-rename left in the crash window, which the clerks refuse.
func TestAnchorsFileIsAtItsModeAtEveryStop(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	one := []key.PublicKey{key.Ed25519(gen(1))}
	two := []key.PublicKey{key.Ed25519(gen(1)), key.Ed25519(gen(2))}
	for _, prior := range []bool{false, true} {
		for i := range 6 {
			path := filepath.Join(t.TempDir(), "clerks", "anchors")
			if prior {
				must(t, putClerkAnchors(path, two, nil))
			}
			if err := putClerkAnchors(path, one, func(at int) bool { return at == i }); !errors.Is(err, privfile.ErrStopped) {
				t.Fatalf("stop at %d: %v", i, err)
			}
			fi, err := os.Lstat(path)
			if errors.Is(err, os.ErrNotExist) && !prior && i < 4 {
				continue // the rename has not run: no file yet
			}
			if err != nil {
				t.Fatalf("prior %v, stop at %d: %v", prior, i, err)
			}
			if fi.Mode() != 0o644 {
				t.Errorf("prior %v, stop at %d: the anchors file is at %v, want -rw-r--r--", prior, i, fi.Mode())
			}
		}
	}
	path := filepath.Join(t.TempDir(), "clerks", "anchors")
	must(t, putClerkAnchors(path, two, nil))
	if fi, err := os.Lstat(path); err != nil || fi.Mode() != 0o644 {
		t.Fatalf("a whole write under umask 077: %v, %v", fi, err)
	}
}

// A counter entry that is not JSON is refused with the decoder's own error,
// not left to fall through to the later "does not read" refusal of an empty
// record (the mutgate survivor at counter's Unmarshal check, #6820).
func TestCounterThatIsNotJSONSaysWhy(t *testing.T) {
	st, _ := plainStore(t)
	must(t, st.Put(handoff.CounterEntry, []byte("not json")))
	_, err := counter(st)
	var syn *json.SyntaxError
	if !errors.As(err, &syn) || !strings.Contains(err.Error(), "my log's counter in my store:") {
		t.Fatalf("a counter that is not JSON: %v, want the decoder's error", err)
	}
}
