package main

// REQ: STO-2, HW-1, REC-4
// REV-LOW-card-b c1 (#6856): a staged store whose pins are locked is
// committed only for the card it was made from; another card's rerun frees
// it and enrolls that card.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"testing"

	"github.com/ghbmrk/agentos/broker/clerk/seal"
	"github.com/ghbmrk/agentos/broker/kernel/secret"
)

// replaceCard writes another Owner Card's factors where enrollment reads
// them, as a confirm after a reboot does, and returns the old passphrase.
func (b *box) replaceCard() []byte {
	b.t.Helper()
	old := b.pass
	b.pass = []byte("other seven words from a new card")
	b.recovery = make([]byte, seal.RecoveryLen)
	get(rand.Read(b.recovery))
	noErr(b.t, os.WriteFile(b.c.passphrase, append(bytes.Clone(b.pass), '\n'), 0o600))
	noErr(b.t, os.WriteFile(b.c.recovery, []byte(hex.EncodeToString(b.recovery)+"\n"), 0o600))
	return old
}

func TestResumeCommitsOnlyTheSameCardsStore(t *testing.T) {
	for _, step := range []string{"cleaned", "created", "slots", "counter", "head-file", "anchor", "pins"} {
		t.Run(step, func(t *testing.T) {
			for _, other := range []bool{false, true} {
				b := newBox(t)
				c := b.c
				c.stop = func(s string) bool { return s == step }
				if err := enroll(c, b.sw.TPM()); !errors.Is(err, errCrash) {
					t.Fatalf("got %v, want the crash", err)
				}
				var old []byte
				if other {
					b.reboot()
					old = b.replaceCard()
				}
				noErr(t, enroll(b.c, b.sw.TPM()))
				b.enrolled() // opens with this run's factors; only its pins and counter
				if other {
					if _, err := seal.Unlock(b.c.storePath(), seal.Passphrase{Phrase: secret.Hide(old)}); !errors.Is(err, seal.ErrWrongFactor) {
						t.Fatalf("the earlier card's passphrase: got %v, want ErrWrongFactor", err)
					}
				}
			}
		})
	}
}

func TestResumeWithAnotherCardStoresItsAuthority(t *testing.T) {
	b := newBox(t)
	s := b.staged()
	first := get(os.ReadFile(s.staged))
	c := b.c
	c.stop = func(step string) bool { return step == "pins" }
	if err := enroll(c, b.sw.TPM()); !errors.Is(err, errCrash) {
		t.Fatalf("got %v, want the crash", err)
	}
	// A reboot empties /run: a new authority is staged and a new card shown.
	b.reboot()
	noErr(t, os.Remove(s.staged))
	noErr(t, os.Remove(s.published))
	noErr(t, s.stage())
	second := get(os.ReadFile(s.staged))
	if bytes.Equal(first, second) {
		t.Fatal("test: the restage made the same authority")
	}
	b.replaceCard()
	noErr(t, enroll(b.c, b.sw.TPM()))
	if !bytes.Equal(b.storedPageCA(), second) {
		t.Fatal("the store holds the earlier run's authority, not the one the new card printed")
	}
}
