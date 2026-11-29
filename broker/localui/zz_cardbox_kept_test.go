package localui

// REQ: HW-1, REC-4
// REV-LOW-card-b c4 (#6856): after a commit, a box whose keeper answers
// kept never loops through replacement cards: a confirm, a restart and
// reruns from finish's card pending never reset or provision the vault
// again and never void the codes.

import (
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghbmrk/agentos/broker/card"
	"github.com/ghbmrk/agentos/broker/change"
	"github.com/ghbmrk/agentos/broker/firstboot"
)

func TestCardBoxKeptRetryNeverResetsTheVault(t *testing.T) {
	f, u := newFakeUnlock(t)
	f.set("/card/reset", 200, map[string]any{"ok": true, "remade": true})
	f.set("/card/provision", 200, map[string]any{"ok": true})
	vaultCalls := func() []string {
		f.mu.Lock()
		defer f.mu.Unlock()
		var out []string
		for p := range f.bodies {
			out = append(out, p)
		}
		clear(f.bodies)
		return out
	}
	keeper := &fakeKeeper{word: KeeperKept}
	void := &CodesVoid{}
	latch := &change.MemStore{}
	start := func() (*firstboot.FirstBoot, *card.Card) {
		t.Helper()
		box := CardBox(u, keeper, change.FileStore{Path: filepath.Join(t.TempDir(), "claim.json")}, latch, void, testAuthority())
		box.Download = true
		var shown *card.Card
		box.Card.Generate = func(r io.Reader) (*card.Card, error) {
			c, err := card.Generate(r)
			if err == nil {
				cp := *c
				shown = &cp
			}
			return c, err
		}
		fb, err := firstboot.Begin(box)
		if err != nil {
			t.Fatal(err)
		}
		return fb, shown
	}
	// The first start resets the vault of an unconfirmed card (F10).
	fb, shown := start()
	vaultCalls()
	void.Take()
	d := fb.Card.Display()
	w, g := d.Asks()
	if err := d.Confirm(strings.Fields(shown.VaultPassphrase)[w-1], strings.Split(shown.RecoveryKey, "-")[g-1]); err != nil {
		t.Fatalf("kept confirm: %v", err)
	}
	if fb.Card.Hold() != nil || firstboot.TakeNote(fb.Card) != string(firstboot.ErrKept) {
		t.Fatal("kept did not latch with its line")
	}
	for round := 0; round < 2; round++ {
		for i := 0; i < 2; i++ {
			if err := fb.Again(); !errors.Is(err, firstboot.ErrKeptHold) {
				t.Fatalf("round %d rerun %d: %v", round, i, err)
			}
			if fb.Card.Display() != nil && round > 0 {
				t.Fatal("a restarted kept step shows a card")
			}
		}
		if calls := vaultCalls(); len(calls) != 0 || void.Take() {
			t.Fatalf("round %d: the vault was called (%v) or the codes voided", round, calls)
		}
		fb, _ = start() // a restart, keeper factors unchanged
	}
	if calls := vaultCalls(); len(calls) != 0 || void.Take() {
		t.Fatalf("the last restart called the vault (%v) or voided the codes", calls)
	}
	if n := len(keeper.calls); n != 1 {
		t.Fatalf("the keeper was handed %d cards, want the one confirm", n)
	}
}
