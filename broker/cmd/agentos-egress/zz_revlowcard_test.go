package main

// REQ: REC-4, CH-3

import (
	"errors"
	"net/http"
	"testing"

	"github.com/ghbmrk/agentos/broker/recovery"
)

// #4402 finding 5: a begin the vault process refuses (a wrong code, a
// recovery key that does not open the drive, a wrong passphrase, an ID
// the page already cancelled) leaves the waiting rotation held, so its
// own commit still lands.
func TestRefusedBeginKeepsPending(t *testing.T) {
	other, err := recovery.NewRecoveryKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	buried := newRotationID()
	refusals := []struct {
		name string
		body func(x *cardRig) map[string]any
	}{
		{"wrong code", func(x *cardRig) map[string]any {
			return map[string]any{"code": "000000", "parts": []string{"setup"}}
		}},
		{"wrong recovery key", func(x *cardRig) map[string]any {
			return map[string]any{"recovery": other.Text(), "parts": []string{"setup"}}
		}},
		{"malformed recovery key", func(x *cardRig) map[string]any {
			return map[string]any{"recovery": "SYNTH-NOT-A-KEY", "parts": []string{"setup"}}
		}},
		{"wrong passphrase", func(x *cardRig) map[string]any {
			return map[string]any{"code": x.next(), "passphrase": "synthetic wrong words", "parts": []string{"passphrase"}}
		}},
		{"buried id", func(x *cardRig) map[string]any {
			if code, _ := x.call("POST", "/rotate/cancel", map[string]any{"id": buried}); code != http.StatusGone {
				t.Fatalf("early cancel: %d", code)
			}
			return map[string]any{"id": buried, "code": x.next(), "parts": []string{"setup"}}
		}},
	}
	for _, r := range refusals {
		x := newCardRig(t)
		x.open(t)
		if code, out := x.begin(t, map[string]any{"code": x.next(), "parts": []string{"setup"}}); code != http.StatusOK {
			t.Fatalf("begin A: %d %v", code, out)
		}
		a := x.id
		body := r.body(x)
		if _, ok := body["id"]; !ok {
			body["id"] = newRotationID() // a well-formed ID, so the refusal is the proof's
		}
		if code, out := x.call("POST", "/rotate/begin", body); code == http.StatusOK {
			t.Fatalf("%s: begin B accepted: %v", r.name, out)
		}
		next := nextSetup(t)
		next.ID = a
		if code, out := x.commit(t, next); code != http.StatusOK {
			t.Fatalf("%s: A's commit after a refused begin: %d %v", r.name, code, out)
		}
		if got := x.stored(t, x.rk); got.SetupSecret != next.SetupSecret {
			t.Fatalf("%s: A's commit did not land", r.name)
		}
	}
}

// An authorized begin replaces the waiting rotation: the earlier one is
// cancelled (its Pending lapses, wiping its copy of the typed passphrase),
// its commit answers gone, and the new one's lands.
func TestAuthorizedBeginReplacesPending(t *testing.T) {
	x := newCardRig(t)
	x.open(t)
	a := newRotationID()
	pa, err := x.c.beginRotation(rotateBegin{ID: a, Code: x.next(), Parts: []string{"setup"}})
	if err != nil {
		t.Fatal("begin A:", err)
	}
	if code, _ := x.begin(t, map[string]any{"recovery": x.rk.Text(), "parts": []string{"setup"}}); code != http.StatusOK {
		t.Fatal("begin B")
	}
	late := nextSetup(t)
	late.ID = a
	if code, _ := x.commit(t, late); code != http.StatusGone {
		t.Fatalf("A's commit after an authorized begin: %d", code)
	}
	// Called directly, A's own Pending is spent: a replaced rotation that
	// was only overwritten, not cancelled, would commit here.
	x.c.rot.mu.Lock()
	box := x.c.rot.box
	x.c.rot.mu.Unlock()
	if _, err := pa.Commit(box, recovery.Card{SetupSecret: late.SetupSecret, SetupCode: late.SetupCode}, x.clk.now()); !errors.Is(err, recovery.ErrPendingLapsed) {
		t.Fatalf("the replaced rotation was not cancelled: %v", err)
	}
	next := nextSetup(t)
	if code, out := x.commit(t, next); code != http.StatusOK {
		t.Fatalf("B's commit: %d %v", code, out)
	}
	if got := x.stored(t, x.rk); got.SetupSecret != next.SetupSecret {
		t.Fatal("B's commit did not land")
	}
}
