package main

// REQ: HW-5a, A8

import (
	"errors"
	"testing"

	"github.com/ghbmrk/agentos/broker/tpmseal"
)

// IMG-boot-inputs-signed (#6908): "Keep this PC trusted" approves a
// changed boot path only when its event log shows the image's command
// line. A boot that dropped or added a word is unlocked by the owner's
// proof as before, but never approved, so the next restart on it stays
// locked; trust is refused on it too.
func TestKeepTrustedRefusesAnEditedCommandLine(t *testing.T) {
	for _, line := range []string{"usrhash=bbbb quiet init=/bin/sh", "usrhash=bbbb"} {
		r := newPCRig(t)
		r.unknownHostUnlock(t)
		if _, err := r.c.trust(r.code(), ""); err != nil {
			t.Fatal(err)
		}
		edited := func() { bootPC(r.tpm, "initrd-A", line) }
		edited()
		r.start(t, r.tpm)
		r.clk.add(MinAttemptGap)
		tk, err := r.c.unlock(goodPass)
		if err != nil {
			t.Fatal(err)
		}
		r.notes = nil
		if kept, err := r.c.confirmKeep(tk, r.code(), true); err != nil || kept {
			t.Fatalf("%s: keep trusted gave %v, %v", line, kept, err)
		}
		if !r.noted(noteKeepTrustedFailed) {
			t.Fatalf("%s: notes %q", line, r.notes)
		}
		edited()
		r.start(t, r.tpm)
		if r.phase() != locked {
			t.Fatalf("%s: the edited boot unlocked unattended", line)
		}
	}
	r := newPCRig(t)
	bootPC(r.tpm, "initrd-A", "usrhash=aaaa quiet init=/bin/sh")
	r.start(t, r.tpm)
	r.unknownHostUnlock(t)
	if _, err := r.c.trust(r.code(), ""); err == nil {
		t.Fatal("trust approved an edited command line")
	}
	if r.tpmSlots(t) != 0 {
		t.Fatal("trust on an edited command line made a tpm slot")
	}
}

// The host reads its boot inputs through h.boot, and an error there
// approves nothing.
func TestApprovalNeedsTheBootInputs(t *testing.T) {
	r := newPCRig(t)
	r.unknownHostUnlock(t)
	h := r.c.host.(*tpmHost)
	h.boot = func() (tpmseal.Boot, error) { return tpmseal.Boot{}, errors.New("no event log") }
	if _, err := r.c.trust(r.code(), ""); err == nil {
		t.Fatal("trust without the boot inputs")
	}
	if r.tpmSlots(t) != 0 {
		t.Fatal("trust without the boot inputs made a tpm slot")
	}
}
