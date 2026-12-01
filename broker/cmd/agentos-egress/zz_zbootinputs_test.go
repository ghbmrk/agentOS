package main

// REQ: HW-5a, A8

import (
	"errors"
	"testing"

	"github.com/ghbmrk/agentos/broker/bootrefusal"
	"github.com/ghbmrk/agentos/broker/tpmseal"
	"github.com/ghbmrk/agentos/broker/tpmseal/swtpm"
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
		if !r.noted(bootrefusal.StartupNotOurs) || r.noted(noteKeepTrustedFailed) || r.noted("init=") {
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
	if _, err := r.c.trust(r.code(), ""); err != errStartupNotOurs {
		t.Fatalf("trust on an edited command line: %v", err)
	}
	if r.tpmSlots(t) != 0 {
		t.Fatal("trust on an edited command line made a tpm slot")
	}
}

// bootSBOff is a boot of the image's command line with Secure Boot off.
func bootSBOff(s *swtpm.TPM) {
	s.Reboot()
	opts := swtpm.UTF16(fullCmdline("usrhash=aaaa quiet"))
	off := swtpm.Variable("SecureBoot", []byte{0})
	s.LogEvent(4, 0x80000003, []byte("systemd-boot and vmlinuz"), nil)
	s.LogEvent(7, 0x80000001, off, off)
	s.LogEvent(12, 0xd, opts, opts)
	s.LogEvent(9, 0x6, []byte("initrd-A"), swtpm.Tagged(0x8f3b22ec, "Linux initrd"))
}

// Secure Boot off has its own reason, which the owner can act on, on both
// the unlock's "keep" and the Wi-Fi page's trust.
func TestSecureBootOffIsNamedToTheOwner(t *testing.T) {
	r := newPCRig(t)
	r.unknownHostUnlock(t)
	if _, err := r.c.trust(r.code(), ""); err != nil {
		t.Fatal(err)
	}
	bootSBOff(r.tpm)
	r.start(t, r.tpm)
	r.clk.add(MinAttemptGap)
	tk, err := r.c.unlock(goodPass)
	if err != nil {
		t.Fatal(err)
	}
	r.notes = nil
	if kept, err := r.c.confirmKeep(tk, r.code(), true); err != nil || kept {
		t.Fatalf("keep trusted gave %v, %v", kept, err)
	}
	if !r.noted(bootrefusal.SecureBootOff) || r.noted(bootrefusal.StartupNotOurs) || r.noted(noteKeepTrustedFailed) {
		t.Fatalf("notes %q", r.notes)
	}

	r = newPCRig(t)
	bootSBOff(r.tpm)
	r.start(t, r.tpm)
	r.unknownHostUnlock(t)
	if _, err := r.c.trust(r.code(), ""); err != errSecureBootOff {
		t.Fatalf("trust with Secure Boot off: %v", err)
	}
	if r.tpmSlots(t) != 0 {
		t.Fatal("trust with Secure Boot off made a tpm slot")
	}
	if bootRefusal(errors.New("other")) != nil {
		t.Fatal("another error read as a boot refusal")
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
