package main

// REQ: HW-5a, A8

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/ghbmrk/agentos/broker/bootrefusal"
	"github.com/ghbmrk/agentos/broker/tpmseal"
	"github.com/ghbmrk/agentos/broker/tpmseal/swtpm"
)

// IMG-boot-inputs-signed (#6908): enrollment approves the boot it runs on
// only when the firmware's event log shows the image's command line, read
// from the verified /usr; on an edited one it makes no store.
func TestEnrollRefusesAnEditedCommandLine(t *testing.T) {
	for _, line := range []string{cmdlineA + " init=/bin/sh", "quiet usrhash=" + hashA + ` initrd=\agentos\initrd`} {
		b := newBox(t)
		b.boot(line, "initrd-A")
		if err := enroll(b.c, b.sw.TPM()); !errors.Is(err, tpmseal.ErrBootPath) {
			t.Fatalf("%s: got %v, want ErrBootPath", line, err)
		}
		if _, err := os.Stat(b.c.storePath()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: a store was made: %v", line, err)
		}
	}
	for _, missing := range []func(c *config){
		func(c *config) { c.eventLog = filepath.Join(t.TempDir(), "none") },
		func(c *config) { c.bootCmdline = filepath.Join(t.TempDir(), "none") },
	} {
		b := newBox(t)
		missing(&b.c)
		if err := enroll(b.c, b.sw.TPM()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("an unreadable boot input: got %v", err)
		}
	}
}

// On the box, enrollment reads the image's command line on /usr and the
// kernel's copy of the event log.
func TestBootInputDefaults(t *testing.T) {
	c, err := parse([]string{"-state", "/s", "-anchor-dir", "/k/a", "-log", "/k/l", "-kernel-uid", "980", "-kernel-gid", "980",
		"-passphrase-file", "/p", "-recovery-file", "/r"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if c.bootCmdline != "/usr/lib/agentos/boot-cmdline" || c.eventLog != "/sys/kernel/security/tpm0/binary_bios_measurements" {
		t.Fatalf("boot inputs %q, %q", c.bootCmdline, c.eventLog)
	}
}

// Setup's hand-off answers why enrollment would refuse the boot before it
// takes the card's factors, and writes none (#6908): bootrefusal's word
// for Secure Boot off, and its word for a start-up that is not the image's.
// The setup page maps each word to its bootrefusal sentence in
// broker/localui (sub B's lane), which this test does not reach.
func TestTakeFactorsRefusesABootEnrollmentWould(t *testing.T) {
	for _, c := range []struct {
		log  []byte
		word string
	}{
		{swtpm.BootLog(cmdlineA, "initrd-A", 0), bootrefusal.WordSecureBootOff},
		{swtpm.BootLog(cmdlineA+" init=/bin/sh", "initrd-A", 1), bootrefusal.WordStartupNotOurs},
		{[]byte("not a log"), bootrefusal.WordStartupNotOurs},
	} {
		b := newSetupBox(t)
		noErr(t, os.WriteFile(b.c.eventLog, c.log, 0o600))
		var out, errw bytes.Buffer
		if code := takeFactorsMain(b.c, bytes.NewReader(setupRequestFor(newCard(t), b.fp)), &out, &errw); code != 1 || out.String() != c.word+"\n" {
			t.Fatalf("%s: exit %d, answer %q, journal %q", c.word, code, out.String(), errw.String())
		}
		for _, f := range []string{passphraseFile, recoveryFile} {
			if _, err := os.Stat(filepath.Join(b.c.setupDir, f)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s: %s written: %v", c.word, f, err)
			}
		}
	}
	b := newSetupBox(t)
	b.c.eventLog = filepath.Join(t.TempDir(), "none")
	if err := takeFactors(b.c, bytes.NewReader(setupRequestFor(newCard(t), b.fp))); !errors.Is(err, os.ErrNotExist) || takeWord(err) != "" {
		t.Fatalf("no event log: %v", err)
	}
}
