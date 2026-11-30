package main

// REQ: HW-5a, A8

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/ghbmrk/agentos/broker/tpmseal"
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
