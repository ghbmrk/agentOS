package main

import (
	"bytes"
	"fmt"
	"strconv"
)

// IMG-seccomp-at-boot-fu item 2 (#6890): agentosd proves its own seccomp
// filters at every start, not only on hostcheck boots. The image build
// counts the filters systemd loads into each service (mkosi.finalize's
// model of systemd 257.13) and writes them to seccompUnits, in /usr, which
// dm-verity keeps as built; agentosd compares its own /proc/self/status
// with the count for its unit, refuses to start on anything else, and says
// so on STATUS while it runs.
const (
	seccompUnits  = "/usr/lib/agentos/seccomp-units"
	seccompStatus = "/proc/self/status"
	seccompUnit   = "agentosd.service"
)

// seccompLine is STATUS's line for a start under the built filters.
const seccompLine = "System call filter: on, as the image was built (%d filters)."

// seccompNote is main's STATUS note for agentosd's own filters: the
// line seccompSelf gives through read, or, when it refuses, fatal with its
// error, so the start stops naming what it found.
func seccompNote(read func(string) ([]byte, error), fatal func(...any)) func() string {
	line, err := seccompSelf(read)
	if err != nil {
		fatal(err)
	}
	return func() string { return line }
}

// seccompSelf reads this process's seccomp mode and filter count, and the
// count the build listed for agentosd.service, through read; it returns
// STATUS's line when they agree (mode 2, the listed count), and an error
// naming what it found otherwise, which stops the start.
func seccompSelf(read func(string) ([]byte, error)) (string, error) {
	units, err := read(seccompUnits)
	if err != nil {
		return "", fmt.Errorf("agentosd: cannot read the image's seccomp list: %w", err)
	}
	want, ok := seccompListed(units)
	if !ok {
		return "", fmt.Errorf("agentosd: %s lists no filter count for %s", seccompUnits, seccompUnit)
	}
	status, err := read(seccompStatus)
	if err != nil {
		return "", fmt.Errorf("agentosd: cannot read my seccomp state: %w", err)
	}
	mode, filters := seccompField(status, "Seccomp:"), seccompField(status, "Seccomp_filters:")
	if mode != "2" || filters != strconv.Itoa(want) {
		return "", fmt.Errorf("agentosd: not under my seccomp filters: Seccomp %q, Seccomp_filters %q in %s; "+
			"the image was built for Seccomp 2 and %d filters (%s)", mode, filters, seccompStatus, want, seccompUnits)
	}
	return fmt.Sprintf(seccompLine, want), nil
}

// seccompListed is the count units gives agentosd.service, from its
// "<service> <filters>" lines; false when no line names it with a count.
func seccompListed(units []byte) (int, bool) {
	for _, l := range bytes.Split(units, []byte("\n")) {
		f := bytes.Fields(l)
		if len(f) == 2 && string(f[0]) == seccompUnit {
			n, err := strconv.Atoi(string(f[1]))
			return n, err == nil && n > 0
		}
	}
	return 0, false
}

// seccompField is the value of status's line that starts with name, or ""
// when no line does.
func seccompField(status []byte, name string) string {
	for _, l := range bytes.Split(status, []byte("\n")) {
		if v, ok := bytes.CutPrefix(l, []byte(name)); ok {
			return string(bytes.TrimSpace(v))
		}
	}
	return ""
}
