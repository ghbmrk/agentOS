package main

// REQ: KRN-2

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/ghbmrk/agentos/broker/daemon"
)

// IMG-seccomp-at-boot-fu item 2 (#6890): agentosd reads its own seccomp
// state at start, refuses to start when it is not the one the image was
// built with, and says on STATUS that it runs under it.

// seccompFiles is a read over the build's list and this process's status.
func seccompFiles(units, status string) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		switch {
		case name == "/usr/lib/agentos/seccomp-units" && units != "-":
			return []byte(units), nil
		case name == "/proc/self/status" && status != "-":
			return []byte(status), nil
		}
		return nil, fmt.Errorf("open %s: %w", name, fs.ErrNotExist)
	}
}

const seccompList = "agentos-egress.service 28\nagentosd.service 3\nsystemd-journald.service 17\n"

func seccompStatusText(mode, filters string) string {
	return "Name:\tagentosd\nNoNewPrivs:\t1\nSeccomp:\t" + mode + "\nSeccomp_filters:\t" + filters + "\nSpeculation_Store_Bypass:\tthread vulnerable\n"
}

func TestAFilteredStartShowsItsFiltersOnStatus(t *testing.T) {
	var fatal []any
	cfg := daemon.Config{}
	cfg.Notes = append(cfg.Notes, seccompNote(seccompFiles(seccompList, seccompStatusText("2", "3")), func(v ...any) { fatal = append(fatal, v...) }))
	if fatal != nil {
		t.Fatalf("a filtered start stopped: %v", fatal)
	}
	want := "System call filter: on, as the image was built (3 filters)."
	if got := statusNotes(&cfg); len(got) != 1 || got[0] != want {
		t.Fatalf("STATUS notes %q, want %q", got, want)
	}
	// STATUS keeps every character of it, in one short sentence with one head.
	if strings.IndexFunc(want, notPlain) >= 0 || len(want) > 100 || strings.Count(want, ": ") != 1 {
		t.Fatalf("%q is not a plain STATUS line", want)
	}
}

func TestAStartNotUnderItsFiltersStops(t *testing.T) {
	for name, c := range map[string]struct{ units, status, why string }{
		"unfiltered":       {seccompList, seccompStatusText("0", "0"), `Seccomp "0", Seccomp_filters "0"`},
		"strict mode":      {seccompList, seccompStatusText("1", "0"), `Seccomp "1", Seccomp_filters "0"`},
		"a filter fewer":   {seccompList, seccompStatusText("2", "2"), `Seccomp "2", Seccomp_filters "2"`},
		"a filter more":    {seccompList, seccompStatusText("2", "4"), `Seccomp "2", Seccomp_filters "4"`},
		"no count shown":   {seccompList, "Name:\tagentosd\nSeccomp:\t2\n", `Seccomp "2", Seccomp_filters ""`},
		"no mode shown":    {seccompList, "Name:\tagentosd\nSeccomp_filters:\t3\n", `Seccomp "", Seccomp_filters "3"`},
		"no status":        {seccompList, "-", "cannot read my seccomp state: open /proc/self/status"},
		"no list":          {"-", seccompStatusText("2", "3"), "cannot read the image's seccomp list: open /usr/lib/agentos/seccomp-units"},
		"not listed":       {"agentos-egress.service 28\nxagentosd.service 3\n", seccompStatusText("2", "3"), "lists no filter count for agentosd.service"},
		"a count of zero":  {"agentosd.service 0\n", seccompStatusText("2", "0"), "lists no filter count"},
		"not a count":      {"agentosd.service three\n", seccompStatusText("2", "3"), "lists no filter count"},
		"a line too long":  {"agentosd.service 3 extra\n", seccompStatusText("2", "3"), "lists no filter count"},
		"listed elsewhere": {"agentosd.service\n3\n", seccompStatusText("2", "3"), "lists no filter count"},
	} {
		t.Run(name, func(t *testing.T) {
			var fatal []any
			note := seccompNote(seccompFiles(c.units, c.status), func(v ...any) { fatal = append(fatal, v...) })
			if len(fatal) != 1 {
				t.Fatalf("fatal %v, want one error", fatal)
			}
			err, _ := fatal[0].(error)
			if err == nil || !strings.HasPrefix(err.Error(), "agentosd: ") || !strings.Contains(err.Error(), c.why) {
				t.Fatalf("error %v, want one naming %q", fatal[0], c.why)
			}
			if strings.Contains(c.why, "Seccomp_filters") && !strings.Contains(err.Error(), "built for Seccomp 2 and 3 filters") {
				t.Fatalf("error %v does not name what the image was built for", err)
			}
			if strings.HasPrefix(c.why, "cannot read") && !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("error %v does not wrap the read's", err)
			}
			if got := note(); got != "" {
				t.Fatalf("a refused start's note %q", got)
			}
		})
	}
}

// The first line naming the unit is its count, and a line for another
// unit, or one a field longer, is not.
func TestTheCountIsTheCoreLine(t *testing.T) {
	for units, want := range map[string]int{ // 0: none
		"agentosd.service 3\nagentosd.service 5\n":      3,
		"agentosd.service 7":                            7,
		"x 1\n agentosd.service\t12 \n":                 12,
		"agentosd.service 4 x\nagentosd.service 9\n":    9,
		"agentosd.service.d 3\nagentosd.service 6\n":    6,
		"agentosd.service -1\nagentosd.service 2\n":     0,
		"agentos-egress.service 28\nagentosd.service 1": 1,
	} {
		if n, ok := seccompListed([]byte(units)); ok != (want > 0) || ok && n != want {
			t.Fatalf("%q: %d %v, want %d", units, n, ok, want)
		}
	}
	if got := seccompField([]byte("Seccomp_filters:\t3\nSeccomp:\t2\n"), "Seccomp:"); got != "2" {
		t.Fatalf("Seccomp %q", got)
	}
}

// main puts the note in STATUS at its start, before its flags parse and
// so before agentosd writes anything, through the real files and log.Fatal.
func TestMainChecksItsFiltersFirst(t *testing.T) {
	stmts, run := mainStatements(t)
	const wiring = "cfg.Notes = append(cfg.Notes, seccompNote(os.ReadFile, log.Fatal))"
	at, sweep := -1, -1
	for i, s := range stmts {
		switch {
		case s == wiring:
			at = i
		case strings.Contains(s, "seccompNote("):
			t.Fatalf("main also builds a seccomp note at statement %d: %s", i, s)
		case strings.HasPrefix(s, "sweepInboxTemps("):
			sweep = i
		}
	}
	if at < 0 || sweep < 0 || at > sweep || at > run || stmts[at+1] != "flag.Parse()" {
		t.Fatalf("main's seccomp note at statement %d, its first write at %d, daemon.Run at %d", at, sweep, run)
	}
}
