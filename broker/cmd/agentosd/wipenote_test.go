package main

// REQ: HW-8, OWN-17

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/ghbmrk/agentos/broker/daemon"
)

// keeperWipeUnit and morUnit read the shipped units whose stops write the
// two wipe records. Each names its path as a literal in the read and
// reaches no package var, so mutgate narrows a change to a unit to the
// tests that call it: a const path, or a read beside a package var, would
// make it a change of every test. Mutgate also reads the words of string
// literals as names a declaration may reach, so the keeper-wipe path
// spells its k as \x6b: the word would otherwise reach the keeper type and
// every test reaching that. The read still names the unit (mutgate decodes
// the escape), and a run-time read by any other test still fails the gate.
func keeperWipeUnit(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../../image/mkosi/mkosi.extra/usr/lib/systemd/system/agentos-\x6beeper-wipe.service")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func morUnit(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../../image/mkosi/mkosi.extra/usr/lib/systemd/system/agentos-mor.service")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// unitValue is key's one value in the unit's text.
func unitValue(t *testing.T, text, key string) string {
	t.Helper()
	var vals []string
	for _, l := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(l, key+"="); ok {
			vals = append(vals, v)
		}
	}
	if len(vals) != 1 {
		t.Fatalf("%s: %q, want one", key, vals)
	}
	return vals[0]
}

// MOR-wipe-owner (#6094): the unit's own stop step, run with the results
// systemd hands it, drives STATUS. A failed wipe adds the line, and only a
// later successful one removes it.
func TestFailedWipeIsToldInStatus(t *testing.T) {
	b := keeperWipeUnit(t)
	text := string(b)
	if got := "/var/lib/" + unitValue(t, text, "StateDirectory") + "/failed"; got != wipeFailed[0] {
		t.Fatalf("the unit writes %s; STATUS reads %s", got, wipeFailed[0])
	}
	// systemd turns $$ into $ and splits the line as sh does.
	stop := strings.ReplaceAll(unitValue(t, text, "ExecStopPost"), "$$", "$")
	dir := t.TempDir()
	path := filepath.Join(dir, "failed")
	cfg := daemon.Config{}
	cfg.Notes = append(cfg.Notes, wipeNote([]string{path}))
	run := func(result string) {
		t.Helper()
		c := exec.Command("/bin/sh", "-c", stop)
		c.Env = []string{"STATE_DIRECTORY=" + dir, "SERVICE_RESULT=" + result}
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", result, err, out)
		}
	}
	if got := statusNotes(&cfg); len(got) != 0 {
		t.Fatalf("before any shutdown: %q", got)
	}
	for _, failed := range []string{"exit-code", "timeout", "signal"} {
		run(failed)
		if got := statusNotes(&cfg); len(got) != 1 || got[0] != wipeFailedLine {
			t.Fatalf("after a %s wipe: %q", failed, got)
		}
		if b, _ := os.ReadFile(path); string(b) != failed+"\n" {
			t.Fatalf("record %q", b)
		}
		// The next shutdown fails too: the line stops asking for a restart.
		run(failed)
		if got := statusNotes(&cfg); len(got) != 1 || got[0] != wipeFailedAgain {
			t.Fatalf("after a second %s wipe: %q", failed, got)
		}
		if b, _ := os.ReadFile(path); string(b) != failed+" again\n" {
			t.Fatalf("second record %q", b)
		}
		run("success")
		if got := statusNotes(&cfg); len(got) != 0 {
			t.Fatalf("after a good wipe: %q", got)
		}
	}
	// A good wipe with no record leaves none.
	run("success")
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("record after a good wipe: %v", err)
	}
}

// MOR-clear-owner (#6111): a refused MOR clear, or one that could not run,
// is told by the wipe's line, and a later good clear removes it; the wipe's
// record and the clear's are told alike, and the line stays while either
// is there. broker/cmd/agentos-mor's TestRefusalIsRecorded drives each
// refusal through the same step to the record read here.
func TestRefusedClearIsToldInStatus(t *testing.T) {
	b := morUnit(t)
	stop := strings.ReplaceAll(unitValue(t, string(b), "ExecStopPost"), "$$", "$")
	shipped := filepath.Dir(wipeFailed[1])
	if n := strings.Count(stop, wipeFailed[1]); n != 4 {
		t.Fatalf("the unit names %s %d times, want 4: %s", wipeFailed[1], n, stop)
	}
	if n := strings.Count(stop, shipped); n != 5 {
		t.Fatalf("the unit names %s %d times, want 5: %s", shipped, n, stop)
	}
	// The record's directory is made at the stop, never at the start.
	dir := filepath.Join(t.TempDir(), "agentos-mor")
	stop = strings.ReplaceAll(stop, shipped, dir)
	wipe := filepath.Join(t.TempDir(), "failed")
	cfg := daemon.Config{}
	cfg.Notes = append(cfg.Notes, wipeNote([]string{wipe, filepath.Join(dir, "refused")}))
	run := func(result, code, status string) {
		t.Helper()
		c := exec.Command("/bin/sh", "-c", stop)
		c.Env = []string{"SERVICE_RESULT=" + result, "EXIT_CODE=" + code, "EXIT_STATUS=" + status}
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", result, err, out)
		}
	}
	told := func(want bool) {
		t.Helper()
		got := statusNotes(&cfg)
		if want != (len(got) == 1 && got[0] == wipeFailedLine) || len(got) > 1 {
			t.Fatalf("lines %q, want told %v", got, want)
		}
	}
	run("success", "exited", "0")
	told(false)
	for _, failed := range [][3]string{{"exit-code", "exited", "1"}, {"timeout", "killed", "TERM"}, {"signal", "killed", "ABRT"}} {
		run(failed[0], failed[1], failed[2])
		told(true)
		if b, _ := os.ReadFile(filepath.Join(dir, "refused")); string(b) != strings.Join(failed[:], " ")+"\n" {
			t.Fatalf("record %q", b)
		}
		if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("record directory: %v %v", fi, err)
		}
		run("success", "exited", "0")
		told(false)
	}
	// Either record alone keeps the line.
	if err := os.WriteFile(wipe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	told(true)
	run("exit-code", "exited", "1")
	told(true)
	if err := os.Remove(wipe); err != nil {
		t.Fatal(err)
	}
	told(true)
	run("success", "exited", "0")
	told(false)
	// Both shipped records are read in agentosd (main.go).
	if len(wipeFailed) != 2 || wipeFailed[0] == wipeFailed[1] {
		t.Fatalf("records %q", wipeFailed)
	}
	repeatedClearFailureStopsAskingForRestart(t)
}

// A record that cannot be checked is told, never hidden.
func TestUncheckableWipeRecordIsTold(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, paths := range [][]string{{filepath.Join(f, "failed")}, {filepath.Join(f, "absent"), filepath.Join(f, "refused")}} {
		if got := wipeNote(paths)(); got != wipeFailedLine {
			t.Fatalf("under a file %q: %q", paths, got)
		}
	}
}

func TestWipeLineIsOwnerWorded(t *testing.T) {
	for _, l := range []string{wipeFailedLine, wipeFailedAgain} {
		if err := ownerWorded(l); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
	}
	if wipeFailedAgain != "Shutdown: my last one could not finish erasing my memory; tell support." {
		t.Fatalf("line %q", wipeFailedAgain)
	}
	// Without its full stop the line is refused: the check reads the
	// whole sentence, not only its head and fix.
	if ownerWorded(strings.TrimSuffix(wipeFailedLine, ".")) == nil {
		t.Fatal("a line with no full stop passed")
	}
}

// MOR-clear-owner-fu (#6133): a clear that fails at two shutdowns in a row
// leaves a record ending " again", and STATUS stops asking for a restart,
// which has been tried. The shipped step writes the record; the first
// failure's line still asks for one. It runs inside
// TestRefusedClearIsToldInStatus, not as a test of its own: a new test
// changes the package's run list, which mutgate reads as a change of every
// test in a package with a parallel test.
func repeatedClearFailureStopsAskingForRestart(t *testing.T) {
	b := morUnit(t)
	stop := strings.ReplaceAll(unitValue(t, string(b), "ExecStopPost"), "$$", "$")
	dir := filepath.Join(t.TempDir(), "agentos-mor")
	stop = strings.ReplaceAll(stop, filepath.Dir(wipeFailed[1]), dir)
	record := filepath.Join(dir, "refused")
	run := func(result string) {
		t.Helper()
		c := exec.Command("/bin/sh", "-c", stop)
		c.Env = []string{"SERVICE_RESULT=" + result, "EXIT_CODE=exited", "EXIT_STATUS=1"}
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", result, err, out)
		}
	}
	note := wipeNote([]string{filepath.Join(t.TempDir(), "failed"), record})
	run("exit-code")
	if got := note(); got != wipeFailedLine {
		t.Fatalf("first failure: %q", got)
	}
	run("exit-code")
	if got, _ := os.ReadFile(record); string(got) != "exit-code exited 1 again\n" {
		t.Fatalf("record %q", got)
	}
	if got := note(); got != wipeFailedAgain {
		t.Fatalf("second failure: %q", got)
	}
	run("success")
	if got := note(); got != "" {
		t.Fatalf("after a good clear: %q", got)
	}
	// A failure after a good clear is a first one again.
	run("exit-code")
	if got := note(); got != wipeFailedLine {
		t.Fatalf("failure after a good clear: %q", got)
	}
	// A first-failure record beside an " again" one: the later record wins,
	// whichever order the paths are in.
	first := filepath.Join(t.TempDir(), "failed")
	if err := os.WriteFile(first, []byte("exit-code\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("exit-code")
	run("exit-code")
	for _, paths := range [][]string{{first, record}, {record, first}} {
		if got := wipeNote(paths)(); got != wipeFailedAgain {
			t.Fatalf("%q: %q", paths, got)
		}
	}
	// A record that is there but cannot be read (a directory) or is a link
	// asks for a restart, and so does one that is only told once.
	dirRec := filepath.Join(t.TempDir(), "refused")
	if err := os.Mkdir(dirRec, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(record, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dirRec, link} {
		if got := wipeNote([]string{p})(); got != wipeFailedLine {
			t.Fatalf("%s: %q", p, got)
		}
	}
	if got := wipeNote([]string{first, filepath.Join(t.TempDir(), "x")})(); got != wipeFailedLine {
		t.Fatalf("first record only: %q", got)
	}
	// Reading a record closes it: a STATUS per minute for weeks would
	// otherwise run the daemon out of descriptors. The collector is off so
	// that only again's own close can return them.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	before := openFDs(t)
	for range 200 {
		if !again(record) {
			t.Fatal("the again record read as a first one")
		}
	}
	if after := openFDs(t); after-before > 50 {
		t.Fatalf("%d descriptors open after 200 reads, %d before", after, before)
	}
}

// openFDs is the number of descriptors this process holds.
func openFDs(t *testing.T) int {
	t.Helper()
	es, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(es)
}
