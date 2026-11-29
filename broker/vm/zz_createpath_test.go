package vm

// REQ: RES-2, RES-4

import (
	"bytes"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/admission"
	"github.com/ghbmrk/agentos/broker/cgroup"
)

// These pin what the create path and its helpers promise beyond the
// create-tail test (#1712), each where only a planted fault or a direct
// look at the manager's state can tell (mutgate on #6609).

// Open refuses a config without a runtime or admission, and fills in
// each default it documents.
func TestOpenRefusesNoRuntimeAndFillsDefaults(t *testing.T) {
	e := newEnv(t, 4096)
	for name, cfg := range map[string]Config{
		"no runtime": func() Config { c := e.cfg; c.StateDir = filepath.Join(t.TempDir(), "s"); c.Runtime = nil; return c }(),
		"no admit":   func() Config { c := e.cfg; c.StateDir = filepath.Join(t.TempDir(), "s"); c.Admit = nil; return c }(),
	} {
		if _, err := Open(bg, cfg); err == nil {
			t.Errorf("%s: Open succeeded", name)
		}
	}
	cfg := e.cfg
	cfg.StateDir = filepath.Join(t.TempDir(), "s")
	cfg.FreeBytes = nil
	m, err := Open(bg, cfg)
	must(t, err)
	if m.cfg.MachineDiskBytes != 8<<30 || m.cfg.MaxLayerBytes != 8<<30 {
		t.Errorf("disk defaults %d, %d; want 8 GiB each", m.cfg.MachineDiskBytes, m.cfg.MaxLayerBytes)
	}
	if m.cfg.KillTimeout != 10*time.Second {
		t.Errorf("KillTimeout default %v, want 10s", m.cfg.KillTimeout)
	}
	if m.cfg.DiskReserveBytes != 2<<30 {
		t.Errorf("DiskReserveBytes default %d, want 2 GiB", m.cfg.DiskReserveBytes)
	}
	if m.cfg.FreeBytes == nil {
		t.Error("FreeBytes left nil")
	}
}

// A create returns its seed's disk hold once the machine has started.
func TestCreateReturnsItsSeedHold(t *testing.T) {
	e := newEnv(t, 4096)
	if _, err := e.m.CreateSeeded(bg, "a1", Spec{Image: "base", Class: admission.Experiment, MemMB: 500, Label: Private}, map[string][]byte{"seed": []byte("hello")}); err != nil {
		t.Fatal(err)
	}
	e.m.diskMu.Lock()
	held := e.m.diskHeld
	e.m.diskMu.Unlock()
	if held != 0 {
		t.Fatalf("%d bytes still held after the create", held)
	}
}

// A hold released twice is released once; a hold grown by nothing asks
// nothing of the disk, so a failing free-space read does not fail it.
func TestDiskHoldReleaseOnceAndEmptyGrow(t *testing.T) {
	e := newEnv(t, 4096)
	h, err := e.m.reserveDisk(100)
	must(t, err)
	h.release()
	h.release()
	if e.m.diskHeld != 0 {
		t.Fatalf("held %d after a double release, want 0", e.m.diskHeld)
	}
	e.m.cfg.FreeBytes = func(string) (int64, error) { return 0, errors.New("statfs fails") }
	h = &diskHold{m: e.m}
	for _, n := range []int64{0, -5} {
		if err := h.grow(n); err != nil {
			t.Errorf("grow(%d): %v", n, err)
		}
	}
	if e.m.diskHeld != 0 || h.n != 0 {
		t.Errorf("held %d, hold %d after empty grows; want 0", e.m.diskHeld, h.n)
	}
}

// A machine revoked while it was not running is revoked for that
// admission only: a later admission starts it.
func TestStaleRevokeDoesNotRefuseALaterAdmission(t *testing.T) {
	e := newEnv(t, 4096)
	e.create("a1", admission.Experiment, 500)
	must(t, e.m.Preempt("a1"))
	e.adm.Release("a1")
	must(t, e.m.Preempt("a1")) // not running: marked revoked
	if err := e.m.Resume(bg, "a1"); err != nil {
		t.Fatalf("resume after a stale revoke: %v", err)
	}
	if w, _ := e.m.Get("a1"); w.State != Running {
		t.Fatalf("state %v, want running", w.State)
	}
}

// reserve refuses an ID still in the table, though its directory is
// gone, and one whose directory is left on disk, though not in the table.
func TestReserveRefusesATakenOrLeftID(t *testing.T) {
	e := newEnv(t, 4096)
	var gapErr error
	e.m.createTailGap = func(id string) {
		_, gapErr = e.m.Create(bg, id, Spec{Image: "base", Class: admission.Experiment, MemMB: 500})
	}
	e.rt.failNext = errors.New("start fails")
	if _, err := e.m.Create(bg, "a1", Spec{Image: "base", Class: admission.Experiment, MemMB: 500}); err == nil {
		t.Fatal("create with a failing start succeeded")
	}
	if !errors.Is(gapErr, ErrExists) {
		t.Errorf("create of an ID still in the table: %v, want ErrExists", gapErr)
	}
	e.m.createTailGap = nil
	write(t, e.m.machineDir("b1"), "left", "x")
	if _, err := e.m.Create(bg, "b1", Spec{Image: "base", Class: admission.Experiment, MemMB: 500}); !errors.Is(err, ErrExists) {
		t.Errorf("create over a left directory: %v, want ErrExists", err)
	}
	if b, err := os.ReadFile(filepath.Join(e.m.machineDir("b1"), "left")); err != nil || string(b) != "x" {
		t.Errorf("the left directory changed: %q, %v", b, err)
	}
}

// Without a disk quota no machine is given a quota project.
func TestNoQuotaNoProject(t *testing.T) {
	e := newEnv(t, 4096)
	if mc := e.create("a1", admission.Experiment, 500); mc.Project != 0 {
		t.Fatalf("project %d without a quota", mc.Project)
	}
}

// A started machine has the overlay's work directory and its root mount
// point.
func TestStartMakesWorkAndRoot(t *testing.T) {
	e := newEnv(t, 4096)
	e.create("a1", admission.Experiment, 500)
	l := e.rt.launches[len(e.rt.launches)-1]
	for p, mode := range map[string]fs.FileMode{l.Work: 0o700, l.Root: 0o755} {
		fi, err := os.Stat(p)
		if err != nil || !fi.IsDir() || fi.Mode().Perm()&^mode != 0 {
			t.Errorf("%s: %v, %v; want a directory of at most %v", p, fi, err, mode)
		}
	}
}

// A start under way when a preemption begins boots nothing.
func TestStartUnderPreemptionBootsNothing(t *testing.T) {
	e := newEnv(t, 4096)
	e.create("a1", admission.Experiment, 500)
	mc := e.m.machines["a1"]
	mc.mu.Lock()
	defer mc.mu.Unlock()
	must(t, e.m.stopRuntime(bg, mc))
	n := len(e.rt.launches)
	mc.preempting.Store(true)
	defer mc.preempting.Store(false)
	if err := e.m.startFrom(bg, mc, keepLayer); !errors.Is(err, ErrRevoked) {
		t.Fatalf("start under preemption: %v, want ErrRevoked", err)
	}
	if len(e.rt.launches) != n {
		t.Fatal("the runtime started the machine under preemption")
	}
}

// stopRuntime's backstop kills the machine's cgroup when it has one.
func TestStopRuntimeKillsTheCgroup(t *testing.T) {
	parent := t.TempDir()
	write(t, parent, "cgroup.controllers", "cpu io memory pids")
	write(t, parent, "cgroup.subtree_control", "")
	g, err := cgroup.Open(parent)
	must(t, err)
	e := newEnv(t, 4096)
	e.cfg.Cgroups, e.cfg.NoCgroups = g, false
	e.open()
	e.create("m1", admission.Experiment, 500)
	write(t, filepath.Join(parent, "m1"), "cgroup.events", "populated 0\n")
	mc := e.m.machines["m1"]
	mc.mu.Lock()
	_ = e.m.stopRuntime(bg, mc) // the fake group's directory cannot be removed
	mc.mu.Unlock()
	if b, err := os.ReadFile(filepath.Join(parent, "m1", "cgroup.kill")); err != nil || string(b) != "1" {
		t.Fatalf("cgroup.kill = %q, %v; want the backstop's 1", b, err)
	}
}

// A destroyed machine reads Stopped through any handle left to it, also
// one destroyed while preempted, which stopRuntime leaves as it was.
func TestDestroyLeavesItsHandleStopped(t *testing.T) {
	e := newEnv(t, 4096)
	e.create("a1", admission.Experiment, 500)
	mc := e.m.machines["a1"]
	must(t, e.m.Preempt("a1"))
	e.adm.Release("a1")
	must(t, e.m.Destroy(bg, "a1"))
	mc.mu.Lock()
	st := mc.State
	mc.mu.Unlock()
	if st != Stopped {
		t.Fatalf("a destroyed handle reads %v, want stopped", st)
	}
}

// load fails when either state directory cannot be read.
func TestLoadFailsOnAnUnreadableStateDir(t *testing.T) {
	for _, d := range []string{"snapshots", "machines"} {
		e := newEnv(t, 4096)
		must(t, os.RemoveAll(filepath.Join(e.cfg.StateDir, d)))
		if err := e.m.load(bg); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("load without %s: %v, want its read error", d, err)
		}
	}
}

// retireDir logs only a removal that failed.
func TestRetireDirLogsOnlyAFailedRemoval(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	dir := filepath.Join(t.TempDir(), "machines", "a1")
	write(t, dir, "f", "x")
	must(t, retireDir(dir))
	if strings.Contains(buf.String(), "removing retired") {
		t.Fatalf("a removal that worked was logged: %s", buf.String())
	}
	was := removeAll
	removeAll = func(string) error { return errors.New("busy") }
	defer func() { removeAll = was }()
	write(t, dir, "f", "x")
	must(t, retireDir(dir))
	if !strings.Contains(buf.String(), "removing retired") {
		t.Fatal("a failed removal was not logged")
	}
}
