package vm

// REQ: RES-2, RES-4

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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

// A hold that must grow fails on the free-space read's own error.
func TestGrowFailsOnTheFreeSpaceRead(t *testing.T) {
	e := newEnv(t, 4096)
	statfs := errors.New("statfs fails")
	e.m.cfg.FreeBytes = func(string) (int64, error) { return 0, statfs }
	if _, err := e.m.reserveDisk(10); !errors.Is(err, statfs) {
		t.Fatalf("grow with a failing free-space read: %v, want its error", err)
	}
}

// A seed is written whole, and one naming the layer itself is refused.
func TestSeedIsWrittenWholeAndRefusesTheLayerRoot(t *testing.T) {
	e := newEnv(t, 4096)
	spec := Spec{Image: "base", Class: admission.Experiment, MemMB: 500, Label: Private}
	seed := map[string][]byte{}
	for i := range 40 {
		seed["f"+strconv.Itoa(i)] = []byte("x")
	}
	fds := openFDs(t)
	if _, err := e.m.CreateSeeded(bg, "a1", spec, seed); err != nil {
		t.Fatal(err)
	}
	if n := openFDs(t); n >= fds+len(seed) {
		t.Errorf("%d descriptors open after the seed, %d before: seed files left open", n, fds)
	}
	upper := e.m.launch(e.m.machines["a1"]).Upper
	for p := range seed {
		if b, err := os.ReadFile(filepath.Join(upper, p)); err != nil || string(b) != "x" {
			t.Errorf("seed %s: %q, %v", p, b, err)
		}
	}
	if _, err := e.m.CreateSeeded(bg, "a2", spec, map[string][]byte{".": []byte("x")}); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a seed naming the layer: %v, want ErrExist", err)
	}
}

func openFDs(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("no /proc/self/fd")
	}
	return len(ents)
}

// A seed as large as the layer cap fits; one byte more does not.
func TestSeedAtTheLayerCapFits(t *testing.T) {
	e := newEnv(t, 4096)
	e.cfg.MaxLayerBytes = 5
	e.open()
	spec := Spec{Image: "base", Class: admission.Experiment, MemMB: 500, Label: Private}
	if _, err := e.m.CreateSeeded(bg, "a1", spec, map[string][]byte{"f": []byte("12345")}); err != nil {
		t.Fatalf("a seed at the cap: %v", err)
	}
	if _, err := e.m.CreateSeeded(bg, "a2", spec, map[string][]byte{"f": []byte("123456")}); !errors.Is(err, ErrQuota) {
		t.Fatalf("a seed past the cap: %v, want ErrQuota", err)
	}
}

// stopRuntime returns the backstop's first failure: the group's kill,
// else its removal.
func TestStopRuntimeReturnsTheBackstopsFailure(t *testing.T) {
	for _, killable := range []bool{false, true} {
		parent := t.TempDir()
		write(t, parent, "cgroup.controllers", "cpu io memory pids")
		write(t, parent, "cgroup.subtree_control", "")
		g, err := cgroup.Open(parent)
		must(t, err)
		e := newEnv(t, 4096)
		e.cfg.Cgroups, e.cfg.NoCgroups = g, false
		e.open()
		e.create("m1", admission.Experiment, 500)
		if killable {
			write(t, filepath.Join(parent, "m1"), "cgroup.events", "populated 0\n")
		}
		mc := e.m.machines["m1"]
		mc.mu.Lock()
		err = e.m.stopRuntime(bg, mc)
		mc.mu.Unlock()
		want := fs.ErrNotExist // no cgroup.events: the kill's wait fails
		if killable {
			want = syscall.ENOTEMPTY // the fake group's files stay: its removal fails
		}
		if !errors.Is(err, want) {
			t.Errorf("killable %v: %v, want %v", killable, err, want)
		}
	}
}

// A restore is not reserved for a snapshot that cannot be measured.
func TestReserveRestoreOfAnUnmeasurableSnapshotFails(t *testing.T) {
	e := newEnv(t, 4096)
	if _, err := e.m.reserveRestore(1, "s-none"); err == nil {
		t.Fatal("reserved a restore of a snapshot with no file system")
	}
}

// Resume refuses an unknown or running machine, rebuilds one whose layer
// is gone, and a start that keeps the layer needs one.
func TestResumeRefusesAndRebuilds(t *testing.T) {
	e := newEnv(t, 4096)
	if err := e.m.Resume(bg, "none"); !errors.Is(err, ErrUnknown) {
		t.Errorf("resume of an unknown machine: %v", err)
	}
	e.create("a1", admission.Experiment, 500)
	if err := e.m.Resume(bg, "a1"); !errors.Is(err, ErrState) {
		t.Errorf("resume of a running machine: %v", err)
	}
	must(t, e.m.Preempt("a1"))
	e.adm.Release("a1")
	mc := e.m.machines["a1"]
	upper := e.m.launch(mc).Upper
	must(t, os.RemoveAll(upper))
	mc.mu.Lock()
	err := e.m.startFrom(bg, mc, keepLayer)
	mc.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "no layer to resume on") {
		t.Errorf("a kept-layer start with no layer: %v", err)
	}
	if err := e.m.Resume(bg, "a1"); err != nil {
		t.Fatalf("resume with its layer gone: %v, want a rebuild", err)
	}
}

// Preempt pauses a running guest before its kill, refuses a handle
// destroyed since its lookup, and leaves a machine not running as it is.
func TestPreemptPausesRefusesAndLeaves(t *testing.T) {
	e := newEnv(t, 4096)
	e.create("a1", admission.Experiment, 500)
	paused := false
	e.rt.onPause = func(string) { paused = true }
	must(t, e.m.Preempt("a1"))
	if !paused {
		t.Error("preempt killed the guest without pausing it")
	}
	e.adm.Release("a1")

	e.create("v", admission.Experiment, 500)
	v := e.m.machines["v"]
	e.m.afterGet = func(id string) {
		e.m.afterGet = nil
		must(t, e.m.Destroy(bg, id))
	}
	if err := e.m.Preempt("v"); !errors.Is(err, ErrUnknown) {
		t.Errorf("preempt of a handle destroyed since its lookup: %v, want ErrUnknown", err)
	}
	if v.preempting.Load() {
		t.Error("a refused preemption left its handle marked preempting")
	}

	e.create("s", admission.Experiment, 500)
	mc := e.m.machines["s"]
	mc.mu.Lock()
	defer mc.mu.Unlock()
	must(t, e.m.stopRuntime(bg, mc))
	mc.preempting.Store(true)
	must(t, e.m.preemptLocked(mc, false))
	if mc.State != Stopped || !mc.revoked {
		t.Errorf("a stopped machine preempted reads %v, revoked %v; want stopped and revoked", mc.State, mc.revoked)
	}
}

// A rebuild returns its seed hold, keeps the admission it started under,
// and gives back the one a failed start took.
func TestRebuildReleasesItsHoldAndAFailedOnesAdmission(t *testing.T) {
	e := newEnv(t, 4096)
	spec := Spec{Image: "base", Class: admission.Experiment, MemMB: 500, Label: Private}
	if _, err := e.m.CreateSeeded(bg, "a1", spec, map[string][]byte{"seed": []byte("hello")}); err != nil {
		t.Fatal(err)
	}
	for _, fail := range []bool{false, true} {
		must(t, e.m.Preempt("a1"))
		e.adm.Release("a1")
		must(t, os.RemoveAll(e.m.launch(e.m.machines["a1"]).Upper))
		if fail {
			e.rt.failNext = errors.New("start fails")
		}
		err := e.m.Resume(bg, "a1")
		if (err != nil) != fail {
			t.Fatalf("rebuild, failing %v: %v", fail, err)
		}
		e.m.diskMu.Lock()
		held := e.m.diskHeld
		e.m.diskMu.Unlock()
		if held != 0 {
			t.Errorf("failing %v: %d bytes held after the rebuild", fail, held)
		}
		if _, ok := e.adm.Snapshot().Running["a1"]; ok == fail {
			t.Errorf("failing %v: admitted %v after the rebuild", fail, ok)
		}
		if !fail {
			continue
		}
		// The failed start is cleaned up: the machine is Stopped, and so
		// is its record.
		if w, _ := e.m.Get("a1"); w.State != Stopped {
			t.Errorf("after a failed rebuild: %v, want stopped", w.State)
		}
		var rec Machine
		must(t, readJSON(filepath.Join(e.m.machineDir("a1"), "meta.json"), &rec))
		if rec.State != Stopped {
			t.Errorf("after a failed rebuild the record reads %v, want stopped", rec.State)
		}
	}
}

// failingSeed is a seed file whose Write or Close fails.
type failingSeed struct {
	f                  io.WriteCloser
	writeErr, closeErr error
}

func (s failingSeed) Write(b []byte) (int, error) {
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	return s.f.Write(b)
}

func (s failingSeed) Close() error {
	if err := s.f.Close(); err != nil {
		return err
	}
	return s.closeErr
}

// A seed file whose write or close fails fails the create: no worker
// starts from a truncated seed.
func TestSeedWriteOrCloseFailureFailsTheCreate(t *testing.T) {
	was := openSeedFile
	defer func() { openSeedFile = was }()
	quota := errors.New("disk quota exceeded")
	for name, s := range map[string]failingSeed{"write": {writeErr: quota}, "close": {closeErr: quota}} {
		e := newEnv(t, 4096)
		openSeedFile = func(p string) (io.WriteCloser, error) {
			f, err := was(p)
			if err != nil {
				return nil, err
			}
			s.f = f
			return s, nil
		}
		_, err := e.m.CreateSeeded(bg, "a1", Spec{Image: "base", Class: admission.Experiment, MemMB: 500, Label: Private}, map[string][]byte{"auth.json": []byte("{}")})
		if !errors.Is(err, quota) {
			t.Errorf("%s fails: create %v, want its error", name, err)
		}
		if _, ok := e.rt.memOf("a1"); ok {
			t.Errorf("%s fails: the machine runs", name)
		}
		if _, err := e.m.Get("a1"); err == nil {
			t.Errorf("%s fails: the machine is still listed", name)
		}
	}
}

// A deletion whose label is below a worker's is refused before it waits
// for the worker's lock, also while the worker is still being created, so
// it can end no command (worker.go's label check; Security on #6609).
func TestDeleteBelowTheLabelIsRefusedDuringCreate(t *testing.T) {
	e := newEnv(t, 4096)
	a1 := e.create("a1", admission.Experiment, 500)
	const id = WorkerPrefix + "r"
	refused := make(chan error, 1)
	e.rt.onStart = func(started string) {
		if started != id {
			return
		}
		e.rt.onStart = nil
		done := make(chan error, 1)
		go func() {
			_, err := e.m.DeleteFiles(bg, id, Deletion{Paths: []string{"/x"}, As: Public})
			done <- err
		}()
		select {
		case err := <-done:
			refused <- err
		case <-time.After(2 * time.Second):
			refused <- errors.New("the deletion waited for the worker's lock")
		}
	}
	if _, err := e.m.CreateWorker(bg, id, a1.Lineage, workerSpec(Private)); err != nil {
		t.Fatal(err)
	}
	if err := <-refused; !errors.Is(err, ErrLabel) {
		t.Fatalf("a Public deletion during the create: %v, want ErrLabel before the lock", err)
	}
}

// A deletion of up to MaxDeletePaths paths reaches the worker lookup, one
// of more does not, and an unknown worker is refused as unknown.
func TestDeleteFilesPathCapAndUnknownWorker(t *testing.T) {
	e := newEnv(t, 4096)
	paths := make([]string, MaxDeletePaths+1)
	for i := range paths {
		paths[i] = "/f" + strconv.Itoa(i)
	}
	if _, err := e.m.DeleteFiles(bg, WorkerPrefix+"none", Deletion{Paths: paths[:MaxDeletePaths], As: Private}); !errors.Is(err, ErrUnknown) {
		t.Errorf("%d paths on an unknown worker: %v, want ErrUnknown", MaxDeletePaths, err)
	}
	if _, err := e.m.DeleteFiles(bg, WorkerPrefix+"none", Deletion{Paths: paths, As: Private}); err == nil || errors.Is(err, ErrUnknown) {
		t.Errorf("%d paths: %v, want the path cap's refusal", len(paths), err)
	}
}
