package vm

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ghbmrk/agentos/broker/admission"
	"github.com/ghbmrk/agentos/broker/quota"
	"github.com/ghbmrk/agentos/broker/quota/pool"
	"github.com/ghbmrk/agentos/broker/quota/quotatest"
)

// REQ: RES-4
//
// IMG-quota-out-of-core (#6829): the broker sets no disk quota limit. A
// step before it sets the limits of two fixed pools of projects, one per
// kind of machine; the broker tags each machine's directory with a free
// project of its pool and reads use and limits through statfs, and keeps a
// machine off when its project's limit is not its pool's budget.

// The pools' bases, one below each pool's first project.
const (
	projectBase = pool.MachinePool - 1
	workerPool  = pool.WorkerPool - 1
)

func TestQuotaPoolsAreTheMachinesBudgets(t *testing.T) {
	got := QuotaPools(Config{MachineDiskBytes: 64 << 20, WorkerLayerBytes: 16 << 20})
	want := []pool.Pool{
		{First: projectBase + 1, Size: PoolSize, Bytes: 64 << 20, Inodes: 200_000},
		{First: workerPool + 1, Size: PoolSize, Bytes: 16 << 20, Inodes: 200_000},
	}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("pools %+v, want %+v", got, want)
	}
	// The two pools do not overlap, and defaults are Open's.
	if got[0].First+got[0].Size > got[1].First {
		t.Fatalf("pools overlap: %+v", got)
	}
	d := QuotaPools(Config{MaxLayerInodes: 7})
	if d[0].Bytes != 8<<30 || d[1].Bytes != 8<<30 || d[0].Inodes != 7 {
		t.Fatalf("default pools %+v", d)
	}
	// A worker cap at or above the machine budget is the machine budget.
	if w := QuotaPools(Config{MachineDiskBytes: 64 << 20, WorkerLayerBytes: 128 << 20}); w[1].Bytes != 64<<20 {
		t.Fatalf("worker pool %+v", w[1])
	}
}

// A box whose pre-step did not run, or ran with other budgets, keeps every
// machine off from Open on.
func TestOpenRefusesPoolsThePreStepDidNotSet(t *testing.T) {
	e := newEnv(t, 8192)
	e.cfg.NoQuota, e.cfg.MachineDiskBytes, e.cfg.WorkerLayerBytes = false, 64<<20, 16<<20
	other := e.cfg
	other.WorkerLayerBytes = 32 << 20
	machinesOnly := newFakeQuota()
	machinesOnly.setPool(QuotaPools(e.cfg)[0])
	for name, q := range map[string]*fakeQuota{
		"none":           newFakeQuota(),
		"machines only":  machinesOnly,
		"other budgets":  newFakeQuota().setPools(other),
		"other machines": newFakeQuota().setPools(Config{MachineDiskBytes: 32 << 20, WorkerLayerBytes: 16 << 20}),
		// The bytes right, the inodes not: a pre-step that set only byte
		// limits, or a file system with fewer inodes than the budget,
		// whose count statfs reads instead.
		"other inodes": newFakeQuota().setPools(Config{MachineDiskBytes: 64 << 20, WorkerLayerBytes: 16 << 20, MaxLayerInodes: 1000}),
		"no inodes":    noInodes(newFakeQuota().setPools(e.cfg)),
	} {
		e.cfg.Quota = q
		if _, err := Open(bg, e.cfg); !errors.Is(err, ErrQuotaLimit) {
			t.Fatalf("%s: opened: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(e.cfg.StateDir, ".quota-probe")); !os.IsNotExist(err) {
			t.Fatalf("%s: probe directory left: %v", name, err)
		}
	}
	e.cfg.Quota = newFakeQuota().setPools(e.cfg)
	e.open()
}

// A project of the pool without its limit (a pre-step cut short) keeps
// that machine off, and leaves nothing of it behind.
func TestAStartRefusesAProjectWithoutItsBudget(t *testing.T) {
	e := newEnv(t, 8192)
	q := newFakeQuota()
	e.cfg.NoQuota, e.cfg.Quota, e.cfg.MachineDiskBytes = false, q, 64<<20
	for _, p := range QuotaPools(e.cfg) {
		p.Size = 1
		q.setPool(p)
	}
	e.open()
	a := e.create("a", admission.Accepted, 100)
	_, err := e.m.Create(bg, "b", Spec{Image: "base", Class: admission.Accepted, MemMB: 100})
	if !errors.Is(err, ErrQuotaLimit) {
		t.Fatalf("started under a project with no limit: %v", err)
	}
	// Refused when its directory is tagged, before any layer is written
	// into a project no limit covers.
	if l := q.layered[filepath.Join(e.cfg.StateDir, "machines", "b", "disk")]; len(l) == 0 || l[0] {
		t.Fatalf("checks of b's limits, each with a layer there or not: %v", l)
	}
	if _, err := e.m.Get("b"); err == nil {
		t.Fatal("refused machine kept")
	}
	if _, err := os.Stat(filepath.Join(e.cfg.StateDir, "machines", "b")); !os.IsNotExist(err) {
		t.Fatal("refused machine left on disk")
	}
	// A pool project with its bytes and no inode limit is refused too.
	q.mu.Lock()
	q.limits[projectBase+2] = [2]int64{64 << 20, fakeFSSize}
	q.mu.Unlock()
	if _, err := e.m.Create(bg, "c", Spec{Image: "base", Class: admission.Accepted, MemMB: 100}); !errors.Is(err, ErrQuotaLimit) {
		t.Fatalf("started under a project with no inode limit: %v", err)
	}
	// A limit changed under a running guest stops every admission.
	q.mu.Lock()
	q.limits[a.Project] = [2]int64{fakeFSSize, fakeFSSize}
	q.mu.Unlock()
	must(t, e.m.Preempt("a"))
	e.adm.Release("a")
	if err := e.m.Resume(bg, "a"); !errors.Is(err, ErrQuotaLimit) {
		t.Fatalf("resumed under a project with no limit: %v", err)
	}
}

// noInodes drops every inode limit q holds, keeping the byte limits.
func noInodes(q *fakeQuota) *fakeQuota {
	for p, l := range q.limits {
		q.limits[p] = [2]int64{l[0], fakeFSSize}
	}
	return q
}

// The pools are finite: with every project held, a new machine is refused;
// a project given back is given out again, the lowest free first.
func TestAFullPoolRefusesANewMachine(t *testing.T) {
	e, _ := newQuotaEnv(t, 64<<20)
	a := e.create("a", admission.Accepted, 100)
	if a.Project != projectBase+1 {
		t.Fatalf("first project %d, want the pool's first", a.Project)
	}
	e.m.mu.Lock()
	for p := uint32(projectBase + 2); p <= projectBase+PoolSize; p++ {
		e.m.stray[p] = true
	}
	e.m.mu.Unlock()
	if _, err := e.m.Create(bg, "b", Spec{Image: "base", Class: admission.Accepted, MemMB: 100}); !errors.Is(err, ErrNoProject) {
		t.Fatalf("created past the pool: %v", err)
	}
	// The worker pool is apart.
	if _, err := e.m.CreateWorker(bg, WorkerPrefix+"1", a.Lineage, Spec{Image: "base", Class: admission.Accepted, MemMB: 100}); err != nil {
		t.Fatalf("worker refused by the machines' full pool: %v", err)
	}
	e.m.mu.Lock()
	delete(e.m.stray, projectBase+PoolSize)
	e.m.mu.Unlock()
	if b := e.create("b", admission.Accepted, 100); b.Project != projectBase+PoolSize {
		t.Fatalf("project %d, want the one freed", b.Project)
	}
}

// Files a retirement could not remove keep their project out of use until
// a later Open sweeps them; a project a guest that may still write holds
// is never given out.
func TestHeldProjectsAreNotGivenOut(t *testing.T) {
	e, _ := newQuotaEnv(t, 64<<20)
	a := e.create("a", admission.Accepted, 100)
	removeAll = func(string) error { return errors.New("fake: busy") }
	t.Cleanup(func() { removeAll = os.RemoveAll })
	must(t, e.m.Destroy(bg, "a"))
	if b := e.create("b", admission.Accepted, 100); b.Project == a.Project {
		t.Fatalf("project %d given out while a retired directory holds files of it", b.Project)
	}
	// Reopened, the sweep works and the project is free again.
	removeAll = os.RemoveAll
	e.open()
	if c := e.create("c", admission.Accepted, 100); c.Project != a.Project {
		t.Fatalf("project %d after the sweep, want %d", c.Project, a.Project)
	}
	// A guest whose kill failed keeps its project.
	e.rt.failKill = errors.New("fake: kill failed")
	if err := e.m.Destroy(bg, "c"); err == nil {
		t.Fatal("destroy reported success with the kill failing")
	}
	e.rt.failKill = nil
	e.m.unreserve(e.m.machines["c"])
	if d := e.create("d", admission.Accepted, 100); d.Project == a.Project {
		t.Fatal("project of a guest that may still write given out")
	}
}

// A machine recorded with a project outside its pool (an earlier counter's,
// or another pool's) gets one of its pool, and its layer is tagged with it.
func TestAProjectOutsideItsPoolIsReplaced(t *testing.T) {
	e, q := newQuotaEnv(t, 64<<20)
	e.create("m", admission.Accepted, 100)
	e.guestWrite("m", "f", "kept")
	must(t, e.m.Preempt("m"))
	e.adm.Release("m")
	mc := e.m.machines["m"]
	mc.Project = projectBase + PoolSize + 7
	must(t, e.m.Resume(bg, "m"))
	got, _ := e.m.Get("m")
	dir := filepath.Join(e.cfg.StateDir, "machines", "m", "disk")
	if !e.m.inPool("m", got.Project) || len(q.tagged) == 0 || q.tagged[len(q.tagged)-1] != fmt.Sprintf("%s=%d", dir, got.Project) {
		t.Fatalf("project %d, tagged %v", got.Project, q.tagged)
	}
	if e.guestRead("m", "f") != "kept" {
		t.Fatal("layer lost")
	}
}

// On a real file system: the broker reads the pre-step's limits through
// statfs, refuses a pool it did not set, and its machines' writes count.
func TestTheBrokerReadsThePreStepsLimits(t *testing.T) {
	root := quotatest.Dir(t, 128)
	fs, err := quota.Open(root)
	must(t, err)
	e := newEnv(t, 8192)
	e.cfg.StateDir = filepath.Join(root, "state")
	e.cfg.NoQuota, e.cfg.Quota, e.cfg.MachineDiskBytes, e.cfg.WorkerLayerBytes = false, fs, 16<<20, 8<<20
	// Below the file system's inode count, which statfs caps a project's
	// limit at; the default budget reads as that count here.
	e.cfg.MaxLayerInodes = 10_000
	if _, err := Open(bg, e.cfg); !errors.Is(err, ErrQuotaLimit) {
		t.Fatalf("opened without the pre-step: %v", err)
	}
	pools, err := pool.Open(root)
	must(t, err)
	for _, p := range QuotaPools(e.cfg) {
		must(t, pools.SetPool(p))
	}
	e.open()
	a := e.create("a", admission.Accepted, 100)
	w, err := e.m.CreateWorker(bg, WorkerPrefix+"1", a.Lineage, Spec{Image: "base", Class: admission.Accepted, MemMB: 100})
	must(t, err)
	e.guestWrite("a", "big", strings.Repeat("x", 2<<20))
	u, err := fs.Usage(filepath.Join(e.cfg.StateDir, "machines", "a", "disk"), a.Project)
	must(t, err)
	if u.LimitBytes != 16<<20 || u.LimitInodes != 10_000 || u.Bytes < 2<<20 {
		t.Fatalf("machine use %+v", u)
	}
	if u, err := fs.Usage(filepath.Join(e.cfg.StateDir, "machines", w.ID, "disk"), w.Project); err != nil || u.LimitBytes != 8<<20 {
		t.Fatalf("worker use %+v %v", u, err)
	}
	// A wrong project for the directory is refused, not read as another's.
	if _, err := fs.Usage(filepath.Join(e.cfg.StateDir, "machines", "a", "disk"), w.Project); err == nil {
		t.Fatal("read a directory as another project's")
	}
}

// A reopened broker reads the projects of directories no record covers (a
// retired one its sweep could not remove, a creation cut short) and gives
// no new machine either.
func TestAReopenedBrokerHoldsTheProjectsOfStrayDirectories(t *testing.T) {
	e, q := newQuotaEnv(t, 64<<20)
	a := e.create("a", admission.Accepted, 100)
	removeAll = func(string) error { return errors.New("fake: busy") }
	t.Cleanup(func() { removeAll = os.RemoveAll })
	must(t, e.m.Destroy(bg, "a"))
	ents, err := os.ReadDir(filepath.Join(e.cfg.StateDir, "machines"))
	must(t, err)
	retired := ""
	for _, en := range ents {
		if strings.HasPrefix(en.Name(), retiredPrefix) {
			retired = en.Name()
		}
	}
	if retired == "" {
		t.Fatal("no retired directory left by a destroy whose removal failed")
	}
	// The file system keeps a directory's tag through the rename.
	q.TagDir(e.m.diskDir(retired), a.Project)
	// A directory without a record, its project tagged before it was cut short.
	cut := uint32(projectBase + 2)
	must(t, os.MkdirAll(e.m.diskDir("cut"), 0o700))
	q.TagDir(e.m.diskDir("cut"), cut)
	e.open()
	for _, id := range []string{"b", "c"} {
		if p := e.create(id, admission.Accepted, 100).Project; p == a.Project || p == cut {
			t.Fatalf("%s given project %d, which a stray directory holds", id, p)
		}
	}
}

// A layer the broker cannot tag with its project would write outside its
// budget: the start fails with the tag's error and leaves no machine.
func TestAStartWhoseTagFailsIsRefused(t *testing.T) {
	e, q := newQuotaEnv(t, 64<<20)
	fail := errors.New("fake: tag refused")
	q.failTag = fail
	if _, err := e.m.Create(bg, "m", Spec{Image: "base", Class: admission.Accepted, MemMB: 100}); !errors.Is(err, fail) {
		t.Fatalf("create with the tag failing: %v", err)
	}
	if _, err := e.m.Get("m"); err == nil {
		t.Fatal("a machine whose layer could not be tagged was kept")
	}
}
