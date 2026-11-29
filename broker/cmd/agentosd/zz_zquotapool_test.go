package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ghbmrk/agentos/broker/quota"
	"github.com/ghbmrk/agentos/broker/vm"
)

// REQ: RES-4
//
// IMG-quota-out-of-core (#6829): agentosd -quota-pool, the unit's step
// before the broker, sets the limits of every pool the broker's machines
// are given, from the broker's own flags, and does nothing with quotas
// declared off.

// poolRecorder stands in for a file system with project quotas.
type poolRecorder struct{ set []quota.Pool }

func (r *poolRecorder) SetPool(p quota.Pool) error { r.set = append(r.set, p); return nil }

func recordPools(t *testing.T) (*poolRecorder, *[]string) {
	r, opened := &poolRecorder{}, &[]string{}
	old := openPools
	openPools = func(dir string) (interface{ SetPool(quota.Pool) error }, error) {
		*opened = append(*opened, dir)
		return r, nil
	}
	t.Cleanup(func() { openPools = old })
	return r, opened
}

func TestThePoolStepSetsTheBrokersBudgets(t *testing.T) {
	r, opened := recordPools(t)
	dir := filepath.Join(t.TempDir(), "machines")
	if err := runQuotaPool("on", dir, 8192, 4096); err != nil {
		t.Fatal(err)
	}
	want := vm.QuotaPools(vm.Config{MachineDiskBytes: 8192 << 20, WorkerLayerBytes: 4096 << 20})
	if len(*opened) != 1 || (*opened)[0] != dir || len(r.set) != 2 || r.set[0] != want[0] || r.set[1] != want[1] {
		t.Fatalf("opened %v, set %+v, want %+v", *opened, r.set, want)
	}
	if r.set[0].Bytes != 8<<30 || r.set[1].Bytes != 4<<30 {
		t.Fatalf("budgets %+v", r.set)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("state directory %v %v", fi, err)
	}
	// No worker cap: the worker pool has the machine budget.
	r.set = nil
	if err := runQuotaPool("on", dir, 1024, 0); err != nil || len(r.set) != 2 || r.set[1].Bytes != 1<<30 {
		t.Fatalf("no worker cap: %+v %v", r.set, err)
	}
}

func TestThePoolStepDoesNothingWithQuotasOff(t *testing.T) {
	r, opened := recordPools(t)
	dir := filepath.Join(t.TempDir(), "machines")
	if err := runQuotaPool("off", dir, 8192, 4096); err != nil || len(*opened) != 0 || len(r.set) != 0 {
		t.Fatalf("off: %v opened %v set %v", err, *opened, r.set)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("off made the state directory: %v", err)
	}
	if err := runQuotaPool("maybe", dir, 8192, 4096); err == nil || len(*opened) != 0 {
		t.Fatalf("accepted -disk-quota=maybe: %v", err)
	}
}

func TestThePoolStepFailsWhereQuotasAreOff(t *testing.T) {
	// The test's temporary directory has no project quotas.
	if err := runQuotaPool("on", t.TempDir(), 8192, 4096); !errors.Is(err, quota.ErrUnsupported) {
		t.Fatalf("on a plain file system: %v", err)
	}
	failed := errors.New("fake: EPERM")
	old := openPools
	openPools = func(string) (interface{ SetPool(quota.Pool) error }, error) { return failingPools{failed}, nil }
	t.Cleanup(func() { openPools = old })
	if err := runQuotaPool("on", t.TempDir(), 8192, 4096); !errors.Is(err, failed) {
		t.Fatalf("a refused limit: %v", err)
	}
}

type failingPools struct{ err error }

func (f failingPools) SetPool(quota.Pool) error { return f.err }
