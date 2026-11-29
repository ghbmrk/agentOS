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
// IMG-quota-out-of-core (#6829): the step before the broker sets the limits
// of every pool the broker's machines are given, from the broker's budgets,
// and does nothing with quotas declared off.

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

func TestTheStepSetsTheBrokersPools(t *testing.T) {
	r, opened := recordPools(t)
	dir := filepath.Join(t.TempDir(), "machines")
	if err := run("on", dir, quota.DefaultMachineDiskMB, quota.DefaultWorkerLayerMB); err != nil {
		t.Fatal(err)
	}
	// The pools the broker checks with agentosd's defaults (vm.Config as
	// agentosd fills it, then Open's defaults).
	want := vm.QuotaPools(vm.Config{MachineDiskBytes: quota.DefaultMachineDiskMB << 20, WorkerLayerBytes: quota.DefaultWorkerLayerMB << 20})
	if len(*opened) != 1 || (*opened)[0] != dir || len(r.set) != 2 || r.set[0] != want[0] || r.set[1] != want[1] {
		t.Fatalf("opened %v, set %+v, want %+v", *opened, r.set, want)
	}
	if r.set[0].Bytes != 8<<30 || r.set[1].Bytes != 4<<30 || r.set[0].Inodes != 200_000 {
		t.Fatalf("budgets %+v", r.set)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("state directory %v %v", fi, err)
	}
	r.set = nil
	if err := run("on", dir, 1024, 0); err != nil || len(r.set) != 2 || r.set[1].Bytes != 1<<30 {
		t.Fatalf("no worker cap: %+v %v", r.set, err)
	}
}

func TestTheStepDoesNothingWithQuotasOff(t *testing.T) {
	r, opened := recordPools(t)
	dir := filepath.Join(t.TempDir(), "machines")
	if err := run("off", dir, 8192, 4096); err != nil || len(*opened) != 0 || len(r.set) != 0 {
		t.Fatalf("off: %v opened %v set %v", err, *opened, r.set)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("off made the state directory: %v", err)
	}
	if err := run("maybe", dir, 8192, 4096); err == nil || len(*opened) != 0 {
		t.Fatalf("accepted -disk-quota=maybe: %v", err)
	}
}

func TestTheStepFailsWhereQuotasAreOff(t *testing.T) {
	if err := run("on", t.TempDir(), 8192, 4096); !errors.Is(err, quota.ErrUnsupported) {
		t.Fatalf("on a plain file system: %v", err)
	}
	failed := errors.New("fake: EPERM")
	old := openPools
	openPools = func(string) (interface{ SetPool(quota.Pool) error }, error) { return failingPools{failed}, nil }
	t.Cleanup(func() { openPools = old })
	if err := run("on", t.TempDir(), 8192, 4096); !errors.Is(err, failed) {
		t.Fatalf("a refused limit: %v", err)
	}
}

type failingPools struct{ err error }

func (f failingPools) SetPool(quota.Pool) error { return f.err }
