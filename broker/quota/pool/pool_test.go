package pool

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// REQ: RES-4
//
// IMG-quota-out-of-core (#6829): the step run as root before the broker
// sets the limits of two fixed pools of projects, one budget each, and
// links only this package (KRN-2cap).

func TestPoolsAreTheMachinesAndTheWorkersBudgets(t *testing.T) {
	ps := Pools(8<<20, 2<<20, 7)
	if len(ps) != 2 || ps[0] != (Pool{MachinePool, PoolSize, 8 << 20, 7}) || ps[1] != (Pool{WorkerPool, PoolSize, 2 << 20, 7}) {
		t.Fatalf("Pools = %+v", ps)
	}
	if ps := Pools(8<<20, 16<<20, 7); ps[1].Bytes != 8<<20 {
		t.Fatalf("a worker cap above the machine budget: %+v, want the machine budget", ps[1])
	}
	if ps := Pools(8<<20, 0, 7); ps[1].Bytes != 8<<20 {
		t.Fatalf("no worker cap: %+v, want the machine budget", ps[1])
	}
	if MachinePool+PoolSize > WorkerPool {
		t.Fatal("the pools overlap")
	}
}

func TestWorkerLayerBytesIsTheFlagInBytes(t *testing.T) {
	for in, want := range map[int64]int64{-1: 0, 0: 0, 1: 1 << 20, 4096: 4 << 30, 1 << 40: 1 << 50} {
		if got := WorkerLayerBytes(in); got != want {
			t.Fatalf("WorkerLayerBytes(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestLimitBytesRoundsUpToAWholeMiB(t *testing.T) {
	for in, want := range map[int64]int64{0: 0, 1: 1 << 20, 1 << 20: 1 << 20, 1<<20 + 1: 2 << 20, 8 << 30: 8 << 30} {
		if got := LimitBytes(in); got != want {
			t.Fatalf("LimitBytes(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestSetPoolRefusesAPoolWithoutLimits(t *testing.T) {
	q := &FS{dir: t.TempDir()}
	for _, p := range []Pool{
		{First: 0, Size: 1, Bytes: 1 << 20, Inodes: 1},
		{First: 1, Size: 0, Bytes: 1 << 20, Inodes: 1},
		{First: 1, Size: 1, Bytes: 0, Inodes: 1},
		{First: 1, Size: 1, Bytes: 1 << 20, Inodes: 0},
		{First: 1<<32 - 2, Size: 4, Bytes: 1 << 20, Inodes: 1},
	} {
		if err := q.SetPool(p); err == nil || errors.Is(err, ErrUnsupported) || errors.Is(err, syscall.ENOTTY) {
			t.Fatalf("SetPool(%+v): %v, want a refusal before any call", p, err)
		}
	}
}

func TestOpenRefusesAFileSystemWithoutQuotas(t *testing.T) {
	// The test's temporary directory is on a file system mounted without
	// prjquota (tmpfs or the runner's root).
	if _, err := Open(t.TempDir()); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Open on a plain file system: %v", err)
	}
}

// A link or FIFO planted at the directory is refused, not followed
// (REV-CHK-links, #3945).
func TestPlantedLinksAreRefused(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	must(t, os.Symlink(dir, link))
	if _, err := Open(link); !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("Open of a linked directory: %v, want ENOTDIR (O_DIRECTORY|O_NOFOLLOW)", err)
	}
	fifo := filepath.Join(dir, "fifo")
	must(t, syscall.Mkfifo(fifo, 0o600))
	if err := (&FS{dir: fifo}).SetPool(Pool{First: 1, Size: 1, Bytes: 1, Inodes: 1}); !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("SetPool on a FIFO: %v, want ENOTDIR, not a hang", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
