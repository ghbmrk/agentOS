// Package pool sets the hard limits of fixed pools of Linux project quota
// IDs (SPEC RES-4), one budget per pool. Setting a limit (Q_SETQUOTA)
// needs CAP_SYS_ADMIN, so only the step run as root before the broker
// links this package (agentos-quota-pool); the broker tags directories
// with a pool's IDs and reads their limits back (package quota). It is
// apart from quota so that what runs as root is only this (KRN-2cap).
package pool

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// ErrUnsupported: the file system holding the directory has no project
// quotas (not ext4 or XFS, or mounted without prjquota, or a kernel built
// without CONFIG_QUOTA).
var ErrUnsupported = errors.New("quota: project quotas are not on for this file system (mount it with prjquota)")

// Pool is a run of Size project IDs from First that share one budget:
// Bytes (rounded up to a whole MiB by LimitBytes) and Inodes, both above
// zero.
type Pool struct {
	First, Size   uint32
	Bytes, Inodes int64
}

// The two pools of projects machines are given, clear of small IDs an
// administrator may use: one for machines, one for workers, whose budget
// is smaller. Their limits are set by the step before the broker
// (agentos-quota-pool) and read back by the broker (vm), from the same
// budgets: the broker's flag defaults are these.
const (
	MachinePool = 0x41470001
	WorkerPool  = 0x41480001
	PoolSize    = 1024

	DefaultMachineDiskMB = 8192    // agentosd -machine-disk-mb
	DefaultWorkerLayerMB = 4096    // agentosd -worker-layer-mb
	DefaultLayerInodes   = 200_000 // vm MaxLayerInodes
)

// Pools is the machines' pool and the workers' pool for a machine budget of
// machineBytes, a worker layer cap of workerBytes (0: none, so the machine
// budget) and inodes per machine.
func Pools(machineBytes, workerBytes, inodes int64) []Pool {
	worker := machineBytes
	if workerBytes > 0 {
		worker = min(machineBytes, workerBytes)
	}
	return []Pool{
		{First: MachinePool, Size: PoolSize, Bytes: machineBytes, Inodes: inodes},
		{First: WorkerPool, Size: PoolSize, Bytes: worker, Inodes: inodes},
	}
}

// WorkerLayerBytes is -worker-layer-mb in bytes: 0 or less is no cap, and
// a value past 1 PiB is clamped there rather than overflow.
func WorkerLayerBytes(mb int64) int64 {
	if mb <= 0 {
		return 0
	}
	return min(mb, 1<<30) << 20
}

// LimitBytes is the byte limit SetPool sets for a budget of b, as statfs
// reads it back: b rounded up to a whole MiB, which every block size ext4
// and XFS use divides, so neither rounds it again.
func LimitBytes(b int64) int64 { return (b + limitUnit - 1) / limitUnit * limitUnit }

const limitUnit = 1 << 20

// FS is the file system holding a directory, with project quotas on.
type FS struct {
	dir string
}

// Open checks that dir's file system enforces project quotas.
func Open(dir string) (*FS, error) {
	f, err := OpenDir(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := getInfo(f); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrUnsupported, dir, err)
	}
	return &FS{dir: dir}, nil
}

// SetPool sets the hard limits of every project in p, skipping those that
// already have them. It needs CAP_SYS_ADMIN.
func (q *FS) SetPool(p Pool) error {
	if p.First == 0 || p.Size == 0 || p.First+p.Size < p.First || p.Bytes <= 0 || p.Inodes <= 0 {
		return fmt.Errorf("quota: pool %+v: want IDs above 0 and both limits set", p)
	}
	f, err := OpenDir(q.dir)
	if err != nil {
		return err
	}
	defer f.Close()
	bytes := LimitBytes(p.Bytes)
	for id := p.First; id < p.First+p.Size; id++ {
		if ok, err := hasLimits(f, id, bytes, p.Inodes); err != nil {
			return fmt.Errorf("quota: limits of project %d: %w", id, err)
		} else if ok {
			continue
		}
		if err := setLimits(f, id, bytes, p.Inodes); err != nil {
			return fmt.Errorf("quota: limits for project %d: %w", id, err)
		}
	}
	return nil
}

// OpenDir opens a directory to set, tag or query its quotas, refusing a
// link or any other kind at the path (REV-CHK-links, #3945): a FIFO planted
// there would hang the open.
func OpenDir(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
}
