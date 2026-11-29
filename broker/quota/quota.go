// Package quota sets hard disk quotas on directory trees with Linux project
// quotas (SPEC RES-4): every file created under a directory tagged with a
// project ID counts against that project's limits, and a write past them
// fails (EDQUOT on ext4, ENOSPC on XFS). The file system must be ext4 or
// XFS mounted with project quotas on (prjquota).
//
// Setting a project's limits (Q_SETQUOTA) needs CAP_SYS_ADMIN, so only a
// step run before the broker does it (SetPool, for a fixed pool of IDs with
// one class budget each). The broker itself only tags directories with a
// pool ID (FS_IOC_FSSETXATTR: the owner or CAP_FOWNER, in the initial user
// namespace) and reads a tagged directory's use and limits through statfs
// (Usage), so it needs no CAP_SYS_ADMIN for quotas. It can still retag a
// tree with a project that has no limit: quotas bind its guests, not it.
//
// ext4 lets a writer holding CAP_SYS_RESOURCE past a hard limit, and
// agentosd runs as root with it. So whatever writes into a limited tree on
// the broker's behalf (the overlay mount, whose writes to its upper layer
// use the credentials it was mounted with) is set up inside Enforced.
package quota

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// ErrUnsupported: the file system holding the directory has no project
// quotas (not ext4 or XFS, or mounted without prjquota, or a kernel built
// without CONFIG_QUOTA).
var ErrUnsupported = errors.New("quota: project quotas are not on for this file system (mount it with prjquota)")

// Usage is a project's use and hard limits as statfs reports them on a
// directory tagged with it, in bytes and inodes. A limit the project does
// not have reads as the file system's size.
type Usage struct {
	Bytes, Inodes           int64
	LimitBytes, LimitInodes int64
}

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

// LimitBytes is the byte limit SetPool sets for a budget of b, as Usage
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
	f, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := getInfo(f); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrUnsupported, dir, err)
	}
	return &FS{dir: dir}, nil
}

// TagDir tags directory dir with project id, so everything later created
// beneath it counts against id and statfs on it reads id's use and limits.
// What dir already holds keeps its project (Tag takes it in).
func (q *FS) TagDir(dir string, id uint32) error {
	if id == 0 {
		return errors.New("quota: project 0 is every untagged file")
	}
	f, err := openDir(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := setProject(f, id, true); err != nil {
		return fmt.Errorf("quota: tag %s with project %d: %w", dir, id, err)
	}
	return nil
}

// SetPool sets the hard limits of every project in p, skipping those that
// already have them. It needs CAP_SYS_ADMIN: only the step run before the
// broker calls it (agentos-quota-pool).
func (q *FS) SetPool(p Pool) error {
	if p.First == 0 || p.Size == 0 || p.First+p.Size < p.First || p.Bytes <= 0 || p.Inodes <= 0 {
		return fmt.Errorf("quota: pool %+v: want IDs above 0 and both limits set", p)
	}
	f, err := openDir(q.dir)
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

// Tag tags every directory and regular file in the tree at root with
// project id, so all of it counts against id and nothing beneath it
// escapes: a tree copied, restored or written before it was tagged keeps
// project 0, which no hard limit covers, and retagging a directory does not
// retag what it already holds. Symlinks are not followed (they cannot be
// tagged, and cannot grow); V17 keeps other kinds out of layers. root must
// be on this file system. With quotas on, the kernel moves each file's use
// to id as it is tagged.
func (q *FS) Tag(root string, id uint32) error {
	if id == 0 {
		return errors.New("quota: project 0 is every untagged file")
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return nil
		}
		f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := setProject(f, id, d.IsDir()); err != nil {
			return fmt.Errorf("quota: tag %s with project %d: %w", p, id, err)
		}
		return nil
	})
}

// Project reports the project path is tagged with, without following a
// final symlink.
func (q *FS) Project(path string) (uint32, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return getProject(f)
}

// Usage reports, through statfs on dir, the use and limits of project id,
// which dir must be tagged with. It needs no capability.
func (q *FS) Usage(dir string, id uint32) (Usage, error) {
	f, err := openDir(dir)
	if err != nil {
		return Usage{}, err
	}
	defer f.Close()
	if p, err := getProject(f); err != nil {
		return Usage{}, err
	} else if p != id {
		return Usage{}, fmt.Errorf("quota: %s is tagged with project %d, not %d", dir, p, id)
	}
	return statUsage(f)
}

// Enforced runs fn on one OS thread with CAP_SYS_RESOURCE dropped from the
// thread's effective set, so the file system enforces hard quotas on what
// fn writes, or on a mount fn makes, whose later writes carry the
// credentials it was made with. The capability is restored afterwards. fn
// must do its work on the calling goroutine.
func Enforced(fn func() error) error { return enforced(fn) }

// openDir opens a directory to tag or query it, refusing a link or any
// other kind at the path (REV-CHK-links, #3945): a FIFO planted there would
// hang the open.
func openDir(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
}
