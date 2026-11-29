// Package quota sets hard disk quotas on directory trees with Linux project
// quotas (SPEC RES-4): every file created under a directory tagged with a
// project ID counts against that project's limits, and a write past them
// fails (EDQUOT on ext4, ENOSPC on XFS). The file system must be ext4 or
// XFS mounted with project quotas on (prjquota).
//
// Setting a project's limits (Q_SETQUOTA) needs CAP_SYS_ADMIN, so only a
// step run before the broker does it (package pool, for a fixed pool of IDs
// with one class budget each). The broker itself only tags directories with a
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

	"github.com/ghbmrk/agentos/broker/quota/pool"
)

// Usage is a project's use and hard limits as statfs reports them on a
// directory tagged with it, in bytes and inodes. A limit the project does
// not have reads as the file system's size.
type Usage struct {
	Bytes, Inodes           int64
	LimitBytes, LimitInodes int64
}

// FS is a file system with project quotas on.
type FS struct{}

// Open checks that dir's file system enforces project quotas
// (pool.ErrUnsupported if not).
func Open(dir string) (*FS, error) {
	if _, err := pool.Open(dir); err != nil {
		return nil, err
	}
	return &FS{}, nil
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
