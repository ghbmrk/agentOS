package quota

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/ghbmrk/agentos/broker/quota/quotatest"
)

// REQ: RES-4
//
// Security review 2, finding 3 (SR2-3): a directory tagged with a project
// has a hard limit that the file system enforces on every write beneath
// it, so a guest writing in its layer stops at its budget.

// eachFS runs f on every file system with project quotas this host can
// mount, as subtests; with none, the test is skipped (or fails in CI).
func eachFS(t *testing.T, mb int64, f func(t *testing.T, root string)) {
	var why []string
	ran := false
	for _, k := range quotatest.Kinds {
		t.Run(k, func(t *testing.T) {
			root, err := quotatest.On(t, k, mb)
			if err != nil {
				why = append(why, err.Error())
				t.Skip(err)
			}
			ran = true
			f(t, root)
		})
	}
	if !ran {
		quotatest.Unavailable(t, strings.Join(why, "; "))
	}
}

func TestAProjectStopsAtItsHardLimit(t *testing.T) { eachFS(t, 64, projectStopsAtItsHardLimit) }

// limit is the pre-step for one project: its pool of one, then d tagged.
func limit(t *testing.T, q *FS, d string, id uint32, bytes, inodes int64) {
	t.Helper()
	must(t, q.SetPool(Pool{First: id, Size: 1, Bytes: bytes, Inodes: inodes}))
	must(t, q.TagDir(d, id))
}

func projectStopsAtItsHardLimit(t *testing.T, root string) {
	q, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	d := filepath.Join(root, "m1")
	must(t, os.Mkdir(d, 0o700))
	limit(t, q, d, 4242, 1<<20, 100)
	// Files and directories made later inherit the project. The test runs
	// as root, so it writes as the broker's overlay mount does: without
	// CAP_SYS_RESOURCE, which ext4 lets past a hard limit.
	must(t, os.MkdirAll(filepath.Join(d, "upper", "deep"), 0o755))
	werr := Enforced(func() error { return fill(filepath.Join(d, "upper", "deep", "big"), 4<<20) })
	if !overLimit(werr) {
		t.Fatalf("wrote 4 MiB under a 1 MiB quota: %v", werr)
	}
	u := atLimit(t, q, d, 4242, 1<<20)
	if u.LimitInodes != 100 {
		t.Fatalf("usage %+v", u)
	}
	// An untagged sibling is not limited by it.
	must(t, os.WriteFile(filepath.Join(root, "free"), make([]byte, 2<<20), 0o600))
	// Inodes are capped too.
	e := filepath.Join(root, "m2")
	must(t, os.Mkdir(e, 0o700))
	limit(t, q, e, 4243, 1<<20, 10)
	ierr := Enforced(func() (err error) {
		for i := 0; i < 20 && err == nil; i++ {
			err = os.WriteFile(filepath.Join(e, string(rune('a'+i))), nil, 0o600)
		}
		return err
	})
	if !overLimit(ierr) {
		t.Fatalf("made 20 files under a 10-inode quota: %v", ierr)
	}
	if u, err := q.Usage(e, 4243); err != nil || u.LimitInodes != 10 || u.Inodes > 10 || u.Inodes < 9 {
		t.Fatalf("project 4243 after a refused create: usage %+v (%v), want at its 10-inode limit", u, err)
	}
}

// TestTagTakesInATreeWrittenUntagged: a tree made before its directory was
// tagged (copied, restored, or written with quotas off) is project 0 all
// through; Tag brings every directory and file into the project, so the
// tree's use counts and nothing written in it later escapes the limit.
func TestTagTakesInATreeWrittenUntagged(t *testing.T) {
	eachFS(t, 64, func(t *testing.T, root string) {
		q, err := Open(root)
		must(t, err)
		d := filepath.Join(root, "m1")
		must(t, os.MkdirAll(filepath.Join(d, "upper", "deep"), 0o755))
		must(t, os.WriteFile(filepath.Join(d, "upper", "deep", "old"), make([]byte, 512<<10), 0o644))
		must(t, os.Symlink("deep/old", filepath.Join(d, "upper", "link")))
		limit(t, q, d, 4250, 1<<20, 100)
		// Only d is tagged: its old subdirectory still is not.
		if p, err := q.Project(filepath.Join(d, "upper", "deep")); err != nil || p != 0 {
			t.Fatalf("existing subdirectory tagged %d (%v) by TagDir alone", p, err)
		}
		must(t, q.Tag(d, 4250))
		for _, rel := range []string{"upper", "upper/deep", "upper/deep/old"} {
			if p, err := q.Project(filepath.Join(d, rel)); err != nil || p != 4250 {
				t.Fatalf("%s: project %d (%v)", rel, p, err)
			}
		}
		u, err := q.Usage(d, 4250)
		must(t, err)
		if u.Bytes < 512<<10 {
			t.Fatalf("tagged tree's use not counted: %+v", u)
		}
		werr := Enforced(func() error { return fill(filepath.Join(d, "upper", "deep", "new"), 2<<20) })
		if !overLimit(werr) {
			t.Fatalf("wrote 2 MiB more under a 1 MiB quota holding 512 KiB: %v", werr)
		}
		atLimit(t, q, d, 4250, 1<<20)
		if err := q.Tag(d, 0); err == nil {
			t.Fatal("tagged a tree with project 0")
		}
	})
}

// TestAFullFileSystemIsNotAQuotaStop: XFS refuses a write past a project
// quota with ENOSPC, the errno of a full file system, so the errno alone
// cannot tell the two apart; the project's usage can. A project with room
// left on a full file system is refused with its use below its limit.
func TestAFullFileSystemIsNotAQuotaStop(t *testing.T) {
	eachFS(t, 64, func(t *testing.T, root string) {
		q, err := Open(root)
		must(t, err)
		d := filepath.Join(root, "m1")
		must(t, os.Mkdir(d, 0o700))
		limit(t, q, d, 4260, 1<<40, 1000)
		werr := Enforced(func() error { return fill(filepath.Join(d, "big"), 1<<30) })
		if !errors.Is(werr, syscall.ENOSPC) {
			t.Fatalf("filled the file system: %v", werr)
		}
		u, err := q.Usage(d, 4260)
		must(t, err)
		// A limit past the file system's size reads as its size.
		if u.Bytes == 0 || u.Bytes >= u.LimitBytes || u.LimitBytes == 1<<40 {
			t.Fatalf("usage %+v on a full file system", u)
		}
	})
}

// overLimit reports whether err is a write refused at a project's limit:
// EDQUOT on ext4, ENOSPC on XFS, which reports a project (directory tree)
// quota as a full file system. ENOSPC also means a full file system, so
// each test pairs it with atLimit.
func overLimit(err error) bool {
	return errors.Is(err, syscall.EDQUOT) || errors.Is(err, syscall.ENOSPC)
}

// atLimit checks that project id's use, after a refused write, is at its
// byte limit: within it, and short of it by less than the write refused
// (64 KiB) plus a little allocation slack.
func atLimit(t *testing.T, q *FS, dir string, id uint32, limit int64) Usage {
	t.Helper()
	u, err := q.Usage(dir, id)
	must(t, err)
	if u.LimitBytes != limit || u.Bytes > limit || u.Bytes+256<<10 < limit {
		t.Fatalf("project %d after a refused write: usage %+v, want at its %d-byte limit", id, u, limit)
	}
	return u
}

// fill writes n bytes to path, synced as it goes so blocks are allocated.
func fill(path string, n int) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, 64<<10)
	for i := 0; i < n; i += len(buf) {
		if _, err := f.Write(buf); err != nil {
			return err
		}
		if err := f.Sync(); err != nil {
			return err
		}
	}
	return nil
}

func TestProjectZeroIsRefused(t *testing.T) {
	root := quotatest.Dir(t, 64)
	q, err := Open(root)
	must(t, err)
	if err := q.TagDir(root, 0); err == nil {
		t.Fatal("tagged a directory with project 0")
	}
	if err := q.SetPool(Pool{First: 0, Size: 1, Bytes: 1 << 20, Inodes: 1}); err == nil {
		t.Fatal("set limits on project 0")
	}
}

func TestOpenRefusesAFileSystemWithoutQuotas(t *testing.T) {
	// The test's temporary directory is on a file system mounted without
	// prjquota (tmpfs or the runner's root).
	if _, err := Open(t.TempDir()); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Open on a plain file system: %v", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
