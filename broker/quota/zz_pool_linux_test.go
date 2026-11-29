package quota

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/ghbmrk/agentos/broker/quota/pool"
)

// REQ: RES-4
//
// IMG-quota-out-of-core (#6829): limits are set for a fixed pool of
// projects by a step with CAP_SYS_ADMIN; without it, the broker tags
// directories and reads their project's use and limits through statfs,
// and cannot set or raise a limit.

func TestThePreStepSetsAPoolTheBrokerOnlyReads(t *testing.T) {
	eachFS(t, 64, func(t *testing.T, root string) {
		q, err := Open(root)
		must(t, err)
		pools, err := pool.Open(root)
		must(t, err)
		p := pool.Pool{First: 5000, Size: 3, Bytes: 3<<20 + 1, Inodes: 50}
		must(t, pools.SetPool(p))
		dir := func(id uint32) string {
			d := filepath.Join(root, "d", string(rune('a'+id-5000)))
			must(t, os.MkdirAll(d, 0o700))
			return d
		}
		var dirs []string
		withoutSysAdmin(t, func() {
			for id := p.First; id < p.First+p.Size; id++ {
				d := dir(id)
				dirs = append(dirs, d)
				must(t, q.TagDir(d, id))
				u, err := q.Usage(d, id)
				must(t, err)
				if u.LimitBytes != 4<<20 || u.LimitInodes != 50 {
					t.Fatalf("project %d reads %+v, want 4 MiB and 50 inodes", id, u)
				}
			}
			// A project outside the pool has no limit: statfs reads the
			// file system's size, which is not the budget.
			d := dir(5003)
			must(t, q.TagDir(d, 5003))
			if u, err := q.Usage(d, 5003); err != nil || u.LimitBytes == 4<<20 || u.LimitInodes == 50 {
				t.Fatalf("unset project reads %+v (%v)", u, err)
			}
			// Without CAP_SYS_ADMIN no limit is set or raised.
			if err := pools.SetPool(pool.Pool{First: 5000, Size: 1, Bytes: 1 << 30, Inodes: 50}); !errors.Is(err, syscall.EPERM) {
				t.Fatalf("raised a limit without CAP_SYS_ADMIN: %v", err)
			}
		})
		if u, err := q.Usage(dirs[0], 5000); err != nil || u.LimitBytes != 4<<20 {
			t.Fatalf("after the refused raise: %+v %v", u, err)
		}
	})
}

// withoutSysAdmin runs fn on one OS thread with CAP_SYS_ADMIN dropped from
// its effective set, as the broker runs once its bound drops it.
func withoutSysAdmin(t *testing.T, fn func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	h := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var d [2]unix.CapUserData
	must(t, unix.Capget(&h, &d[0]))
	if d[0].Effective&(1<<unix.CAP_SYS_ADMIN) == 0 {
		t.Skip("no CAP_SYS_ADMIN to drop here")
	}
	saved := d
	d[0].Effective &^= 1 << unix.CAP_SYS_ADMIN
	must(t, unix.Capset(&h, &d[0]))
	defer func() { must(t, unix.Capset(&h, &saved[0])) }()
	fn()
}
