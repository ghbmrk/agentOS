package pool

import (
	"os"
	"strings"
	"testing"
	"unsafe"

	"github.com/ghbmrk/agentos/broker/quota/quotatest"
)

// SetPool gives every project of the pool exactly its hard limits, and
// only those; run again at the next boot, it puts back a soft limit
// (which statfs would read first) and leaves a project already set alone.
func TestSetPoolSetsEachProjectsLimits(t *testing.T) {
	var why []string
	ran := false
	for _, k := range quotatest.Kinds {
		t.Run(k, func(t *testing.T) {
			root, err := quotatest.On(t, k, 64)
			if err != nil {
				why = append(why, err.Error())
				t.Skip(err)
			}
			ran = true
			setPoolSetsEachProjectsLimits(t, root)
		})
	}
	if !ran {
		quotatest.Unavailable(t, strings.Join(why, "; "))
	}
}

func setPoolSetsEachProjectsLimits(t *testing.T, root string) {
	q, err := Open(root)
	must(t, err)
	f, err := os.Open(root)
	must(t, err)
	defer f.Close()
	has := func(id uint32) bool {
		ok, err := hasLimits(f, id, 4<<20, 50)
		must(t, err)
		return ok
	}
	p := Pool{First: 5000, Size: 3, Bytes: 3<<20 + 1, Inodes: 50}
	if has(5000) {
		t.Fatal("a project never set reads as set")
	}
	must(t, q.SetPool(p))
	for id := p.First; id < p.First+p.Size; id++ {
		if !has(id) {
			t.Fatalf("project %d lacks the pool's limits", id)
		}
	}
	if has(4999) || has(5003) {
		t.Fatal("a project outside the pool was set")
	}
	d := dqblk{Bhardlimit: 4 << 10, Bsoftlimit: 1 << 10, Ihardlimit: 50, Valid: qifBLimits | qifILimits}
	must(t, quotactl(f, qSetQuota, 5001, unsafe.Pointer(&d)))
	if has(5001) {
		t.Fatal("a soft limit reads as the pool's limits")
	}
	must(t, q.SetPool(p))
	if !has(5001) {
		t.Fatal("the next run kept the soft limit")
	}
}
