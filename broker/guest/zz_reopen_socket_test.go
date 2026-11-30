package guest

// REQ: PLN-5

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// CI-soak-green (#190): a machine closed before its Serve goroutine ran
// left that goroutine to close the listener later, and closing a unix
// listener unlinks its path, which by then was the reopened machine's
// socket. One P (soak's -cpu 1) makes that order certain: Serve cannot run
// until this goroutine blocks.
func TestReopenedMachineKeepsItsSocket(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	r := newRig(t, nil)
	for _, stop := range []func(){r.p.Shutdown, func() { r.p.Close("m1") }} {
		old, err := r.p.Open("m1")
		if err != nil {
			t.Fatal(err)
		}
		// A new machine's bucket starts full, however slow its refill: a
		// zero bucket would hold only the tokens its age since year 1 buys.
		r.p.mu.Lock()
		m := r.p.ms["m1"]
		r.p.mu.Unlock()
		for i := range r.p.cfg.SubmitBurst {
			if !m.rate.take(r.p.cfg.SubmitBurst, 1<<62) {
				t.Fatalf("a new machine's plan %d of its burst %d refused", i+1, r.p.cfg.SubmitBurst)
			}
		}
		stop()
		if _, err := os.Stat(old); !os.IsNotExist(err) {
			t.Fatalf("the closed machine's directory: %v, want it removed", err)
		}
		dir, err := r.p.Open("m1")
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond) // the first machine's Serve runs and returns
		if _, err := os.Stat(filepath.Join(dir, Socket)); err != nil {
			t.Fatalf("the reopened machine's socket: %v", err)
		}
		if code, _ := r.do("m1", "GET", "/nope", ""); code != 404 {
			t.Fatalf("reopened machine answers %d, want 404", code)
		}
		r.p.Close("m1")
	}
}
