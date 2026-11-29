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
		if _, err := r.p.Open("m1"); err != nil {
			t.Fatal(err)
		}
		stop()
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
