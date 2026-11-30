package owner

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ghbmrk/agentos/broker/modem"
)

// REQ: CH-2, CH-11, CH-13, CH-18
// MUT-kill-5974-owner-5 (#6742): the channel.go, local.go and parse.go
// statements mutgate's deletion left alive once the owner stack's tests
// reached them (#6746 at 13cd5e03), each pinned by a test that fails
// without it. Run's tests run in a synctest bubble, so its minute ticker
// and its shutdown are read on a fake clock.

// A STOP's replies are recorded, so a reaction to "Stopped." is read as
// one to the box's own text.
func TestMutStopRepliesAreRecorded(t *testing.T) {
	r := newRig(t, nil)
	out := r.ch.Handle(context.Background(), ownerNum, "STOP")
	if len(out) == 0 {
		t.Fatal("STOP gave no reply")
	}
	for _, s := range out {
		if _, ok := r.ch.recent.match(s, r.clock()); !ok {
			t.Errorf("STOP reply %q was not recorded", s)
		}
	}
}

// PAUSE and REVOKE name a grant for the narrowing hook, and with no hook
// the owner is told there are none.
func TestMutPauseAndRevokeNarrow(t *testing.T) {
	r := newRig(t, nil)
	for _, w := range []string{"PAUSE", "REVOKE"} {
		if got, want := r.say(w+" G12"), "There are no grants to "+strings.ToLower(w)+"."; got != want {
			t.Errorf("%s with no hook: %q, want %q", w, got, want)
		}
	}
	var asked []string
	r.edit = func(c *Config) {
		c.Narrow = func(word, id string) string { asked = append(asked, word+" "+id); return "Paused " + id + "." }
	}
	r.ch = r.open()
	if got := r.say("PAUSE G7"); got != "Paused G7." || len(asked) != 1 || asked[0] != "PAUSE G7" {
		t.Fatalf("PAUSE with a hook: %q, hook saw %q", got, asked)
	}
}

// A STOP that reaches route (a held text run from the page) voids a
// RESUME code issued before it.
func TestMutRoutedStopVoidsTheResumeCode(t *testing.T) {
	r := newRig(t, nil)
	r.ch.mu.Lock()
	r.ch.resume = &resumeCode{expires: r.clock().Add(time.Hour)}
	r.ch.mu.Unlock()
	rt, ok := r.ch.route(ownerNum, "STOP")
	if !ok || !rt.run || rt.delegate != "STOP" {
		t.Fatalf("route(STOP) = %+v, %v", rt, ok)
	}
	r.ch.mu.Lock()
	defer r.ch.mu.Unlock()
	if r.ch.resume != nil {
		t.Fatal("a RESUME code issued before STOP outlived it")
	}
}

// lockNote adds the lock sentence only when the codes locked.
func TestMutLockNoteOnlyWhenLocked(t *testing.T) {
	if got := lockNote(false); got != "" {
		t.Errorf("lockNote(false) = %q", got)
	}
	if got := lockNote(true); !strings.Contains(got, "session is locked") {
		t.Errorf("lockNote(true) = %q", got)
	}
}

// isID takes one letter A-Z and up to two more of A-Z and 0-9.
func TestMutIsIDShape(t *testing.T) {
	for s, want := range map[string]bool{"": false, "ABCD": false, "1A": false, "Ab": false, "A-1": false, "A": true, "K7": true, "A12": true} {
		if got := isID(s); got != want {
			t.Errorf("isID(%q) = %v, want %v", s, got, want)
		}
	}
}

// WaitSends blocks until every after-reply send has finished.
func TestMutWaitSendsWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		r.ch.sends.Add(1)
		done := make(chan struct{})
		go func() { r.ch.WaitSends(); close(done) }()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("WaitSends returned with a send in flight")
		default:
		}
		r.ch.sends.Done()
		<-done
	})
}

// Run refuses a channel with no modem.
func TestMutRunNeedsAModem(t *testing.T) {
	r := newRig(t, nil)
	ch := pacerNoModem(r)
	if err := ch.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "no modem") {
		t.Fatalf("Run with no modem: %v", err)
	}
}

// Run boots the channel first: with nothing carried over, Reissue hears
// that there is nothing to reissue.
func TestMutRunBoots(t *testing.T) {
	r := newRig(t, nil)
	calls := 0
	r.reissue = func([]Carried) { calls++ }
	r.ch = r.open()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.ch.Run(ctx); err != context.Canceled {
		t.Fatalf("Run: %v", err)
	}
	if calls != 1 {
		t.Fatalf("Reissue called %d times, want 1 (Boot)", calls)
	}
}

// heldAgent blocks each delivery until release closes.
type heldAgent struct {
	in      chan string
	release chan struct{}
}

func (a heldAgent) Deliver(_ context.Context, text string, _ bool) error {
	a.in <- text
	<-a.release
	return nil
}

// Run's minute ticker runs Tick, which expires a request past its time.
func TestMutRunTicksEveryMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		if _, err := r.ch.Request([]Item{lowItem("i1")}, 10*time.Minute); err != nil {
			t.Fatal(err)
		}
		r.inbox()
		r.advance(11 * time.Minute)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.ch.Run(ctx) }()
		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		if r.ch.ApprovalsOpen() {
			t.Error("a request past its time is still open a minute into Run")
		}
		cancel()
		<-done
	})
}

// Run returns only after the work it started has finished, and leaves
// the channel's lock free.
func TestMutRunWaitsForItsWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		a := heldAgent{in: make(chan string, 1), release: make(chan struct{})}
		r.edit = func(c *Config) { c.Agent = a }
		r.ch = r.open()
		r.unlock()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.ch.Run(ctx) }()
		_ = r.phone.Send(boxNum, "book a table for four")
		if got := <-a.in; !strings.Contains(got, "book a table") {
			t.Fatalf("agent got %q", got)
		}
		cancel()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("Run returned with a delivery in flight")
		default:
		}
		close(a.release)
		if err := <-done; err != context.Canceled {
			t.Fatalf("Run: %v", err)
		}
		_ = r.ch.ApprovalsOpen() // the lock is free again
	})
}

// gatedLine is a modem whose inbox the test fills and whose sends wait
// until gate closes.
type gatedLine struct {
	in   chan modem.SMS
	gate chan struct{}
}

func (g gatedLine) Number() string             { return boxNum }
func (g gatedLine) Inbox() <-chan modem.SMS    { return g.in }
func (g gatedLine) Send(to, text string) error { <-g.gate; return nil }

// gatedRig is a locked rig on a gatedLine with room for n texts.
func gatedRig(t *testing.T, n int) (*rig, gatedLine) {
	r := newRig(t, nil)
	g := gatedLine{in: make(chan modem.SMS, n), gate: make(chan struct{})}
	r.edit = func(c *Config) { c.Modem = g }
	r.ch = r.open()
	return r, g
}

// runOn starts Run and returns its cancel and result.
func runOn(r *rig) (context.CancelFunc, chan error) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.ch.Run(ctx) }()
	return cancel, done
}

// A text under a sender ID is never read, even one naming the owner's
// number.
func TestMutRunSkipsSenderIDs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, g := gatedRig(t, 2)
		close(g.gate)
		g.in <- modem.SMS{From: ownerNum, To: boxNum, Text: "STOP", Alphanumeric: true}
		cancel, done := runOn(r)
		synctest.Wait()
		if r.eng.Stopped() {
			t.Error("a STOP under a sender ID stopped the broker")
		}
		cancel()
		<-done
	})
}

// A reply that needs no handler goes out before the next text is read,
// so texts are answered in the order they came.
func TestMutRunAnswersInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, g := gatedRig(t, 2)
		g.in <- modem.SMS{From: ownerNum, To: boxNum, Text: "PAUSE G1"}
		g.in <- modem.SMS{From: ownerNum, To: boxNum, Text: "book a table"}
		cancel, done := runOn(r)
		synctest.Wait()
		r.ch.mu.Lock()
		kept := len(r.ch.codes.st.Waiting)
		r.ch.mu.Unlock()
		if kept != 0 {
			t.Errorf("the second text was read while the first reply waited (%d kept)", kept)
		}
		close(g.gate)
		cancel()
		<-done
	})
}

// A full work queue does not keep Run from returning once ctx ends. The
// worker is held on a send while the queue fills; after the cancel it
// may leave without draining, which a Run blocked on the queue would
// never survive, so a few rounds show it.
func TestMutRunLeavesAFullQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for round := 0; round < 24; round++ {
			const n = 258 // one in the worker, 256 queued, one waiting
			r, g := gatedRig(t, n)
			for i := 0; i < n; i++ {
				g.in <- modem.SMS{From: ownerNum, To: boxNum, Text: "PAUSE G1"}
			}
			cancel, done := runOn(r)
			synctest.Wait()
			cancel()
			synctest.Wait()
			close(g.gate)
			if err := <-done; err != context.Canceled {
				t.Fatalf("round %d: Run: %v", round, err)
			}
		}
	})
}

// Once ctx ends while a text waits for the full work queue, Run reads
// nothing more: a STOP queued behind that text is never read. The worker
// is held on a send, so no slot frees and Run can only leave. Without
// the inner return, the outer select reads the STOP half the time, so
// the rounds show it; the original never reads it.
func TestMutRunReadsNothingAfterCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for round := 0; round < 24; round++ {
			const n = 258 // one in the worker, 256 queued, one waiting
			r, g := gatedRig(t, n+1)
			for i := 0; i < n; i++ {
				g.in <- modem.SMS{From: ownerNum, To: boxNum, Text: "PAUSE G1"}
			}
			g.in <- modem.SMS{From: ownerNum, To: boxNum, Text: "STOP"}
			cancel, done := runOn(r)
			synctest.Wait()
			cancel()
			synctest.Wait()
			stops := r.ch.stops.Load()
			close(g.gate)
			if err := <-done; err != context.Canceled {
				t.Fatalf("round %d: Run: %v", round, err)
			}
			if stops != 0 || r.eng.Stopped() {
				t.Fatalf("round %d: a STOP behind the waiting text was read after the cancel", round)
			}
		}
	})
}
