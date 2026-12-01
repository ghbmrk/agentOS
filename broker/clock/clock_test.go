package clock

// REQ: TIM-1

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// rig is a box clock, a monotonic clock, an NTP flag and a carrier the
// tests move by hand.
type rig struct {
	mu      sync.Mutex
	wall    time.Time
	mono    time.Duration
	synced  bool
	syncErr error
	carrier time.Time // zero: the modem has no network time
	cErr    error
	reads   int
	texts   []string
	gs      []*Guard
	boot    string // reboot changes it (unverified_test.go)
}

func newRig() *rig {
	t0 := time.Date(2026, 10, 5, 4, 0, 0, 0, time.UTC)
	return &rig{wall: t0, carrier: t0, synced: true, boot: "b0"}
}

// advance moves real time: wall, monotonic and carrier together.
func (r *rig) advance(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.wall = r.wall.Add(d)
	r.mono += d
	if !r.carrier.IsZero() {
		r.carrier = r.carrier.Add(d)
	}
}

// sent is the owner texts so far, once every guard's queue is delivered.
func (r *rig) sent() []string {
	r.mu.Lock()
	gs := append([]*Guard(nil), r.gs...)
	r.mu.Unlock()
	for _, g := range gs {
		g.Flush()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.texts...)
}

func (r *rig) readCount() int { r.mu.Lock(); defer r.mu.Unlock(); return r.reads }

// step sets the box's wall clock only, as NTP (or someone spoofing it) does.
func (r *rig) step(d time.Duration) { r.mu.Lock(); r.wall = r.wall.Add(d); r.mu.Unlock() }

func (r *rig) guard(t *testing.T, mod func(*Config)) *Guard {
	t.Helper()
	cfg := Config{
		Now:     func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.wall },
		Elapsed: func() time.Duration { r.mu.Lock(); defer r.mu.Unlock(); return r.mono },
		Synced:  func() (bool, error) { r.mu.Lock(); defer r.mu.Unlock(); return r.synced, r.syncErr },
		Carrier: func(context.Context) (time.Time, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.reads++
			if r.cErr != nil {
				return time.Time{}, r.cErr
			}
			if r.carrier.IsZero() {
				return time.Time{}, ErrNoNetworkTime
			}
			return r.carrier, nil
		},
		Notify: func(s string) { r.mu.Lock(); r.texts = append(r.texts, s); r.mu.Unlock() },
	}
	if mod != nil {
		mod(&cfg)
	}
	// A restart follows the old guard's delivered texts, as a broker exit
	// does: no old drainer may text or save after the new guard loads.
	for _, old := range r.gs {
		old.Flush()
	}
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.gs = append(r.gs, g)
	r.mu.Unlock()
	return g
}

var bg = context.Background()

func TestTIM1NetworkAndCarrierAgree(t *testing.T) {
	r := newRig()
	r.carrier = r.carrier.Add(90 * time.Second) // within tolerance
	g := r.guard(t, nil)
	s := g.Check(bg)
	if s.State != Agreed || restricted(s) {
		t.Fatalf("status = %+v, want agreed", s)
	}
	if s.Skew != -90*time.Second {
		t.Fatalf("skew = %v, want -90s (box behind carrier)", s.Skew)
	}
	now, err := boxNow(g, bg)
	if err != nil || !now.Equal(r.wall) {
		t.Fatalf("Now = %v, %v", now, err)
	}
	if len(r.sent()) != 0 {
		t.Fatalf("texts = %q", r.sent())
	}
}

func TestTIM1LargeDisagreementRestricts(t *testing.T) {
	for _, skew := range []time.Duration{-3 * time.Hour, 6 * time.Minute, 400 * 24 * time.Hour} {
		r := newRig()
		r.carrier = r.carrier.Add(skew)
		g := r.guard(t, nil)
		s := g.Check(bg)
		if s.State != Disagree || !restricted(s) {
			t.Fatalf("skew %v: status = %+v, want restricted", skew, s)
		}
		if _, err := boxNow(g, bg); !errors.Is(err, errRestricted) {
			t.Fatalf("skew %v: Now err = %v, want errRestricted", skew, err)
		}
		if len(r.sent()) != 1 {
			t.Fatalf("skew %v: texts = %q, want one", skew, r.sent())
		}
	}
}

func TestTIM1RestrictedEvenWhenNTPUnsynced(t *testing.T) {
	// Offline: the box runs on its own clock; the carrier still checks it.
	r := newRig()
	r.synced = false
	g := r.guard(t, nil)
	if s := g.Check(bg); s.State != CarrierOnly || restricted(s) {
		t.Fatalf("status = %+v, want carrier only", s)
	}
	r.step(-2 * time.Hour)
	if s := g.Check(bg); s.State != Disagree {
		t.Fatalf("status = %+v, want disagree", s)
	}
}

func TestTIM1OneSourceIsNotRestricted(t *testing.T) {
	r := newRig()
	r.carrier = time.Time{} // carrier sends no network time
	g := r.guard(t, nil)
	if s := g.Check(bg); s.State != NetworkOnly || restricted(s) {
		t.Fatalf("status = %+v, want network only", s)
	}
	r.synced = false
	if s := g.Check(bg); s.State != Unchecked || restricted(s) {
		t.Fatalf("status = %+v, want unchecked", s)
	}
	// No modem at all.
	g = r.guard(t, func(c *Config) { c.Carrier = nil })
	if s := g.Check(bg); s.State != Unchecked {
		t.Fatalf("no modem: status = %+v", s)
	}
	// A modem error is the same as no carrier time, never a disagreement.
	r.synced, r.cErr = true, errors.New("at: timeout")
	g = r.guard(t, nil)
	if s := g.Check(bg); s.State != NetworkOnly {
		t.Fatalf("modem error: status = %+v", s)
	}
	// An NTP read error counts as not synced.
	r.syncErr = errors.New("adjtimex: EPERM")
	if s := g.Check(bg); s.State != Unchecked {
		t.Fatalf("sync error: status = %+v", s)
	}
}

func TestTIM1RecoveryLiftsRestrictionAndTellsOwner(t *testing.T) {
	r := newRig()
	r.carrier = r.carrier.Add(time.Hour)
	g := r.guard(t, nil)
	g.Check(bg)
	r.mu.Lock() // the carrier is corrected
	r.carrier = r.wall
	r.mu.Unlock()
	if s := g.Check(bg); s.State != Agreed {
		t.Fatalf("status = %+v", s)
	}
	// The restriction lifts at once; the all-clear waits for AgreeAfter.
	if _, err := boxNow(g, bg); err != nil {
		t.Fatal(err)
	}
	if len(r.sent()) != 1 {
		t.Fatalf("all-clear sent early: %q", r.sent())
	}
	r.advance(AgreeAfter)
	g.Check(bg)
	if len(r.sent()) != 2 || r.sent()[1] != AgreeText {
		t.Fatalf("texts = %q", r.sent())
	}
}

func TestTIM1OwnerTextsAreBoundedUnderFlapping(t *testing.T) {
	r := newRig()
	g := r.guard(t, nil)
	for i := 0; i < 20; i++ {
		r.step(time.Hour)
		g.Check(bg)
		r.step(-time.Hour)
		g.Check(bg)
		r.advance(time.Minute)
	}
	// Agreement never lasted AgreeAfter: one text, and the owner's last
	// word is still the disagreement, never a stale all-clear.
	if len(r.sent()) != 1 {
		t.Fatalf("texts = %d %q, want 1", len(r.sent()), r.sent())
	}
	r.advance(AgreeAfter)
	g.Check(bg)
	if len(r.sent()) != 2 || r.sent()[1] != AgreeText {
		t.Fatalf("after steady agreement: texts = %q", r.sent())
	}
	// A new disagreement after the all-clear is told again.
	r.step(time.Hour)
	g.Check(bg)
	if len(r.sent()) != 3 {
		t.Fatalf("new disagreement: texts = %q", r.sent())
	}
}

func TestTIM1FlapResetsAllClearWait(t *testing.T) {
	r := newRig()
	g := r.guard(t, nil)
	r.step(time.Hour)
	g.Check(bg) // disagree: text 1
	r.step(-time.Hour)
	g.Check(bg) // agree, wait starts
	r.advance(AgreeAfter - time.Minute)
	r.step(time.Hour)
	g.Check(bg) // disagree again before the all-clear: no new text
	r.step(-time.Hour)
	g.Check(bg) // agree, wait restarts
	r.advance(AgreeAfter - time.Minute)
	g.Check(bg)
	if len(r.sent()) != 1 {
		t.Fatalf("texts = %q, want only the disagreement", r.sent())
	}
	r.advance(time.Minute)
	g.Check(bg)
	if len(r.sent()) != 2 || r.sent()[1] != AgreeText {
		t.Fatalf("texts = %q", r.sent())
	}
}

func TestTIM1WallJumpForcesRecheck(t *testing.T) {
	r := newRig()
	g := r.guard(t, nil)
	g.Check(bg)
	reads := r.reads
	// No jump: Now answers from the last check without asking the modem.
	r.advance(time.Minute)
	if _, err := boxNow(g, bg); err != nil || r.reads != reads {
		t.Fatalf("err %v, reads %d -> %d", err, reads, r.reads)
	}
	// Someone steps the box clock back a day (a spoofed NTP answer, say):
	// the next time-sensitive answer is refused, not given from the old check.
	r.step(-24 * time.Hour)
	if _, err := boxNow(g, bg); !errors.Is(err, errRestricted) {
		t.Fatalf("after jump: err = %v", err)
	}
	if r.reads != reads+1 {
		t.Fatalf("modem reads %d, want a re-check", r.reads-reads)
	}
}

func TestTIM1NTPFirstSyncStepIsAcceptedWhenCarrierAgrees(t *testing.T) {
	// At boot the RTC is off; NTP steps it to the right time. The jump
	// triggers a re-check, and the carrier confirms the new time.
	r := newRig()
	r.synced = false
	r.wall = r.wall.Add(-48 * time.Hour)
	g := r.guard(t, nil)
	if s := g.Check(bg); s.State != Disagree {
		t.Fatalf("boot: %+v", s)
	}
	r.synced = true
	r.step(48 * time.Hour)
	if _, err := boxNow(g, bg); err != nil {
		t.Fatalf("after NTP step: %v", err)
	}
	if s := g.Status(); s.State != Agreed {
		t.Fatalf("status = %+v", s)
	}
}

func TestTIM1NowChecksFirstWhenNeverChecked(t *testing.T) {
	r := newRig()
	r.carrier = r.carrier.Add(-time.Hour)
	g := r.guard(t, nil)
	if _, err := boxNow(g, bg); !errors.Is(err, errRestricted) {
		t.Fatalf("err = %v", err)
	}
}

func TestTIM1StaleCheckIsRepeated(t *testing.T) {
	r := newRig()
	g := r.guard(t, nil)
	g.Check(bg)
	reads := r.reads
	r.advance(DefaultInterval + time.Second)
	if _, err := boxNow(g, bg); err != nil {
		t.Fatal(err)
	}
	if r.reads != reads+1 {
		t.Fatalf("stale status not re-checked")
	}
}

func TestTIM1ToleranceIsConfigurable(t *testing.T) {
	r := newRig()
	r.carrier = r.carrier.Add(2 * time.Minute)
	g := r.guard(t, func(c *Config) { c.Tolerance = time.Minute })
	if s := g.Check(bg); s.State != Disagree {
		t.Fatalf("status = %+v", s)
	}
}

func TestTIM1OwnerTextIsPlain(t *testing.T) {
	r := newRig()
	r.carrier = r.carrier.Add(3*time.Hour + 4*time.Minute)
	g := r.guard(t, nil)
	g.Check(bg)
	txt := r.sent()[0]
	// Two GSM-7 segments at most.
	if !strings.Contains(txt, "about 3 hours") || !strings.Contains(txt, "Codes and STOP work as usual.") || len(txt) > 306 {
		t.Fatalf("text = %q (%d chars)", txt, len(txt))
	}
	if strings.Contains(txt, "time-zone") {
		t.Fatalf("3h04m is not zone-shaped: %q", txt)
	}
	for _, skew := range []time.Duration{3 * time.Hour, -5*time.Hour - 30*time.Minute - 40*time.Second, 45*time.Minute + 50*time.Second} {
		if got := DisagreeText(skew); !strings.Contains(got, "time-zone error") || len(got) > 306 {
			t.Errorf("DisagreeText(%v) = %q", skew, got)
		}
	}
	if got := DisagreeText(7 * time.Minute); strings.Contains(got, "time-zone") {
		t.Errorf("7m is not zone-shaped: %q", got)
	}
	for skew, want := range map[time.Duration]string{
		7 * time.Minute:       "about 7 minutes",
		26 * time.Hour:        "about 1 day",
		-400 * 24 * time.Hour: "about 400 days",
	} {
		if got := DisagreeText(skew); !strings.Contains(got, want) {
			t.Errorf("DisagreeText(%v) = %q, want %q", skew, got, want)
		}
	}
}

func TestTIM1RunChecksOnInterval(t *testing.T) {
	r := newRig()
	tick := make(chan time.Time)
	g := r.guard(t, func(c *Config) { c.Tick = tick })
	ctx, cancel := context.WithCancel(bg)
	done := make(chan struct{})
	go func() { g.Run(ctx); close(done) }()
	r.step(time.Hour)
	tick <- time.Time{}
	tick <- time.Time{} // second send returns only after the first check ran
	cancel()
	<-done
	if s := g.Status(); s.State != Disagree {
		t.Fatalf("status = %+v", s)
	}
}

// With no Tick, Run checks on its own ticker every Interval; once Run has
// returned, a stale read checks inline again, as with no Run at all.
func TestTIM1RunTicksWithoutATickChannel(t *testing.T) {
	r := newRig()
	g := r.guard(t, func(c *Config) { c.Interval = time.Millisecond })
	ctx, cancel := context.WithCancel(bg)
	done := make(chan struct{})
	go func() { g.Run(ctx); close(done) }()
	for deadline := time.Now().Add(10 * time.Second); r.readCount() < 3; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("Run with no Tick checked %d times in 10s, want a check each Interval", r.readCount())
		}
	}
	cancel()
	<-done
	reads := r.readCount()
	r.advance(time.Hour)
	if _, err := boxNow(g, bg); err != nil {
		t.Fatal(err)
	}
	if r.readCount() == reads {
		t.Fatal("a stale read after Run returned answered from the last check")
	}
}

// A caller that joins a check in flight stops waiting when its own context
// ends, and starts no check of its own.
func TestTIM1JoinedCheckEndsWithItsContext(t *testing.T) {
	r := newRig()
	entered, release := make(chan struct{}, 1), make(chan struct{})
	g := r.guard(t, func(c *Config) {
		c.Carrier = func(context.Context) (time.Time, error) {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
			return time.Time{}, ErrNoNetworkTime
		}
	})
	first := make(chan struct{})
	go func() { g.Check(bg); close(first) }()
	<-entered
	ctx, cancel := context.WithCancel(bg)
	cancel()
	joined := make(chan Status, 1)
	go func() { joined <- g.Check(ctx) }()
	select {
	case s := <-joined:
		if s != g.Status() {
			t.Errorf("joined caller got %+v, want the guard's status %+v", s, g.Status())
		}
	case <-time.After(10 * time.Second):
		t.Error("a joined caller whose context ended still waited on the check in flight")
	}
	close(release)
	<-first
}

func TestTIM1ConfigRequired(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("New with no Synced accepted")
	}
}

func TestTIM1LosingTheCarrierDoesNotLiftRestriction(t *testing.T) {
	r := newRig()
	g := r.guard(t, nil)
	r.step(-30 * 24 * time.Hour) // a spoofed NTP answer
	g.Check(bg)
	r.mu.Lock()
	r.carrier = time.Time{} // then the carrier time goes away
	r.mu.Unlock()
	if s := g.Check(bg); s.State != Disagree {
		t.Fatalf("status = %+v, want still restricted", s)
	}
	if _, err := boxNow(g, bg); !errors.Is(err, errRestricted) {
		t.Fatalf("err = %v", err)
	}
	if len(r.sent()) != 1 {
		t.Fatalf("texts = %q", r.sent())
	}
}

func TestTIM1StatusLine(t *testing.T) {
	r := newRig()
	g := r.guard(t, nil)
	if got := g.Status().IntervalLine(time.UTC); !strings.HasPrefix(got, "Time check: not confirmed since start at 04:00") {
		t.Fatalf("line = %q", got)
	}
	g.Check(bg)
	if got := g.Status().IntervalLine(time.UTC); !strings.Contains(got, "agree") {
		t.Fatalf("line = %q", got)
	}
	r.carrier = r.carrier.Add(-3 * time.Hour)
	g.Check(bg) // restricted at 04:00 UTC
	r.advance(10 * time.Minute)
	g.Check(bg)
	got := g.Status().IntervalLine(time.FixedZone("x", 2*3600))
	if got != "Time check: box and phone network differ by about 3 hours since 06:00, so holds and timeouts end by both clocks and expiries by either, until they agree. Nothing to do." {
		t.Fatalf("line = %q", got)
	}
	r.mu.Lock()
	r.carrier = time.Time{}
	r.mu.Unlock()
	r.synced = false
	g = r.guard(t, nil)
	g.Check(bg)
	if got := g.Status().IntervalLine(time.UTC); !strings.HasPrefix(got, "Time check: not confirmed since start at 04:00") {
		t.Fatalf("line = %q", got)
	}
	r.synced = true
	g.Check(bg)
	if got := g.Status().IntervalLine(time.UTC); !strings.Contains(got, "network only") {
		t.Fatalf("line = %q", got)
	}
}

func TestTIM1ConcurrentStaleReadsShareOneModemRead(t *testing.T) {
	r := newRig()
	release := make(chan struct{})
	var reads atomic.Int32
	g := r.guard(t, func(c *Config) {
		c.Carrier = func(context.Context) (time.Time, error) {
			reads.Add(1)
			<-release
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.carrier, nil
		}
	})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := boxNow(g, bg); err != nil {
				t.Error(err)
			}
		}()
	}
	for reads.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // let the others join the flight
	close(release)
	wg.Wait()
	if n := reads.Load(); n != 1 {
		t.Fatalf("modem reads = %d, want 1", n)
	}
}

func TestTIM1RunLiveAnswersStaleFromLastCheck(t *testing.T) {
	r := newRig()
	tick := make(chan time.Time)
	g := r.guard(t, func(c *Config) { c.Tick = tick })
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	go g.Run(ctx)
	tick <- time.Time{}
	for r.readCount() < 2 { // Run's first check and the tick's
		time.Sleep(time.Millisecond)
	}
	g.Check(bg) // joins the tick's check if still in flight
	reads := r.readCount()
	r.advance(DefaultInterval + time.Minute)
	if _, err := boxNow(g, bg); err != nil {
		t.Fatal(err)
	}
	if r.readCount() != reads {
		t.Fatalf("stale read with Run live hit the modem")
	}
	// A jump is still checked inline.
	r.step(time.Hour)
	if _, err := boxNow(g, bg); !errors.Is(err, errRestricted) {
		t.Fatalf("jump with Run live: err = %v", err)
	}
}

func TestTIM1SlowModemIsBounded(t *testing.T) {
	r := newRig()
	g := r.guard(t, func(c *Config) {
		c.CarrierTimeout = 20 * time.Millisecond
		c.Carrier = func(ctx context.Context) (time.Time, error) {
			<-ctx.Done()
			return time.Time{}, ctx.Err()
		}
	})
	start := time.Now()
	if s := g.Check(bg); s.State != NetworkOnly {
		t.Fatalf("status = %+v", s)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("check took %v", d)
	}
}

func TestTIM1LatestCredibleTime(t *testing.T) {
	r := newRig()
	g := r.guard(t, nil)
	g.Check(bg)
	r.advance(10 * time.Minute)
	// The box clock is moved back three minutes: within tolerance, so not
	// restricted, but Latest still answers from the carrier reading.
	r.step(-3 * time.Minute)
	got, s := g.Latest(bg)
	if restricted(s) {
		t.Fatalf("status = %+v", s)
	}
	want := time.Date(2026, 10, 5, 4, 10, 0, 0, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("Latest = %v, want %v", got, want)
	}
	// A box clock ahead of the carrier is itself the latest.
	r.step(4 * time.Minute)
	if got, _ := g.Latest(bg); !got.Equal(want.Add(time.Minute)) {
		t.Fatalf("Latest = %v", got)
	}
	// Restricted: still answers, with the status.
	r.step(-48 * time.Hour)
	got, s = g.Latest(bg)
	if !restricted(s) || got.Before(want) {
		t.Fatalf("Latest = %v, %+v", got, s)
	}
}

func TestTIM1OnChange(t *testing.T) {
	r := newRig()
	var seen []State
	g := r.guard(t, func(c *Config) { c.OnChange = func(s Status) { seen = append(seen, s.State) } })
	g.Check(bg)
	g.Flush() // each change is delivered unless a later one supersedes it
	g.Check(bg)
	g.Flush() // each change is delivered unless a later one supersedes it
	r.step(time.Hour)
	g.Check(bg)
	g.Flush() // each change is delivered unless a later one supersedes it
	r.step(-time.Hour)
	g.Check(bg)
	g.Flush() // each change is delivered unless a later one supersedes it
	want := []State{Agreed, Disagree, Agreed}
	if len(seen) != len(want) {
		t.Fatalf("seen = %v", seen)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("seen = %v", seen)
		}
	}
}
