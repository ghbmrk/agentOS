package main

import (
	"context"
	"math"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/clock"
	"github.com/ghbmrk/agentos/broker/control"
	"github.com/ghbmrk/agentos/broker/question"
)

// REQ: TIM-1, LOG-8

// These checks run as subtests of TestClockLineOnlyForExceptions, not as
// tests of their own: a new test name changes cmd/agentosd's run list,
// which (with an order risk the package already has) puts every test of
// the package in mutgate's scope (#6754).

// statusNote is note as control.Handler's STATUS reply shows it.
func statusNote(note string) string {
	h := &control.Handler{Engine: statusEngine{}, Auth: statusOwner{}, Notes: []func() string{func() string { return note }}}
	return h.Status()
}

// TIM-1-interval-fu-b (#5279, #6754 UX 1): every STATUS time check line
// reaches the owner whole through control.Handler (100 characters, its
// alphabet), names no restricted mode, and a disagreement names what waits
// and its lift (LOG-8).
func tim1StatusLineIsTheInterval(t *testing.T) {
	since := time.Date(2026, 11, 28, 9, 30, 0, 0, time.UTC)
	skews := []time.Duration{6 * time.Minute, 59 * time.Minute, time.Hour, 47 * time.Hour, 99 * 24 * time.Hour, 100 * 24 * time.Hour, math.MaxInt64, math.MinInt64}
	var cases []clock.Status
	for _, sk := range skews {
		for _, auth := range []bool{false, true} {
			cases = append(cases, clock.Status{State: clock.Disagree, Skew: sk, Since: since, Verified: true, Authenticated: auth})
		}
		cases = append(cases, clock.Status{State: clock.Held, Skew: sk, Since: since, Verified: true})
	}
	cases = append(cases,
		clock.Status{State: clock.Disagree, Since: since, Verified: true},
		clock.Status{State: clock.Disagree, Since: since, Verified: true, Authenticated: true},
		clock.Status{State: clock.NetworkOnly, Verified: true},
		clock.Status{State: clock.CarrierOnly, Verified: true},
		clock.Status{State: clock.NetworkOnly, Start: since},
		clock.Status{State: clock.Unchecked, Verified: true},
	)
	for _, s := range cases {
		l := clockLine(s, time.UTC)
		if len(l) > 100 || !strings.HasSuffix(statusNote(l), " "+l) {
			t.Errorf("%+v: line %q (%d characters) does not reach STATUS whole: %q", s, l, len(l), statusNote(l))
		}
		if !strings.HasPrefix(l, "Time check: ") || strings.Contains(strings.ToLower(l), "restricted") {
			t.Errorf("%+v: line %q", s, l)
		}
		// Without authenticated network time either clock may be wrong:
		// the line names no source as the wrong one (#6754 Security 1).
		if s.State == clock.Disagree && !s.Authenticated && (strings.Contains(l, "phone") || strings.Contains(l, "off by")) {
			t.Errorf("%+v: line %q blames one clock", s, l)
		}
		if strings.Contains(l, "phone time") {
			t.Errorf("%+v: line %q says phone time, not phone network", s, l)
		}
	}
	for _, c := range []struct {
		s    clock.Status
		want []string
	}{
		{clock.Status{State: clock.Disagree, Skew: 2 * time.Hour, Since: since, Verified: true}, []string{"Time check: clocks differ by 2 hours since 09:30", "holds wait", "until they agree", "questions go on"}},
		{clock.Status{State: clock.Disagree, Since: since, Verified: true}, []string{"unreadable since 09:30", "holds wait", "until time is confirmed", "questions go on"}},
		{clock.Status{State: clock.Disagree, Skew: -90 * time.Minute, Since: since, Verified: true, Authenticated: true}, []string{"phone-network time off by 1 hour since 09:30", "authenticated network time stands"}},
		{clock.Status{State: clock.Held, Skew: 10 * time.Minute, Since: since, Verified: true}, []string{"10 minutes at 09:30", "my own count of time stands"}},
		{clock.Status{State: clock.Disagree, Skew: 3 * 24 * time.Hour, Since: since, Verified: true}, []string{"3 days"}},
		{clock.Status{State: clock.Disagree, Skew: math.MinInt64, Since: since, Verified: true}, []string{"over 99 days"}},
		{clock.Status{State: clock.Disagree, Skew: math.MaxInt64, Since: since, Verified: true}, []string{"over 99 days"}},
		{clock.Status{State: clock.Disagree, Skew: 99 * 24 * time.Hour, Since: since, Verified: true}, []string{"99 days"}},
		{clock.Status{State: clock.Disagree, Skew: 48*time.Hour - time.Minute, Since: since, Verified: true}, []string{"47 hours"}},
		{clock.Status{State: clock.Disagree, Skew: 48 * time.Hour, Since: since, Verified: true}, []string{"2 days"}},
	} {
		if l := clockLine(c.s, time.UTC); !containsAll(l, c.want) {
			t.Errorf("%+v: line %q lacks one of %q", c.s, l, c.want)
		}
	}
	for _, c := range []struct {
		s    clock.Status
		want string
	}{
		{clock.Status{State: clock.Disagree, Since: since, Verified: true, Authenticated: true}, "Time check: saved check unreadable at 09:30; authenticated network time stands. Nothing to do."},
		{clock.Status{State: clock.Disagree, Since: since, Verified: true}, "Time check: saved check unreadable since 09:30; holds wait until time is confirmed, questions go on."},
		{clock.Status{State: clock.Disagree, Skew: 2 * time.Hour, Since: since, Verified: true, Authenticated: true}, "Time check: phone-network time off by 2 hours since 09:30; authenticated network time stands."},
		{clock.Status{State: clock.Disagree, Skew: 2 * time.Hour, Since: since, Verified: true}, "Time check: clocks differ by 2 hours since 09:30; holds wait until they agree, questions go on."},
		{clock.Status{State: clock.Held, Skew: time.Hour, Since: since, Verified: true}, "Time check: my clock jumped by 1 hour at 09:30, unconfirmed; my own count of time stands."},
		{clock.Status{State: clock.NetworkOnly, Start: since}, "Time check: not confirmed since start at 09:30 (waiting for network or phone-network time)."},
		{clock.Status{State: clock.NetworkOnly, Verified: true}, "Time check: network only (no phone-network time)."},
		{clock.Status{State: clock.CarrierOnly, Verified: true}, "Time check: phone network only (offline)."},
		{clock.Status{State: clock.Unchecked, Verified: true}, "Time check: not checked."},
	} {
		if l := clockLine(c.s, time.UTC); l != c.want {
			t.Errorf("%+v: line %q, want %q", c.s, l, c.want)
		}
	}
	if l := clockLine(clock.Status{State: clock.Agreed, Verified: true}, time.UTC); l != "" {
		t.Errorf("agreed: %q", l)
	}
}

func containsAll(s string, subs []string) bool {
	for _, w := range subs {
		if !strings.Contains(s, w) {
			return false
		}
	}
	return true
}

// With no guard open there is no interval: the line says what waits and
// names no restricted mode, and reaches STATUS whole (#1246, #5279).
func tim1NoGuardLineNamesNoRestrictedMode(t *testing.T) {
	var q questions
	l := q.Clock()
	if l != clockNotRunning || !strings.HasPrefix(l, "Time check: not running") || strings.Contains(strings.ToLower(l), "restricted") {
		t.Fatalf("no guard line %q", l)
	}
	if !containsAll(l, []string{"updates wait", "cannot ask you questions"}) || len(l) > 100 || !strings.HasSuffix(statusNote(l), " "+l) {
		t.Fatalf("no guard line %q reaches STATUS as %q", l, statusNote(l))
	}
}

// unopenedRefusesAsks: with no book open (no guard, #1246) the question
// tools refuse ask and status, as the no-guard STATUS line says, and pass
// on every other name (#6754 mutgate).
func unopenedRefusesAsks(t *testing.T, q *questions) {
	t.Helper()
	for _, name := range []string{question.ToolAsk, question.ToolStatus} {
		if _, handled, err := q.Call(context.Background(), "m", "l", name, nil); !handled || err == nil || !strings.Contains(err.Error(), "cannot text the owner now") {
			t.Fatalf("%s with no book: handled %v, err %v", name, handled, err)
		}
	}
	if _, handled, err := q.Call(context.Background(), "m", "l", "not-a-question-tool", nil); handled || err != nil {
		t.Fatalf("other tool with no book: handled %v, err %v", handled, err)
	}
}

// guardChecks: the guard openClock starts runs its loop, whose first
// check comes at once (Guard.Run), so STATUS reads a fresh check rather
// than only the saved one (#6754 mutgate).
func guardChecks(t *testing.T, g *clock.Guard) {
	t.Helper()
	if g == nil {
		t.Fatal("no guard open")
	}
	for end := time.Now().Add(10 * time.Second); g.Status().At.IsZero(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the guard's loop ran no check")
		}
	}
}

// bookLoopRuns: open starts the question book's loop, the only caller of
// Book.Tick here, which lapses questions to their defaults and texts held
// ones (#6754 Security 1). It shows in the goroutine stacks within 5 s.
func bookLoopRuns(t *testing.T) {
	t.Helper()
	buf := make([]byte, 1<<20)
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if strings.Contains(string(buf[:runtime.Stack(buf, true)]), "question.(*Book).Run(") {
			return
		}
		if time.Now().After(end) {
			t.Fatal("the question book's loop is not running")
		}
	}
}

// TIM-1-interval-fu-c (#5751): the question book reads the guard's
// interval. A box clock 3 hours ahead of the carrier gives the book both
// ends, not a refusal, and an ended ctx gives an error, never a time.
func tim1QuestionClockIsTheInterval(t *testing.T) {
	box := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	g, err := clock.New(clock.Config{
		Synced:  func() (bool, error) { return true, nil },
		Carrier: func(context.Context) (time.Time, error) { return box.Add(-3 * time.Hour), nil },
		Now:     func() time.Time { return box },
		Elapsed: func() time.Duration { return time.Hour },
		BootID:  func() string { return "boot" },
	})
	if err != nil {
		t.Fatal(err)
	}
	read := questionClock(g)
	lo, hi, err := read(context.Background())
	if err != nil || hi.Before(box) || lo.After(box.Add(-3*time.Hour+time.Minute)) {
		t.Fatalf("interval %v to %v, %v: want the carrier's time to the box clock's", lo, hi, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if lo, hi, err := read(ctx); err == nil || !lo.IsZero() || !hi.IsZero() {
		t.Fatalf("ended ctx: %v to %v, %v", lo, hi, err)
	}
}

// L3 blocker 1 on #7001: on an offline reboot with the hardware clock 5
// hours ahead of the floor, the guard pins the interval's start at the
// floor. The question book reads that reading as undated, so a question
// still goes out with its wait and defaults once the wait has run, and an
// ask-by is not closed at once.
func tim1UnverifiedBootStillDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clock.json")
	var mu sync.Mutex
	wall, mono, boot, synced := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), time.Duration(0), "b0", true
	rtc := wall
	guard := func() *clock.Guard {
		g, err := clock.New(clock.Config{
			StatePath: path,
			Now:       func() time.Time { mu.Lock(); defer mu.Unlock(); return wall.Add(mono) },
			Elapsed:   func() time.Duration { mu.Lock(); defer mu.Unlock(); return mono },
			BootID:    func() string { mu.Lock(); defer mu.Unlock(); return boot },
			RTC:       func() (time.Time, error) { mu.Lock(); defer mu.Unlock(); return rtc, nil },
			HostID:    func() string { return "0a1b2c3d-0000-4000-8000-000000000001" },
			Sync: func() (clock.SyncKind, error) {
				mu.Lock()
				defer mu.Unlock()
				if synced {
					return clock.SyncedNTS, nil
				}
				return clock.NotSynced, nil
			},
			Carrier: func(context.Context) (time.Time, error) { return time.Time{}, clock.ErrNoNetworkTime },
		})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	g := guard()
	if s := g.Check(context.Background()); !s.Verified {
		t.Fatalf("first boot not verified: %+v", s)
	}
	g.Flush()
	mu.Lock()
	wall, mono, boot, synced, rtc = wall.Add(5*time.Hour), 0, "b1", false, wall.Add(5*time.Hour)
	mu.Unlock()
	g = guard()
	if s := g.Check(context.Background()); s.Verified {
		t.Fatalf("offline boot verified: %+v", s)
	}
	var texts []string
	b, err := question.New(question.Config{
		Send:     func(s string) error { texts = append(texts, s); return nil },
		Interval: questionClock(g),
		Mono:     func() time.Duration { mu.Lock(); defer mu.Unlock(); return mono },
		Location: time.UTC,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	spec := question.Spec{Text: "Book the 9:30 slot?", Default: "yes", Wait: 30 * time.Minute}
	if _, err := b.Ask(ctx, "lin1", "q1", spec); err != nil {
		t.Fatal(err)
	}
	spec.AskWithin = 30 * time.Minute
	if _, err := b.Ask(ctx, "lin2", "q2", spec); err != nil {
		t.Fatal(err)
	}
	b.Tick(ctx)
	if st, _ := b.Status(ctx, "lin2", "q2", ""); st.State == question.NotAsked {
		t.Fatalf("ask-by closed at once on an unverified boot: %+v", st)
	}
	mu.Lock()
	mono += 31 * time.Minute
	mu.Unlock()
	b.Tick(ctx)
	if st, _ := b.Status(ctx, "lin1", "q1", ""); st.State != question.Defaulted {
		t.Fatalf("no default on an unverified boot: %+v, texts %q", st, texts)
	}
}
