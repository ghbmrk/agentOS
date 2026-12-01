package question

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// REQ: TIM-1, CH-15

// TIM-1-interval-fu-c (#5751): the book reads the clock guard's interval.
// A narrow one (at most MaxWidth) dates the deadline from its end, and the
// default waits until its start passes it.
func TestTIM1NarrowIntervalDefaultsAtTheStart(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Quiet = nil })
	r.set(func() { r.early = DefaultMaxWidth }) // carrier 10 minutes behind the box
	st := r.ask("lin1", "q1", slot())
	if st.State != Waiting || !st.Deadline.Equal(r.clock.Add(30*time.Minute)) {
		t.Fatalf("asked on a narrow interval: %+v, want waiting with a deadline from the interval's end", st)
	}
	if got := r.texts(); len(got) != 1 || !strings.Contains(got[0], "by 13:30") {
		t.Fatalf("texts %q, want the deadline from the interval's end", got)
	}
	r.advance(40*time.Minute - time.Second)
	r.b.Tick(context.Background())
	if st := r.status("lin1", "q1"); st.State != Waiting {
		t.Fatalf("defaulted before the interval's start passed the deadline: %+v", st)
	}
	r.advance(time.Second)
	r.b.Tick(context.Background())
	if st := r.status("lin1", "q1"); st.State != Defaulted {
		t.Fatalf("not defaulted once the start passed the deadline: %+v", st)
	}
}

// A plain disagreement wider than MaxWidth dates nothing: questions still
// go out, with their wait, and default on the monotonic clock (Q15). The
// issue's failure path, every question held while the carrier disagrees,
// does not happen.
func TestTIM1WideDisagreementTextsAndDefaultsOnTheWait(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Quiet = nil })
	r.set(func() { r.early = 3 * time.Hour })
	if st := r.ask("lin1", "q1", slot()); st.State != Waiting || !st.Deadline.IsZero() {
		t.Fatalf("asked under a wide disagreement: %+v", st)
	}
	if got := r.texts(); len(got) != 1 || !strings.Contains(got[0], "within 30 minutes") {
		t.Fatalf("texts %q, want the wait", got)
	}
	r.advance(30 * time.Minute)
	r.b.Tick(context.Background())
	if st := r.status("lin1", "q1"); st.State != Defaulted {
		t.Fatalf("not defaulted once the wait ran on the monotonic clock: %+v", st)
	}
}

// Security 1 on #7001: one forged far-future carrier reading dates no
// record. Once the carrier agrees again, every question texted in the
// window has defaulted on its wait and the asker can ask again.
func TestTIM1FarFutureCarrierPoisonsNothing(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Quiet = nil })
	r.set(func() { r.late = 50 * 365 * 24 * time.Hour }) // a two-digit-year NITZ in 2076
	for i := range 6 {
		r.ask("a"+strconv.Itoa(i), "q", slot())
		r.advance(time.Minute)
		r.b.Tick(context.Background())
	}
	if n := len(r.texts()); n == 0 {
		t.Fatal("nothing texted under the far-future reading")
	}
	for _, x := range r.texts() {
		if strings.Contains(x, "2076") || !strings.Contains(x, "within") {
			t.Fatalf("text dated from the forged time: %q", x)
		}
	}
	r.set(func() { r.late = 0 })
	r.advance(3 * time.Hour)
	r.b.Tick(context.Background())
	if st := r.status("a0", "q"); st.State != Defaulted || st.Deadline.Year() > 2026 {
		t.Fatalf("a0 after recovery: %+v", st)
	}
	for i := range 6 {
		if st := r.status("a"+strconv.Itoa(i), "q"); st.Deadline.Year() > 2026 {
			t.Fatalf("a%d dated from the forged time: %+v", i, st)
		}
	}
	if _, err := r.b.Ask(context.Background(), "a0", "again", slot()); err != nil {
		t.Fatalf("a0 cannot ask after recovery: %v", err)
	}
}

// Security R1 on #7001: a question dated from a reading lapses on the
// monotonic clock, once the interval loses its start, only after its wait
// plus that reading's width, never before the time its text gave.
func TestTIM1DatedQuestionLapsesAfterItsTextsTime(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Quiet = nil })
	r.set(func() { r.late = 5 * time.Minute })
	r.ask("lin1", "q1", slot()) // "by 13:35"
	r.set(func() { r.noStart = true })
	r.advance(35*time.Minute - time.Second)
	r.b.Tick(context.Background())
	if st := r.status("lin1", "q1"); st.State != Waiting {
		t.Fatalf("lapsed before the time its text gave: %+v", st)
	}
	r.advance(time.Second)
	r.b.Tick(context.Background())
	if st := r.status("lin1", "q1"); st.State != Defaulted {
		t.Fatalf("not lapsed after wait and width: %+v", st)
	}
}

// An answer that arrives after the deadline by the interval's start lapses
// the question before it is read, as the tick would.
func TestTIM1AnswerAfterTheStartPassedIsLate(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Quiet = nil })
	r.set(func() { r.late = 10 * time.Minute })
	r.ask("lin1", "q1", slot()) // deadline 13:40, from the interval's end
	r.advance(40*time.Minute - time.Second)
	if reply, _ := r.answer("Q100 9:00"); !strings.Contains(reply, "Got it") {
		t.Fatalf("answer before the start passed: %q", reply)
	}
	r.ask("lin1", "q2", slot()) // deadline 40 minutes after this reading's start
	r.advance(40 * time.Minute)
	if reply, _ := r.answer("Q101 9:00"); !strings.HasPrefix(reply, "Too late for Q101") {
		t.Fatalf("answer after the start passed: %q", reply)
	}
}

// An ask-by is a narrowing: it fires once the interval's end passes it,
// counted from the interval's start at the ask.
func TestTIM1AskByFiresAtTheEnd(t *testing.T) {
	r := newRig(t, nil)
	r.set(func() { r.quiet, r.late = true, 10*time.Minute })
	s := slot()
	s.AskWithin = 5 * time.Minute
	r.ask("lin1", "q1", s)
	r.b.Tick(context.Background())
	if st := r.status("lin1", "q1"); st.State != NotAsked {
		t.Fatalf("held past its ask-by by the interval's end: %+v", st)
	}
	// On a point interval the same question is still held.
	r.set(func() { r.late = 0 })
	r.ask("lin1", "q2", s)
	r.b.Tick(context.Background())
	if st := r.status("lin1", "q2"); st.State != Held {
		t.Fatalf("not asked before its ask-by: %+v", st)
	}
}

// Quiet hours hold a text while any minute of the interval is inside them,
// so a clock moved either way neither starts nor ends them early.
func TestTIM1QuietHoursAnywhereInTheIntervalHold(t *testing.T) {
	r := newRig(t, func(c *Config) {
		c.Quiet = func(at time.Time) bool { // 14:10 to 14:20 only
			m := at.Hour()*60 + at.Minute()
			return m >= 14*60+10 && m < 14*60+20
		}
	})
	r.set(func() { r.late = 70 * time.Minute }) // 13:00 to 14:10
	r.ask("lin1", "q1", slot())
	if n := len(r.texts()); n != 0 {
		t.Fatalf("texted with quiet hours at the interval's end: %q", r.texts())
	}
	r.set(func() { r.late = 2 * time.Hour }) // 13:00 to 15:00
	r.b.Tick(context.Background())
	if n := len(r.texts()); n != 0 {
		t.Fatalf("texted with quiet hours inside the interval: %q", r.texts())
	}
	r.advance(80 * time.Minute) // 14:20 to 16:20
	r.b.Tick(context.Background())
	if n := len(r.texts()); n != 1 {
		t.Fatalf("texts %q, want one once the interval's start left quiet hours", r.texts())
	}
}

// #7001 round cap (UX 1, L3 1): an interval a day or more wide, or with no
// known start, cannot place quiet hours, so it holds no text and the
// question defaults on its wait: STATUS's "questions go on" holds in every
// state. A day less a minute still reads the span.
func TestTIM1QuietHoursCannotHoldAStalledClock(t *testing.T) {
	for _, c := range []struct {
		name    string
		noStart bool
		late    time.Duration
		texts   int
	}{
		{"no start", true, 0, 1},
		{"a day wide", false, 24 * time.Hour, 1},
		{"48 hours wide", false, 48 * time.Hour, 1},
		{"a day less a minute", false, 24*time.Hour - time.Minute, 0},
	} {
		r := newRig(t, nil) // the rig configures Quiet
		r.set(func() { r.quiet, r.noStart, r.late = true, c.noStart, c.late })
		r.ask("lin1", "q1", slot())
		if n := len(r.texts()); n != c.texts {
			t.Fatalf("%s: texts %q, want %d", c.name, r.texts(), c.texts)
		}
		if c.texts == 1 {
			r.advance(30 * time.Minute)
			r.b.Tick(context.Background())
			if st := r.status("lin1", "q1"); st.State != Defaulted {
				t.Fatalf("%s: not defaulted on its wait: %+v", c.name, st)
			}
		}
	}
}

// L3 round-cap release 2: an answer that arrives first after a monotonic
// lapse closes it undated too, so its reply names no time until a dated
// tick dates the close.
func TestTIM1AnswerFirstLapseIsNotBackdated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "questions.json")
	r := newRig(t, func(c *Config) { c.Quiet, c.Path = nil, path })
	r.ask("lin1", "q1", slot()) // "by 13:30"
	r.advance(80 * time.Minute)
	r.set(func() { r.noStart, r.mono = true, 0 })
	r.open()
	r.advance(41 * time.Minute) // 15:01, no tick
	if reply, _ := r.answer("Q100 9:00"); reply != `Too late for Q100: I went ahead with "9:30". Your answer is passed on.` {
		t.Fatalf("late reply %q", reply)
	}
}

// The hour's pacing ends once the interval's start is an hour past the
// send, dated from the interval's end.
func TestTIM1HourOfPacingEndsAtTheStart(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Quiet, c.SendsPerHour, c.MaxSendsPerHour = nil, 1, 1 })
	r.set(func() { r.late = 10 * time.Minute })
	r.ask("lin1", "q1", slot())
	r.ask("lin2", "q2", slot())
	if n := len(r.texts()); n != 1 {
		t.Fatalf("texts %q, want one", r.texts())
	}
	r.advance(70*time.Minute - time.Minute)
	r.b.Tick(context.Background())
	if n := len(r.texts()); n != 1 {
		t.Fatalf("second text before the start was an hour past the first's end: %q", r.texts())
	}
	r.advance(time.Minute)
	r.b.Tick(context.Background())
	if n := len(r.texts()); n != 2 {
		t.Fatalf("texts %q, want the second once the hour ended", r.texts())
	}
}

// A closed question keeps its tag until the interval's start is Keep past
// its close, dated from the interval's end, so a tag is never reused while
// the owner may still answer it.
func TestTIM1TagKeptUntilTheStartPassesKeep(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Quiet = nil })
	r.set(func() { r.late = 10 * time.Minute })
	r.ask("lin1", "q1", slot())
	r.answer("Q100 9:00")
	r.advance(DefaultKeep + 10*time.Minute)
	r.b.Tick(context.Background())
	if _, err := r.b.Status(context.Background(), "lin1", "q1", "m1"); err != nil {
		t.Fatalf("dropped before the start was Keep past the close: %v", err)
	}
	r.advance(time.Second)
	r.b.Tick(context.Background())
	if _, err := r.b.Status(context.Background(), "lin1", "q1", "m1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("kept once the start was Keep past the close: %v", err)
	}
}

// An inverted or failed reading has no known start: the book runs on the
// monotonic clock and texts the wait, never a time.
func TestTIM1BadReadingHasNoStart(t *testing.T) {
	for name, iv := range map[string]func(context.Context) (time.Time, time.Time, error){
		"inverted": func(context.Context) (time.Time, time.Time, error) {
			at := time.Date(2026, 10, 5, 13, 0, 0, 0, time.UTC)
			return at, at.Add(-time.Minute), nil
		},
		"error": func(context.Context) (time.Time, time.Time, error) {
			return time.Time{}, time.Time{}, errors.New("clock unread")
		},
		"no end": func(context.Context) (time.Time, time.Time, error) {
			return time.Date(2026, 10, 5, 13, 0, 0, 0, time.UTC), time.Time{}, nil
		},
	} {
		r := newRig(t, func(c *Config) { c.Quiet, c.Interval = nil, iv })
		r.ask("lin1", "q1", slot())
		if got := r.texts(); len(got) != 1 || !strings.Contains(got[0], "within 30 minutes") {
			t.Fatalf("%s: texts %q, want the wait", name, got)
		}
	}
}

// L3 delta on #7001 and Security R3: a question dated and texted before a
// reboot, reopened under a reading wider than MaxWidth (an offline boot's
// floor-pinned start), defaults on the monotonic clock after its wait plus
// MaxWidth from loading, and not a second before.
func TestTIM1LoadedDatedQuestionDefaultsOnAWideBoot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "questions.json")
	r := newRig(t, func(c *Config) { c.Quiet, c.Path = nil, path })
	if st := r.ask("lin1", "q1", slot()); st.Deadline.IsZero() {
		t.Fatalf("not dated before the reboot: %+v", st)
	}
	r.set(func() { r.early, r.mono = 5*time.Hour, 0 })
	r.open()
	r.advance(30*time.Minute + DefaultMaxWidth - time.Second)
	r.b.Tick(context.Background())
	if st := r.status("lin1", "q1"); st.State == Defaulted {
		t.Fatalf("defaulted before wait and MaxWidth from loading: %+v", st)
	}
	r.advance(time.Second)
	r.b.Tick(context.Background())
	if st := r.status("lin1", "q1"); st.State != Defaulted {
		t.Fatalf("never defaulted on a wide boot: %+v", st)
	}
}

// Potency 1 on #7001: an ask-by is a narrowing, so any reading's end
// judges it, dated or wide. A question held at a reboot with an ask-by is
// texted on a wide boot while its ask-by has not passed by the reading's
// end, and closes not asked once it has.
func TestTIM1LoadedAskByOnAWideBoot(t *testing.T) {
	for _, late := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "questions.json")
		r := newRig(t, func(c *Config) { c.Path = path })
		r.set(func() { r.quiet = true })
		s := slot()
		s.AskWithin = 20 * time.Minute
		r.ask("lin1", "q1", s)
		if late {
			r.advance(25 * time.Minute)
		}
		r.set(func() { r.quiet, r.early, r.mono = false, 5*time.Hour, 0 })
		r.open()
		r.b.Tick(context.Background())
		st := r.status("lin1", "q1")
		switch {
		case late && st.State != NotAsked:
			t.Fatalf("past its ask-by by the reading's end: %+v", st)
		case !late && (st.State != Waiting || len(r.texts()) != 1 || !strings.Contains(r.texts()[0], "within 30 minutes")):
			t.Fatalf("within its ask-by on a wide boot: %+v, texts %q", st, r.texts())
		}
	}
}

// UX 2 on #7001: a dated question that lapses on the monotonic clock after
// a reboot is closed undated, so a late reply names no time until a dated
// tick dates it, never the old deadline, while the digest still says the
// time the owner was given passed.
func TestTIM1MonotonicLapseIsNotBackdated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "questions.json")
	r := newRig(t, func(c *Config) { c.Quiet, c.Path = nil, path })
	r.ask("lin1", "q1", slot()) // "by 13:30"
	r.advance(80 * time.Minute)
	r.set(func() { r.noStart, r.mono = true, 0 })
	r.open()
	r.advance(41 * time.Minute) // 15:01
	r.b.Tick(context.Background())
	if reply, _ := r.answer("Q100 9:00"); reply != `Too late for Q100: I went ahead with "9:30". Your answer is passed on.` {
		t.Fatalf("late reply %q", reply)
	}
	if d := strings.Join(r.b.TakeDigest(), "\n"); !strings.Contains(d, "no reply by 13:30") {
		t.Fatalf("digest %q", d)
	}
	r.set(func() { r.noStart = false })
	r.b.Tick(context.Background())
	if reply, _ := r.answer("Q100 9:00"); !strings.Contains(reply, " at 15:01") {
		t.Fatalf("late reply once dated %q", reply)
	}
}
