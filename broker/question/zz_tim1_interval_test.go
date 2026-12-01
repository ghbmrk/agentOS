package question

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// REQ: TIM-1, CH-15

// TIM-1-interval-fu-c (#5751): the book reads the clock guard's interval.
// A plain disagreement no longer holds questions: they are texted with a
// deadline from the interval's end, and default once its start passes it.
func TestTIM1DisagreementTextsAndDefaultsAtTheStart(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Quiet = nil })
	r.set(func() { r.early = 3 * time.Hour }) // carrier 3 hours behind the box
	st := r.ask("lin1", "q1", slot())
	if st.State != Waiting || !st.Deadline.Equal(r.clock.Add(30*time.Minute)) {
		t.Fatalf("asked under a disagreement: %+v, want waiting with a deadline from the interval's end", st)
	}
	if got := r.texts(); len(got) != 1 || !strings.Contains(got[0], "by 13:30") {
		t.Fatalf("texts %q, want the deadline from the interval's end", got)
	}
	// The wait has run on both the box clock and the monotonic clock, but
	// not by the interval's start: a default is a widening.
	r.advance(31 * time.Minute)
	r.b.Tick(context.Background())
	if st := r.status("lin1", "q1"); st.State != Waiting {
		t.Fatalf("defaulted before the interval's start passed the deadline: %+v", st)
	}
	if reply, ok := r.answer("Q100 9:00"); !ok || !strings.Contains(reply, "Got it") {
		t.Fatalf("answer inside the interval: %q %v", reply, ok)
	}
	r.ask("lin1", "q2", slot())
	r.advance(3*time.Hour + 30*time.Minute - time.Second)
	r.b.Tick(context.Background())
	if st := r.status("lin1", "q2"); st.State != Waiting {
		t.Fatalf("defaulted a second before the start passed: %+v", st)
	}
	r.advance(time.Second)
	r.b.Tick(context.Background())
	if st := r.status("lin1", "q2"); st.State != Defaulted {
		t.Fatalf("not defaulted once the start passed the deadline: %+v", st)
	}
}

// An answer that arrives after the deadline by the interval's start lapses
// the question before it is read, as the tick would.
func TestTIM1AnswerAfterTheStartPassedIsLate(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Quiet = nil })
	r.set(func() { r.late = time.Hour })
	r.ask("lin1", "q1", slot()) // deadline 14:30, from the interval's end
	r.advance(90*time.Minute - time.Second)
	if reply, _ := r.answer("Q100 9:00"); !strings.Contains(reply, "Got it") {
		t.Fatalf("answer before the start passed: %q", reply)
	}
	r.ask("lin1", "q2", slot()) // deadline 30 minutes after this interval's end
	r.advance(90 * time.Minute)
	if reply, _ := r.answer("Q101 9:00"); !strings.HasPrefix(reply, "Too late for Q101") {
		t.Fatalf("answer after the start passed: %q", reply)
	}
}

// An ask-by is a narrowing: it fires once the interval's end passes it,
// counted from the interval's start at the ask.
func TestTIM1AskByFiresAtTheEnd(t *testing.T) {
	r := newRig(t, nil)
	r.set(func() { r.quiet, r.late = true, 25*time.Minute })
	s := slot()
	s.AskWithin = 20 * time.Minute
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

// An interval a day wide, or with no known start, holds a text whenever
// any quiet hours are set, since every daily window falls in it.
func TestTIM1QuietHoursAndADayWideInterval(t *testing.T) {
	for _, set := range []bool{true, false} {
		r := newRig(t, func(c *Config) {
			c.Quiet = func(time.Time) bool { return false }
			c.QuietHours = func() bool { return set }
		})
		r.set(func() { r.late = 24 * time.Hour })
		r.ask("lin1", "q1", slot())
		if got := len(r.texts()) == 0; got != set {
			t.Fatalf("quiet hours set %v: held %v", set, got)
		}
	}
}

// The hour's pacing ends once the interval's start is an hour past the
// send, dated from the interval's end.
func TestTIM1HourOfPacingEndsAtTheStart(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Quiet, c.SendsPerHour, c.MaxSendsPerHour = nil, 1, 1 })
	r.set(func() { r.late = time.Hour })
	r.ask("lin1", "q1", slot())
	r.ask("lin2", "q2", slot())
	if n := len(r.texts()); n != 1 {
		t.Fatalf("texts %q, want one", r.texts())
	}
	r.advance(2*time.Hour - time.Minute)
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
	r.set(func() { r.late = time.Hour })
	r.ask("lin1", "q1", slot())
	r.answer("Q100 9:00")
	r.advance(DefaultKeep + time.Hour)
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
