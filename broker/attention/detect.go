package attention

import (
	"errors"
	"math"
	"time"
)

// Silent failures before standing keys (D-309, KEY-5). Silent failures per
// errand come to roughly steps x error rate x the share of failures nobody
// notices, so a key that takes the owner out of each step waits until the
// clerk is seen to catch its own failures. The measure comes only from the
// log: each effect with the clerk's own check of its resulting state
// (OWN-13), and each owner correction of an effect. A failure the owner
// never noticed either is invisible, so the measured rate is a lower bound
// on the true one; the settle window below gives the owner time to notice.

// Outcome is one effect a clerk ran, or the owner's later correction of
// it, as the log holds it. Every field comes from the kernel and the
// clerk, never from a planner.
type Outcome struct {
	Clerk string
	// Step is the effect's log ID, required: each step's effect and its
	// correction count once.
	Step string
	// Ran is when the effect ran, required; it places an effect in the
	// window. A correction's own Ran is never read (D-309 invariant 3).
	Ran time.Time
	// Flagged: the clerk's own check of the resulting state reported the
	// effect failed or unconfirmed (OWN-13).
	Flagged bool
	// Corrected: this record is the owner's correction of the effect (an
	// UNDO, a wrong verdict, OP-7, or a redo), not the effect itself. A
	// correction's Flagged is ignored: the effect's own flag decides.
	Corrected bool
	// At is when this record was logged, required; it is the measure's
	// clock, and it places a correction that arrives before its effect.
	At time.Time
}

// Window is how far back the measure looks, and Settle how old an effect
// must be before it counts: a correction can come days after the effect,
// and counting a fresh effect before the owner could correct it would
// lower the rate. Corrections that come later still count.
const (
	Window = 90 * 24 * time.Hour
	Settle = 7 * 24 * time.Hour
)

// record is one clerk's effects, by the UTC day each ran, and each step
// it has seen within Window, so a step counts once however often its outcome is
// delivered, and a correction is judged by the flag its effect carried.
type record struct {
	Days  map[string]*tally    `json:"days"`
	Steps map[string]*stepSeen `json:"steps,omitempty"`
}

type tally struct {
	Effects int `json:"effects"`
	Flagged int `json:"flagged,omitempty"`
	Silent  int `json:"silent,omitempty"`
}

// stepSeen is one step: the day its effect ran, whether that effect was
// logged and flagged, and whether a correction of it was counted.
type stepSeen struct {
	Day       string `json:"day"`
	Effect    bool   `json:"effect,omitempty"`
	Flagged   bool   `json:"flagged,omitempty"`
	Corrected bool   `json:"corrected,omitempty"`
}

const dayFmt = "2006-01-02"

// ErrOutcome: an outcome lacks its clerk, step, Ran or At, so it cannot
// be counted once and placed.
var ErrOutcome = errors.New("attention: an outcome needs its clerk, step, Ran and At")

// ErrFuture: a record is dated after the log's head (Config.Head). Only
// kernel-stamped times reach the measure, so a record dated ahead is
// refused rather than allowed to move its clock (#4950).
var ErrFuture = errors.New("attention: a record is dated after the log's head")

// Record logs one outcome. A step's effect counts once, as it ran, with
// the flag the clerk's check gave it; a repeat is ignored. A step's first
// correction counts as a silent failure unless the effect the record
// holds for that step was flagged; a correction's own Flagged is never
// read, and a correction of a step the record never saw counts as silent,
// so the bound only rises. Outcomes older than Window are dropped.
//
// The invariants (D-309; re-derived on #4945's step back):
//  1. Every outcome names its clerk and step and carries both times, none
//     after the log's head (a correction's Ran is not read), or the whole
//     call is refused before anything applies: a missing field is an
//     error, never a silent zero, and a time ahead of the log is refused.
//  2. A step's effect counts at most once, and its correction at most once.
//  3. Of a correction, only Clerk, Step and At are read. It is judged by
//     the effect the record holds for its step and placed on that step's
//     day, which is always its effect's Ran day. A correction that arrives
//     first sits on its own At's day only until its effect arrives, then
//     moves there. Both arrival orders give the same Measure, or a higher
//     Silent when the effect is outside the window: a correction of a step
//     the record no longer holds stays silent on its At day (invariant 5).
//  4. The window is enforced by pruning alone, after every clock move and
//     every record, so Measure counts exactly what the record holds.
//  5. Every input the record cannot judge moves the bound up or leaves
//     it, never down.
//
// Outcomes are applied in order and saved once.
func (o *Optimizer) Record(xs ...Outcome) error {
	head := o.cfg.Head()
	for _, x := range xs {
		if x.Clerk == "" || x.Step == "" || x.Ran.IsZero() || x.At.IsZero() {
			return ErrOutcome
		}
		if x.At.After(head) || (!x.Corrected && x.Ran.After(head)) {
			return ErrFuture
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, x := range xs {
		o.recordLocked(x)
	}
	return o.save()
}

func (o *Optimizer) recordLocked(x Outcome) {
	o.tick(x.At)
	r := o.st.Clerks[x.Clerk]
	if r == nil {
		r = &record{}
		o.st.Clerks[x.Clerk] = r
	}
	if r.Days == nil {
		r.Days = map[string]*tally{}
	}
	if r.Steps == nil {
		r.Steps = map[string]*stepSeen{}
	}
	// Days that have left the window, with their steps, go at the end of
	// every record, the outcome's own included (invariant 4).
	defer o.prune()
	// A step's day is its effect's Ran day, as in effects-first order.
	// Until its effect arrives, a correction-only step sits provisionally
	// on its correction's At (the log never stamps a correction before its
	// effect), so its silent failure counts meanwhile (invariant 5).
	st := r.Steps[x.Step]
	if st == nil {
		place := x.Ran
		if x.Corrected {
			place = x.At
		}
		st = &stepSeen{Day: place.UTC().Format(dayFmt)}
		r.Steps[x.Step] = st
	}
	switch {
	case !x.Corrected && !st.Effect:
		if st.Corrected { // the correction came first: leave its provisional day
			ranDay := x.Ran.UTC().Format(dayFmt)
			if ranDay < o.st.Now.Add(-Window).UTC().Format(dayFmt) {
				// As in effects-first order, an effect outside the window
				// does not count and its correction stays silent.
				return
			}
			o.day(r, st.Day).Silent--
			st.Day = ranDay
		}
		t := o.day(r, st.Day)
		st.Effect, st.Flagged = true, x.Flagged
		t.Effects++
		if x.Flagged {
			t.Flagged++
		}
		if st.Corrected && !x.Flagged {
			t.Silent++
		}
	case x.Corrected && !st.Corrected:
		st.Corrected = true
		if !st.Flagged { // set only with its effect
			o.day(r, st.Day).Silent++
		}
	}
}

// day is r's tally for day d, made if absent.
func (o *Optimizer) day(r *record, d string) *tally {
	t := r.Days[d]
	if t == nil {
		t = &tally{}
		r.Days[d] = t
	}
	return t
}

// tick advances the measure's clock and drops what has left the window,
// so the window is enforced in one place, at every clock move.
func (o *Optimizer) tick(at time.Time) {
	if at.After(o.st.Now) {
		o.st.Now = at
		o.prune()
	}
}

// prune drops every day that has left the window, with its corrections.
func (o *Optimizer) prune() {
	cut := o.st.Now.Add(-Window).UTC().Format(dayFmt)
	for _, r := range o.st.Clerks {
		for d := range r.Days {
			if d < cut {
				delete(r.Days, d)
			}
		}
		for s, st := range r.Steps {
			if st.Day < cut {
				delete(r.Steps, s)
			}
		}
	}
}

// Measure is one clerk's settled record: effects that ran between Window
// and Settle ago.
type Measure struct {
	// Effects counts the settled effects; Flagged the failures the
	// clerk's own check reported; Silent those only the owner found.
	Effects, Flagged, Silent int
	// Bound is the one-sided 95% upper bound (Wilson score) on the
	// silent-failure rate among unflagged effects, Silent over Effects
	// less Flagged; 1 with none. A silent failure can only be an
	// unflagged effect, so this is the chance that an effect the clerk
	// passed was wrong. It is never below KEY-5's Silent over Effects, and
	// a clerk that flags every effect gives no evidence, so its gate stays
	// shut (#4950).
	Bound float64
	// Ready: Bound is at most Config.MaxSilentPerMille. With no silent
	// failure at the 1% default, that takes at least 268 settled
	// unflagged effects.
	Ready bool
}

// Detection is the share of the clerk's known failures its own check
// caught; 1 when none is known.
func (m Measure) Detection() float64 {
	if m.Flagged+m.Silent == 0 {
		return 1
	}
	return float64(m.Flagged) / float64(m.Flagged+m.Silent)
}

// Measure returns clerk's settled record and whether it passes the gate.
func (o *Optimizer) Measure(clerk string) Measure {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.measureLocked(clerk)
}

func (o *Optimizer) measureLocked(clerk string) Measure {
	var m Measure
	if r := o.st.Clerks[clerk]; r != nil {
		// A day counts once all of it is Settle old. Days older than
		// Window are already gone: every clock move and record prunes.
		hi := o.st.Now.Add(-Settle).UTC().Add(-24 * time.Hour).Format(dayFmt)
		for d, t := range r.Days {
			if d <= hi {
				m.Effects += t.Effects
				m.Flagged += t.Flagged
				m.Silent += t.Silent
			}
		}
	}
	m.Bound = upper(m.Silent, m.Effects-m.Flagged)
	m.Ready = m.Bound*1000 <= float64(o.cfg.MaxSilentPerMille)
	return m
}

// upper is the one-sided 95% Wilson upper bound on s/n. A correction of
// an effect logged before the measure began can make s exceed n; s is
// capped at n, so the bound is then 1 and the gate stays shut.
func upper(s, n int) float64 {
	if n <= 0 {
		return 1
	}
	s = min(s, n)
	const z = 1.6448536269514722
	fn := float64(n)
	p := float64(s) / fn
	z2 := z * z
	return (p + z2/(2*fn) + z*math.Sqrt(p*(1-p)/fn+z2/(4*fn*fn))) / (1 + z2/fn)
}
