package attention_test

// #4950 (KEY-5-silent-clock): the D-309 measure's clock stops at the
// log's head, a clerk that flags every effect gives no evidence, and the
// two arrival orders differ only upward, when an effect is outside the
// window.

import (
	"errors"
	"math/rand"
	"strconv"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/attention"
	"github.com/ghbmrk/agentos/broker/kernel/key"
)

// REQ: KEY-5

var h0 = time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)

type mem struct{ b []byte }

func (m *mem) Load() ([]byte, error) { return m.b, nil }
func (m *mem) Save(b []byte) error   { m.b = append([]byte(nil), b...); return nil }

// opt is an optimizer whose log head is *head.
func opt(t *testing.T, head *time.Time) *attention.Optimizer {
	t.Helper()
	o, err := attention.New(attention.Config{Store: &mem{}, UserContent: func(string) bool { return false },
		Head: func() time.Time { return *head }})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// rec records xs, then moves the clock to the head, as the digest's
// offer does.
func rec(t *testing.T, o *attention.Optimizer, xs ...attention.Outcome) {
	t.Helper()
	if err := o.Record(xs...); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Due(time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
}

// effects are n effects of clerk, an hour apart from start; every one
// flagged when flag is set.
func effects(clerk, prefix string, start time.Time, n int, flag bool) []attention.Outcome {
	xs := make([]attention.Outcome, n)
	for i := range xs {
		at := start.Add(time.Duration(i) * time.Hour)
		xs[i] = attention.Outcome{Clerk: clerk, Step: prefix + strconv.Itoa(i), Ran: at, At: at, Flagged: flag}
	}
	return xs
}

func TestHeadIsRequired(t *testing.T) {
	if _, err := attention.New(attention.Config{Store: &mem{}, UserContent: func(string) bool { return false }}); err == nil {
		t.Fatal("New without Head: no error")
	}
}

// A record dated after the log's head is refused, the whole call with it,
// and leaves the measure as it was. A correction's Ran is not read.
func TestFutureRecordRefused(t *testing.T) {
	head := h0
	o := opt(t, &head)
	rec(t, o, effects("pay", "old", h0.Add(-40*24*time.Hour), 300, false)...)
	before := o.Measure("pay")
	if !before.Ready {
		t.Fatalf("clean record not ready: %+v", before)
	}
	ahead := h0.Add(time.Second)
	for name, xs := range map[string][]attention.Outcome{
		"effect At":   {{Clerk: "pay", Step: "f1", Ran: h0, At: ahead}},
		"effect Ran":  {{Clerk: "pay", Step: "f2", Ran: ahead, At: h0}},
		"correction":  {{Clerk: "pay", Step: "f3", Ran: h0, At: ahead, Corrected: true}},
		"second item": {{Clerk: "pay", Step: "old7", Ran: h0, At: h0, Corrected: true}, {Clerk: "pay", Step: "f4", Ran: h0, At: ahead}},
	} {
		if err := o.Record(xs...); !errors.Is(err, attention.ErrFuture) {
			t.Fatalf("%s: err %v, want ErrFuture", name, err)
		}
		if m := o.Measure("pay"); m != before {
			t.Fatalf("%s: measure moved: %+v, was %+v", name, m, before)
		}
	}
	// A correction's own Ran is never read, so a future one is no reason
	// to refuse it.
	rec(t, o, attention.Outcome{Clerk: "pay", Step: "old6", Ran: ahead, At: h0, Corrected: true})
	if m := o.Measure("pay"); m.Silent != 1 {
		t.Fatalf("correction with a future Ran: %+v", m)
	}
	d := attention.Decision{Clerk: "pay", Verb: key.Send, Approved: true, Verified: true, Content: "template:x", At: ahead}
	if err := o.Observe(d); !errors.Is(err, attention.ErrFuture) {
		t.Fatalf("Observe ahead of the head: %v", err)
	}
}

// The failure path of #4950: fresh effects must not settle before the
// owner could correct them. No record and no offer clock moves the
// measure past the log's head; the head moving does.
func TestFutureCannotSettleFreshEffects(t *testing.T) {
	head := h0
	o := opt(t, &head)
	rec(t, o, effects("pay", "new", h0.Add(-150*time.Hour), 150, false)...)
	if m := o.Measure("pay"); m.Effects != 0 {
		t.Fatalf("fresh effects counted: %+v", m)
	}
	far := h0.Add(30 * 24 * time.Hour)
	if err := o.Record(attention.Outcome{Clerk: "x", Step: "far", Ran: far, At: far}); !errors.Is(err, attention.ErrFuture) {
		t.Fatalf("far-future record: %v", err)
	}
	if _, err := o.Due(far); err != nil {
		t.Fatal(err)
	}
	if m := o.Measure("pay"); m.Effects != 0 {
		t.Fatalf("an offer clock past the head settled fresh effects: %+v", m)
	}
	head = far
	if _, err := o.Due(far); err != nil {
		t.Fatal(err)
	}
	if m := o.Measure("pay"); m.Effects != 150 {
		t.Fatalf("head moved 30 days: %+v", m)
	}
}

// A clerk that flags every effect has no silent failure by construction;
// its flags carry no evidence, so its gate stays shut. The bound is over
// unflagged effects, so it is never below KEY-5's Silent over Effects.
func TestFlagEverythingKeepsGateShut(t *testing.T) {
	head := h0
	settled := h0.Add(-60 * 24 * time.Hour)
	all := opt(t, &head)
	rec(t, all, effects("pay", "e", settled, 1000, true)...)
	if m := all.Measure("pay"); m.Effects != 1000 || m.Silent != 0 || m.Ready || m.Bound != 1 {
		t.Fatalf("every effect flagged: %+v", m)
	}
	half := opt(t, &head)
	rec(t, half, effects("pay", "f", settled, 300, true)...)
	rec(t, half, effects("pay", "u", settled.Add(300*time.Hour), 300, false)...)
	if m := half.Measure("pay"); !m.Ready {
		t.Fatalf("300 clean unflagged effects beside 300 flagged: %+v", m)
	}
	// Same effects and silent failures; the record with flags has fewer
	// unflagged effects, so a higher bound.
	plain, flags := opt(t, &head), opt(t, &head)
	rec(t, plain, effects("pay", "a", settled, 400, false)...)
	rec(t, flags, effects("pay", "a", settled, 300, false)...)
	rec(t, flags, effects("pay", "b", settled.Add(300*time.Hour), 100, true)...)
	for _, o := range []*attention.Optimizer{plain, flags} {
		rec(t, o, attention.Outcome{Clerk: "pay", Step: "a0", Ran: h0, At: h0, Corrected: true})
	}
	p, f := plain.Measure("pay"), flags.Measure("pay")
	if p.Effects != f.Effects || p.Silent != 1 || f.Silent != 1 || !(f.Bound > p.Bound) {
		t.Fatalf("flags did not raise the bound: plain %+v flags %+v", p, f)
	}
}

// Both arrival orders give the same measure when every effect is inside
// the window as it arrives; otherwise they may differ, and only upward
// (invariant 3, restated on #4950). Effects always match the oracle.
func TestArrivalOrdersAtWindowEdge(t *testing.T) {
	const day = 24 * time.Hour
	rng := rand.New(rand.NewSource(4950))
	diverged := 0
	for trial := range 400 {
		maxAge := 85 // every effect stays in the window as it arrives
		if trial%2 == 1 {
			maxAge = 110
		}
		var es, cs []attention.Outcome
		silent := map[string]bool{}
		for i := range 20 + rng.Intn(30) {
			age := time.Duration(rng.Intn(maxAge*24)) * time.Hour
			ran := h0.Add(-age)
			s := "s" + strconv.Itoa(i)
			f := rng.Intn(4) == 0
			es = append(es, attention.Outcome{Clerk: "pay", Step: s, Ran: ran, At: ran, Flagged: f})
			if rng.Intn(3) == 0 {
				silent[s] = !f
				lag := time.Duration(rng.Intn(int(age/time.Hour)+1)) * time.Hour
				cs = append(cs, attention.Outcome{Clerk: "pay", Step: s, Corrected: true, Ran: ran, At: ran.Add(lag), Flagged: rng.Intn(2) == 0})
			}
		}
		clocks := []int{0, 3, 8, 20, 40}
		run := func(first, second []attention.Outcome) []attention.Measure {
			head := h0
			o := opt(t, &head)
			for _, xs := range [][]attention.Outcome{first, second} {
				if err := o.Record(xs...); err != nil { // each batch on its own clock
					t.Fatal(err)
				}
			}
			var ms []attention.Measure
			for _, d := range clocks {
				head = h0.Add(time.Duration(d) * day)
				if _, err := o.Due(head); err != nil {
					t.Fatal(err)
				}
				ms = append(ms, o.Measure("pay"))
			}
			return ms
		}
		a, b := run(cs, es), run(es, cs)
		for i, d := range clocks {
			now := h0.Add(time.Duration(d) * day)
			lo := now.Add(-attention.Window).UTC().Format("2006-01-02")
			hi := now.Add(-attention.Settle - day).UTC().Format("2006-01-02")
			eff, sil := 0, 0
			for _, e := range es {
				if dd := e.Ran.UTC().Format("2006-01-02"); dd >= lo && dd <= hi {
					eff++
					if silent[e.Step] {
						sil++
					}
				}
			}
			for _, m := range []attention.Measure{a[i], b[i]} {
				if m.Effects != eff || m.Silent < sil {
					t.Fatalf("trial %d +%dd: oracle effects %d silent >= %d; corrections first %+v, effects first %+v", trial, d, eff, sil, a[i], b[i])
				}
			}
			if a[i] != b[i] {
				if maxAge == 85 {
					t.Fatalf("trial %d +%dd: orders differ with every effect in the window: %+v vs %+v", trial, d, a[i], b[i])
				}
				diverged++
			}
		}
	}
	if diverged == 0 {
		t.Fatal("no divergence at the window edge: the sample no longer reaches it")
	}
}
