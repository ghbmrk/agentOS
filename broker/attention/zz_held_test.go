package attention_test

// A10 split with the D-309 gate (#4954 item 2): an approval a standing
// key would have covered but for the clerk's silent-failure gate is
// counted as held, neither necessary nor avoidable, so the gate's cost
// stays visible once it is wired.

import (
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/attention"
)

// REQ: A10, KEY-5

func split(t *testing.T, o *attention.Optimizer, nec, av, held int) {
	t.Helper()
	if n, a, h := o.Split(); n != nec || a != av || h != held {
		t.Fatalf("split: necessary %d avoidable %d held %d, want %d %d %d", n, a, h, nec, av, held)
	}
}

// A run that earned everything but the gate: the approvals after it are
// held while the gate is shut, avoidable once it opens, and the count
// survives a restart.
func TestHeldApprovals(t *testing.T) {
	st := &mem{}
	o := gated(t, st, nil) // no checked record: the gate is shut
	for i := range 12 {
		see(t, o, send("mail", i))
	}
	if sg := suggest(t, o); len(sg) != 0 {
		t.Fatalf("suggested with the gate shut: %+v", sg)
	}
	split(t, o, 10, 0, 2)

	o = gated(t, st, nil) // restart
	split(t, o, 10, 0, 2)

	if err := o.Record(effects("mail", "mail-", h0.Add(-60*24*time.Hour), 300, false)...); err != nil {
		t.Fatal(err)
	}
	see(t, o, send("mail", 12), send("mail", 13))
	split(t, o, 10, 2, 2)
}

// Only the gate holds an approval: one the class could never have a key
// for (a user-content clerk, an edit, an unverified argument) stays
// necessary with the gate shut, as with it open.
func TestHeldIsOnlyTheGate(t *testing.T) {
	o := gated(t, &mem{}, func(c *attention.Config) { c.UserContent = func(s string) bool { return s == "paste" } })
	for i := range 12 {
		see(t, o, send("paste", i))
	}
	split(t, o, 12, 0, 0)

	o = gated(t, &mem{}, nil)
	for i := range 10 {
		see(t, o, send("mail", i))
	}
	e, u := send("mail", 10), send("mail", 11)
	e.Edited, u.Verified = true, false
	see(t, o, e, u)
	split(t, o, 12, 0, 0)
}
