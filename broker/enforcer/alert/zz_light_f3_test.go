package alert

import "testing"

// REQ: KRN-12

// TestCloseCoveredShowsNoLight (KRN-12 Response, #6015 item 3): the close
// the daemon's cuts run under their own lock shows nothing on the bulb, so
// a slow bulb never holds that lock; Refresh after it shows the result. It
// closes the paused-channel alert only when asked, and only the covered
// trips. Catches a close that waits on the bulb, or closes a trip no lift
// covered.
func TestCloseCoveredShowsNoLight(t *testing.T) {
	r := newRig(t, &journal{})
	r.a.Paused()
	covered, err := r.a.Raise(Trip, "core")
	if err != nil {
		t.Fatal(err)
	}
	ids := r.a.Cover("core")
	later, err := r.a.Raise(Trip, "core") // sealed: a new alert
	if err != nil || later.ID == covered.ID {
		t.Fatalf("a trip after the cover counted on it: %v %+v", err, later)
	}
	before := len(r.bulb.shown)
	if err := r.a.CloseCovered("core", ids, true); err != nil {
		t.Fatal(err)
	}
	if n := len(r.bulb.shown); n != before {
		t.Fatalf("CloseCovered showed the light %d times", n-before)
	}
	open := map[uint64]bool{}
	for _, o := range r.a.Status().Open {
		open[o.ID] = true
		if o.Kind == ChannelPaused {
			t.Fatal("the paused-channel alert stayed open")
		}
	}
	if open[covered.ID] || !open[later.ID] {
		t.Fatalf("closed the wrong trips: open %v", open)
	}
	if err := r.a.Refresh(); err != nil || r.bulb.now() != Red {
		t.Fatalf("Refresh: %v, light %v", err, r.bulb.now())
	}

	// Without paused, the paused-channel alert stays.
	r.a.Paused()
	if err := r.a.CloseCovered("core", r.a.Cover("core"), false); err != nil {
		t.Fatal(err)
	}
	if s := r.a.Status(); len(s.Open) != 1 || s.Open[0].Kind != ChannelPaused || s.Colour != Off {
		t.Fatalf("after the edge-style close: %+v", s)
	}
}

// TestUncoveredSkipsSealed (KRN-12 Response, #6015 items 1 and 2):
// Uncovered sees an open trip or missing record from the device that no
// lift sealed, and nothing else: not a sealed one, not another device's,
// not a kind that does not light. Catches a start-up that cuts a box for
// a trip its saved lift covers, or misses one it does not.
func TestUncoveredSkipsSealed(t *testing.T) {
	r := newRig(t, &journal{})
	if r.a.Uncovered("core") {
		t.Fatal("no alert, yet uncovered")
	}
	r.a.Paused()
	if _, err := r.a.Raise(Trip, "edge"); err != nil {
		t.Fatal(err)
	}
	if r.a.Uncovered("core") {
		t.Fatal("a paused channel or the edge's trip counted for the core")
	}
	if _, err := r.a.Raise(RecordMissing, "core"); err != nil {
		t.Fatal(err)
	}
	if !r.a.Uncovered("core") {
		t.Fatal("an open missing record not seen")
	}
	ids := r.a.Cover("core")
	if r.a.Uncovered("core") {
		t.Fatal("a sealed missing record counted")
	}
	// After a restart the seal is gone until Reseal restores it.
	r2 := newRig(t, r.j)
	if !r2.a.Uncovered("core") {
		t.Fatal("before Reseal, the open record not seen")
	}
	r2.a.Reseal(ids)
	if r2.a.Uncovered("core") {
		t.Fatal("a resealed missing record counted")
	}
	if _, err := r2.a.Raise(Trip, "core"); err != nil || !r2.a.Uncovered("core") {
		t.Fatalf("a trip after the reseal not seen: %v", err)
	}
}

// TestCloseCoveredNoPause (KRN-12 Response, #6015 item 3): a core close
// with no paused-channel alert open returns nil and closes the covered
// trips. Catches a missing-alert path that errs or skips the trips.
func TestCloseCoveredNoPause(t *testing.T) {
	r := newRig(t, &journal{})
	if _, err := r.a.Raise(Trip, "core"); err != nil {
		t.Fatal(err)
	}
	if err := r.a.CloseCovered("core", r.a.Cover("core"), true); err != nil {
		t.Fatal(err)
	}
	if s := r.a.Status(); len(s.Open) != 0 {
		t.Fatalf("left open: %+v", s.Open)
	}
}
