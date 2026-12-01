package main

// REQ: NET-3

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/enforcer/alert"
	"github.com/ghbmrk/agentos/broker/enforcer/ap/push"
	"github.com/ghbmrk/agentos/broker/enforcer/wire"
)

// TestClearedStallTextsAgain (NET-3; #4569, #6017, #6849): the owner
// clears the APStalled alert while the access point is still stalled.
// The next stalled report raises it again and texts the owner, well
// inside the hour a text folds over (alert ENF-h-a3), while repeats on an
// open alert send nothing more. Catches a stall that, once cleared,
// reaches nobody who does not open home.
func TestClearedStallTextsAgain(t *testing.T) {
	var log []string
	var mu sync.Mutex
	n := bareAP(&log, &mu, nil, nil)
	now := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	var texts []string
	var err error
	if n.d.alerts, err = alert.New(alert.Config{
		Send:    func(a wire.Alert) error { texts = append(texts, a.Text); return nil },
		Light:   &fakeLight{},
		Journal: &memJournal{},
		Now:     func() time.Time { return now },
	}); err != nil {
		t.Fatal(err)
	}
	stalled := push.Result{Abandoned: push.MaxAbandoned}
	openStall := func() []alert.Record {
		var out []alert.Record
		for _, r := range n.d.alerts.Status().Open {
			if r.Kind == alert.APStalled {
				out = append(out, r)
			}
		}
		return out
	}

	n.report(n.points[0], 1, stalled, push.ErrStalled)
	if o := openStall(); len(o) != 1 || len(texts) != 1 {
		t.Fatalf("first stall: open %+v, texts %d; want one of each", o, len(texts))
	}
	// Repeats while the alert is open text nothing more (one alert, its
	// fold window not passed), from either access point.
	for i := 0; i < 3; i++ {
		now = now.Add(time.Minute)
		n.report(n.points[0], 1, stalled, push.ErrStalled)
	}
	n.report(n.points[1], 1, stalled, push.ErrStalled)
	if o := openStall(); len(o) != 1 || o[0].Count != 2 || len(texts) != 1 {
		t.Fatalf("repeats on an open alert: open %+v, texts %d; want one alert counting each point's start, one text", o, len(texts))
	}

	// The owner clears it on the page; both access points stay stalled.
	if err := n.d.alerts.Resolve(openStall()[0].ID); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	n.report(n.points[0], 1, stalled, push.ErrStalled)
	o := openStall()
	if len(o) != 1 || len(texts) != 2 {
		t.Fatalf("stall after a clear: open %+v, texts %d; want one open alert, a second text", o, len(texts))
	}
	if !slices.Equal(texts[:1], texts[1:]) {
		t.Fatalf("the second text %q differs from the first %q", texts[1], texts[0])
	}
	// The re-raised alert is new, not the cleared one reopened.
	if log := n.d.alerts.Log(); len(log) < 2 || o[0].ID == log[0].ID {
		t.Fatalf("re-raised alert reuses the cleared one: %+v", log)
	}
	// And it folds again: more stalled reports, at either access point,
	// send no third text inside the hour.
	now = now.Add(time.Minute)
	n.report(n.points[0], 1, stalled, push.ErrStalled)
	n.report(n.points[1], 1, stalled, push.ErrStalled)
	if len(texts) != 2 {
		t.Fatalf("%d texts, want 2", len(texts))
	}

	// A point that recovered and is not stalled raises nothing.
	if err := n.d.alerts.Resolve(openStall()[0].ID); err != nil {
		t.Fatal(err)
	}
	n.report(n.points[0], 1, push.Result{}, nil)
	n.report(n.points[1], 1, push.Result{}, nil)
	if o := openStall(); len(o) != 0 || len(texts) != 2 {
		t.Fatalf("after recovery: open %+v, texts %d", o, len(texts))
	}
}

// TestNewStallOnOpenAlertTextsAfterFold (NET-3; #6017, alert ENF-h-a3,
// #6998 L3 point 1): an APStalled alert the owner left open never
// silences a later stall. A second access point stalling a day later,
// and the same access point stalling again after a restart (the journal
// keeps the old alert open; the new process's point starts unlogged),
// each count on the open alert and text again, the hour having passed.
// Catches a dedup that replaces Raise's own fold instead of adding to it.
func TestNewStallOnOpenAlertTextsAfterFold(t *testing.T) {
	var log []string
	var mu sync.Mutex
	now := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	var texts []string
	j := &memJournal{}
	alerts := func() *alert.Alerts {
		a, err := alert.New(alert.Config{
			Send:    func(a wire.Alert) error { texts = append(texts, a.Text); return nil },
			Light:   &fakeLight{},
			Journal: j,
			Now:     func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	n := bareAP(&log, &mu, nil, nil)
	n.d.alerts = alerts()
	stalled := push.Result{Abandoned: push.MaxAbandoned}
	stall := func() alert.Record {
		t.Helper()
		for _, r := range n.d.alerts.Status().Open {
			if r.Kind == alert.APStalled {
				return r
			}
		}
		t.Fatal("no APStalled alert open")
		return alert.Record{}
	}

	n.report(n.points[0], 1, stalled, push.ErrStalled)
	// A second access point stalls a day later, the first alert still open.
	now = now.Add(24 * time.Hour)
	n.report(n.points[1], 1, stalled, push.ErrStalled)
	if r := stall(); len(texts) != 2 || r.Count != 2 || !r.Last.Equal(now) {
		t.Fatalf("second access point's stall: %d texts, alert %+v; want 2 texts, count 2, last now", len(texts), r)
	}

	// The same access point recovers and stalls again two days on.
	now = now.Add(time.Hour)
	n.report(n.points[0], 1, push.Result{}, nil)
	now = now.Add(48 * time.Hour)
	n.report(n.points[0], 1, stalled, push.ErrStalled)
	if r := stall(); len(texts) != 3 || r.Count != 3 {
		t.Fatalf("re-stall on an open alert: %d texts, alert %+v; want 3 texts, count 3", len(texts), r)
	}

	// A restart: the alerts come back from the journal with the alert
	// open, and the new process's access point starts with nothing logged.
	n = bareAP(&log, &mu, nil, nil)
	n.d.alerts = alerts()
	now = now.Add(48 * time.Hour)
	n.report(n.points[0], 1, stalled, push.ErrStalled)
	if r := stall(); len(texts) != 4 || r.Count != 4 {
		t.Fatalf("stall after a restart on an open alert: %d texts, alert %+v; want 4 texts, count 4", len(texts), r)
	}
}
