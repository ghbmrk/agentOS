package main

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"

	"github.com/ghbmrk/agentos/broker/enforcer/alert"
	"github.com/ghbmrk/agentos/broker/enforcer/nft"
	"github.com/ghbmrk/agentos/broker/enforcer/traffic"
)

// edgeDevice is the name the enforcer's alerts give the edge box.
const edgeDevice = "edge"

// edgeCut is the edge's cut (#5014, ASSUMPTIONS ENF-l-15): the edge past
// its daily byte cap reaches nothing through the enforcer, on any path,
// until the owner lifts the cut on the page with the passkey. The record
// is edgecut.json; the firewall's half is the drop's cut chain
// (nft.Drop.EdgeCut), which every drop the daemon writes carries from
// this record, so a restart's first load is already cut. It takes only
// its own lock and never the firewall's.
type edgeCut struct {
	store  fileStore
	alerts *alert.Alerts
	logf   func(string)

	mu sync.Mutex
	st edgeCutState
	// unsaved: a trip decided here whose write failed. Persist retries it
	// each tick and at Close; the cut is in force meanwhile.
	unsaved bool
	// unlifted: the edge is open but closing its alerts (Lifted) failed;
	// Persist retries it each tick (#4305 item 2).
	unlifted bool
}

type edgeCutState struct {
	Cut    bool   `json:"cut"`
	Reason string `json:"reason,omitempty"`
	// Day is the enforcer day (traffic.Day) of the overrun that cut.
	Day uint32 `json:"day,omitempty"`
	// Lifted is that day when the owner lifted the cut on it. The rest of
	// that day's overrun does not cut again: the edge stays past its cap
	// all day, and the drop holds its internet bytes there, so a lift
	// would otherwise last only until the next reading. A lift on a later
	// day leaves it 0: the new day's count starts from nothing, and its
	// overrun cuts.
	Lifted uint32 `json:"lifted,omitempty"`
	// Covers is the IDs of the trips and missing records open at the
	// owner's lift (alert.Cover, which seals them): all it closes, as the
	// core's cutState.Covers (#4305).
	Covers []uint64 `json:"covers,omitempty"`
}

// tamperAdvice ends the reason of a cut whose record is missing or does
// not read back: the fault is in the enforcer's state, not the edge.
const tamperAdvice = ". Someone may have tampered with the enforcer: check it before you lift the cut."

// trustAdvice ends the reason of a cut the edge's own bytes caused.
const trustAdvice = ". Lift the cut once you trust the edge again."

// openEdgeCut reads the record. One that is missing or does not read back
// is a cut: provisioning wrote it (provisionState) and nothing removes it,
// so its loss means root on the enforcer or lost state (#5399). The edge
// stays cut, the log says why, the alert for a missing record turns the
// light red, and the owner's lift writes the record whole again and
// resolves the alert (fails closed, P5). Such a cut carries no day.
func openEdgeCut(store fileStore, alerts *alert.Alerts, logf func(string)) (*edgeCut, error) {
	c := &edgeCut{store: store, alerts: alerts, logf: logf}
	b, err := store.Load()
	if err != nil {
		return nil, err
	}
	if b == nil {
		c.st = edgeCutState{Cut: true, Reason: "the record of the edge's cut is missing" + tamperAdvice}
		logf("edge cut: " + fileEdgeCut + " missing, the edge stays cut until you lift it on the page")
		recordMissing(alerts, edgeDevice, logf)
	} else if err := json.Unmarshal(b, &c.st); err != nil {
		c.st = edgeCutState{Cut: true, Reason: "the record of the edge's cut does not read back" + tamperAdvice}
		logf("edge cut: " + fileEdgeCut + " unreadable, the edge stays cut until you lift it on the page: " + err.Error())
		recordMissing(alerts, edgeDevice, logf)
	} else if !c.st.Cut {
		// An open edge whose lift's alerts are still open: the lift was
		// saved before a failed append or a crash closed them (#4305
		// item 2). The covered alerts are sealed again before anything is
		// raised, so a trip after the lift opens a new alert and stays.
		alerts.Reseal(c.st.Covers)
		if err := c.liftedLocked(); err != nil {
			logf("edge cut: the edge is not cut but its alerts did not close, retried each tick: " + err.Error())
		}
		// A trip no saved lift covers is one whose record never landed:
		// the edge is cut again, so the page offers the lift that clears
		// it (fails closed, #6015 lens item 1). It carries no day, as a
		// missing record's cut.
		if alerts.Uncovered(edgeDevice) {
			c.st = edgeCutState{Cut: true, Reason: "the edge tripped, but the record of its cut was not saved before the enforcer restarted" + trustAdvice}
			logf("edge cut: a trip of the edge was open with no cut saved, the edge is cut until you lift it on the page")
			if err := c.saveLocked(); err != nil {
				logf("edge cut: trip not saved, retried each tick; the edge is cut meanwhile: " + err.Error())
			}
		}
		alerts.Refresh()
	} else if !alerts.Uncovered(edgeDevice) {
		// A trip saved before its alert, whose append failed or never
		// ran: the cut stands, so the light must say so (#6015 item 1).
		logf("edge cut: the edge is cut but no trip was open, raised again")
		if _, err := alerts.Raise(alert.Trip, edgeDevice); err != nil {
			logf(fmt.Sprintf("edge cut: %v alert for %s: %v", alert.Trip, edgeDevice, err))
		}
	}
	return c, nil
}

// Cut reports whether the edge is cut, and why.
func (c *edgeCut) Cut() (bool, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st.Cut, c.st.Reason
}

// held reports whether the edge is cut, and whether the owner lifted a cut
// on day, which holds for the rest of it.
func (c *edgeCut) held(day uint32) (cut, lifted bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st.Cut, c.st.Lifted != 0 && c.st.Lifted == day
}

// Trip cuts the edge for an overrun on day and reports whether it was
// not cut before. An edge already cut, or lifted on day, costs nothing.
// The cut is in force before the write; a failed write leaves it unsaved
// and Persist retries it. The trip alert is raised outside the lock.
func (c *edgeCut) Trip(day uint32, reason string) bool {
	c.mu.Lock()
	if c.st.Cut || (c.st.Lifted != 0 && c.st.Lifted == day) {
		c.mu.Unlock()
		return false
	}
	c.st, c.unlifted = edgeCutState{Cut: true, Reason: reason, Day: day}, false
	err := c.saveLocked()
	c.mu.Unlock()
	if err != nil {
		c.logf("edge cut: trip not saved, retried each tick; the edge is cut meanwhile: " + err.Error())
	}
	r, err := c.alerts.Raise(alert.Trip, edgeDevice)
	if err != nil {
		c.logf(fmt.Sprintf("edge cut: %v alert for %s: %v", alert.Trip, edgeDevice, err))
	}
	c.coverLate(r.ID)
	return true
}

// coverLate covers trip alert id when the edge is open again: a Lift ran
// after this trip's cut was set but before its alert opened, so that lift
// covers it, as the core's cut.coverLate (#6015 item 2).
func (c *edgeCut) coverLate(id uint64) {
	c.mu.Lock()
	if id == 0 || c.st.Cut {
		c.mu.Unlock()
		return
	}
	if !slices.Contains(c.st.Covers, id) {
		c.alerts.Reseal([]uint64{id})
		c.st.Covers = append(slices.Clone(c.st.Covers), id)
		if err := c.saveLocked(); err != nil {
			c.logf("edge cut: a late trip's cover not saved, retried each tick: " + err.Error())
		}
	}
	err := c.liftedLocked()
	c.mu.Unlock()
	c.alerts.Refresh()
	if err != nil {
		c.logf("edge cut: the edge is not cut but its alerts did not close, retried each tick: " + err.Error())
	}
}

func (c *edgeCut) saveLocked() error {
	b, _ := json.Marshal(c.st)
	err := c.store.Save(b)
	c.unsaved = err != nil
	return err
}

// Persist retries an unsaved trip's write, and closing an open edge's
// alerts, logging a failure. The light is shown after c.mu is let go
// (#6015 item 3).
func (c *edgeCut) Persist() error {
	c.mu.Lock()
	closed, err := c.persistLocked()
	c.mu.Unlock()
	if closed {
		c.alerts.Refresh()
	}
	return err
}

func (c *edgeCut) persistLocked() (closed bool, err error) {
	if c.unlifted && !c.st.Cut {
		closed = true
		if err := c.liftedLocked(); err != nil {
			c.logf("edge cut: the edge is not cut but its alerts did not close, retried each tick: " + err.Error())
		} else {
			c.logf("edge cut: the edge's alerts closed")
		}
	}
	if !c.unsaved {
		return closed, nil
	}
	if err := c.saveLocked(); err != nil {
		return closed, err
	}
	c.logf("edge cut: trip saved")
	return closed, nil
}

// Lift lifts the cut on day. The page calls it only after the owner's
// passkey assertion on the page's own lift challenge; nothing on the
// channel reaches it. A lift that is not saved does not happen. A lift of
// a cut on its overrun's day holds for the rest of day, as does one of a
// cut with no day (a record missing or unreadable) when the edge is past
// its cap at the lift, so it is not cut again at the next reading (#5399
// item 4). Within its cap, it is not held: its next overrun cuts. The
// alerts close only once the lift is saved; on an edge already open they
// close too, so a lift retries a close that failed (#4305). The light is
// shown after c.mu is let go (#6015 item 3).
func (c *edgeCut) Lift(day uint32, past bool) error {
	c.mu.Lock()
	err := c.liftLocked(day, past)
	c.mu.Unlock()
	c.alerts.Refresh()
	return err
}

func (c *edgeCut) liftLocked(day uint32, past bool) error {
	if c.st.Cut {
		next := edgeCutState{Covers: c.alerts.Cover(edgeDevice)}
		if c.st.Day == day || c.st.Day == 0 && past {
			next.Lifted = day
		}
		b, _ := json.Marshal(next)
		if err := c.store.Save(b); err != nil {
			return err
		}
		c.st, c.unsaved = next, false
	}
	return c.liftedLocked()
}

// liftedLocked closes the open edge's trips and missing record its last
// lift covers (Covers); c.mu is held, so no trip lands between the cut's read and the close. Alerts
// takes no lock of the edge cut's. A failure leaves it owed. It does not
// show the light, so held and Cut never wait on the bulb (#6015 item 3).
func (c *edgeCut) liftedLocked() error {
	err := c.alerts.CloseCovered(edgeDevice, c.st.Covers, false)
	c.unlifted = err != nil
	return err
}

// tripEdge cuts the edge for why, a cause of its own bytes, and puts the
// cut in force at once.
func (d *Enforcer) tripEdge(why string) {
	if d.edge.Trip(traffic.Day(d.dp.Now()), why+trustAdvice) {
		d.dp.Logf("byte caps: edge: " + why + "; the edge is cut until you lift it on the enforcer's page")
		d.loadCut()
	}
}

// edgePast reports whether the edge is past its cap today, as the drop
// holds it: its count past the cap, or every cap held spent (the day
// unreadable, ENF-l-14). An unread table (net.unread) is not past: its
// held spend is the drop's, and a lift taken in that window must not hold
// the day after the table reads again (#5445 item 1).
func (d *Enforcer) edgePast() bool {
	d.fwMu.Lock()
	defer d.fwMu.Unlock()
	c := d.net.counter
	if c == nil {
		return true
	}
	n := c.Counts()
	return n.EdgeCount > n.EdgeCap
}

// pageEdge is the edge's cut as the page shows and lifts it (page.Edge).
type pageEdge struct{ d *Enforcer }

func (p pageEdge) Cut() (bool, string) { return p.d.edge.Cut() }

// LiftEdge is the page's lift, after the owner's tap: the record first,
// then the firewall.
func (p pageEdge) LiftEdge() error {
	d := p.d
	err := d.edge.Lift(traffic.Day(d.dp.Now()), d.edgePast())
	if cut, _ := d.edge.Cut(); !cut {
		d.loadCut() // lifted, though resolving its trips may have failed
	}
	return err
}

// holdDrop holds in p what the counts do not say: the caps of a port that
// merges segments spent (ENF-l-16), and the edge's cut as recorded. The
// kernel cuts the edge at the first byte past its cap (nft.TripSet) unless
// the edge is held: while its quota is not its count (the edge's port
// merged segments since the last full load the firewall took, the last
// full load could not read the table it replaced, or the day is
// unreadable and every cap spent, ENF-l-14), so an edge within its cap
// is never cut, and on the day the owner lifted its cut. The hold for a
// merge lasts until a full load starts the quota and TripSet afresh:
// a refused one leaves the spent quota running, which would fill the set
// (#5399 item 5). d.fwMu is held.
func (d *Enforcer) holdDrop(p *nft.Drop) {
	d.spendMerging(p)
	if d.net.unread {
		for i := range p.Groups {
			p.Groups[i].Count = max(p.Groups[i].Count, p.Groups[i].Cap)
		}
		p.EdgeCount = max(p.EdgeCount, p.EdgeCap)
	}
	cut, lifted := d.edge.held(p.Day)
	p.EdgeCut, p.EdgeHold = cut, lifted || d.net.edgeMerged || d.net.unread || d.net.counter == nil
}

// loadCut writes the drop again with the edge's cut as recorded now, so a
// trip or a lift is in force at once rather than at the next reading. The
// kernel already cut an edge whose quota stopped a byte (nft.TripSet), so
// a write that fails after a trip leaves the edge cut; it asks for a full
// load at the next tick, which carries the cut in the same transaction
// (syncFirewall), and a refused load shows on the page. Before the first
// load it does nothing: that load carries it.
func (d *Enforcer) loadCut() {
	d.fwMu.Lock()
	defer d.fwMu.Unlock()
	if d.loaded == "" {
		return
	}
	if err := d.loadCutLocked(); err != nil {
		d.net.reload = true
		d.dp.Logf("edge cut: firewall not updated, a full load follows at the next tick: " + err.Error())
	}
}

func (d *Enforcer) loadCutLocked() error {
	ctx, cancel := context.WithTimeout(context.Background(), d.dp.FireWait)
	defer cancel()
	running, err := d.dp.Fire.List(ctx, nft.Table)
	if err != nil {
		return err
	}
	text, err := nft.Drops(d.loadedDoc, d.cfg.Layout, running, d.drop(traffic.CapsOf(d.loadedDoc)))
	if err != nil {
		return fmt.Errorf("drop: %w", err)
	}
	return d.dp.Fire.Update(ctx, text)
}
