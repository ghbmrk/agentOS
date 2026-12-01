package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/ghbmrk/agentos/broker/enforcer/alert"
	"github.com/ghbmrk/agentos/broker/enforcer/channel"
)

// coreDevice is the name the enforcer's alerts give the core box.
const coreDevice = "core"

// cut is the core trip at the enforcer as far as this slice builds it
// (ASSUMPTIONS ENF-l-5): the channel's Cut and the page's Channel. A
// frame outside the format or a burst past a rate trips it; it survives a
// restart; only the page lifts it, after the owner's passkey (NET-4,
// KRN-12 Response). DECOY-d adds the firewall's cut, the "core reflashed"
// step and the head store's trip on top of it.
type cut struct {
	store  fileStore
	alerts *alert.Alerts
	logf   func(string)

	mu     sync.Mutex
	stage  channel.Stage
	reason string
	// unsaved: a trip decided here whose cut.json write failed. Persist
	// retries it each tick and at Close, and the channel listener takes
	// no connection meanwhile (#4755 item 1).
	unsaved bool
	// unlifted: the core is open but closing its alerts (Resumed,
	// Lifted) failed, so the light may be red with no cut standing.
	// Persist retries it each tick (#4305 item 2).
	unlifted bool
	// covers is what the last lift covers (cutState.Covers).
	covers []uint64
}

type cutState struct {
	Tripped bool   `json:"tripped"`
	Reason  string `json:"reason,omitempty"`
	// Covers is the IDs of the trips and missing records open when the
	// owner lifted the cut (alert.Cover, which seals them): all the lift
	// closes, then or on a retry. A trip after it opens a new alert, so
	// one whose record write never landed is not covered, and a restart
	// that finds the core open leaves it red (#4305).
	Covers []uint64 `json:"covers,omitempty"`
}

func openCut(store fileStore, alerts *alert.Alerts, logf func(string)) (*cut, error) {
	c := &cut{store: store, alerts: alerts, logf: logf}
	b, err := store.Load()
	if err != nil {
		return nil, err
	}
	if b == nil {
		// Provisioning wrote it (provisionState) and nothing removes it,
		// so its loss means root on the enforcer or lost state (#5399).
		c.stage, c.reason = channel.Tripped, "the record of the core's cut is missing. Someone may have tampered with the enforcer: check it before you resume the core's channel."
		logf("cut: " + fileCut + " missing, the core stays cut until you resume it on the page")
		recordMissing(alerts, coreDevice, logf)
		return c, nil
	}
	var st cutState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, errors.New("cut: state unreadable")
	}
	if st.Tripped {
		c.stage, c.reason = channel.Tripped, st.Reason
		// A trip saved before its alert, whose append failed or never
		// ran: the cut stands, so the light must say so (#6015 item 1).
		if !alerts.Uncovered(coreDevice) {
			logf("cut: the core is cut but no trip was open, raised again")
			if _, err := alerts.Raise(alert.Trip, coreDevice); err != nil {
				logf(fmt.Sprintf("cut: %v alert for %s: %v", alert.Trip, coreDevice, err))
			}
		}
		return c, nil
	}
	// An open core whose lift's alerts are still open: the lift was
	// saved before a failed append or a crash closed them (#4305 item 2).
	// The covered alerts are sealed again before anything is raised.
	c.covers = st.Covers
	alerts.Reseal(c.covers)
	if err := c.liftedLocked(); err != nil {
		logf("cut: the core is not cut but its alerts did not close, retried each tick: " + err.Error())
	}
	// A trip no saved lift covers is one whose cut record never landed:
	// the core is cut again, so the page offers the resume that clears
	// it (fails closed, #6015 lens item 1).
	if alerts.Uncovered(coreDevice) {
		c.stage, c.reason = channel.Tripped, lostCutReason
		logf("cut: a trip of the core was open with no cut saved, the core is cut until you resume it on the page")
		if err := c.saveLocked(); err != nil {
			logf("cut: trip not saved, retried each tick; the channel takes no connection until it is: " + err.Error())
		}
	}
	alerts.Refresh()
	return c, nil
}

// lostCutReason is the cut start-up restores for a trip whose record was
// lost.
const lostCutReason = "the core tripped, but the record of its cut was not saved before the enforcer restarted. Check what tripped it before you resume the core's channel."

// Stage is the channel's question before every request. It takes only
// the cut's own lock and never calls the channel.
func (c *cut) Stage() channel.Stage {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stage
}

// Trip cuts the core. A core already cut costs nothing more: no write, no
// alert (#4606). The stage is in force before the write, so a failed
// write still leaves the core cut; the trip is then unsaved, and Persist
// retries the write until it lands (KRN-12 Response, #4755 item 1).
func (c *cut) Trip(reason string) {
	c.mu.Lock()
	if c.stage == channel.Tripped {
		c.mu.Unlock()
		return
	}
	c.stage, c.reason, c.unlifted = channel.Tripped, reason, false
	err := c.saveLocked()
	c.mu.Unlock()
	if err != nil {
		c.logf("cut: trip not saved, retried each tick; the channel takes no connection until it is: " + err.Error())
	}
	r, err := c.alerts.Raise(alert.Trip, coreDevice)
	if err != nil {
		c.logf(fmt.Sprintf("cut: %v alert for %s: %v", alert.Trip, coreDevice, err))
	}
	c.alerts.Paused()
	c.coverLate(r.ID)
}

// coverLate covers trip alert id when the core is open again: a Resume ran
// after this trip's stage was set but before its alert opened, so the lift
// saved no cover for it, and the alert would hold the light red over an
// open core with no step on the page (#6015 item 2). That lift lifted this
// trip's cut, so it covers its alert: the ID is sealed, added to the saved
// lift's covers and closed. A core cut again meanwhile keeps the alert
// for the next lift. Raise runs outside c.mu, since Send takes the
// channel's lock and the channel takes c.mu in Stage.
func (c *cut) coverLate(id uint64) {
	c.mu.Lock()
	if id == 0 || c.stage != channel.Open {
		c.mu.Unlock()
		return
	}
	if !slices.Contains(c.covers, id) {
		c.alerts.Reseal([]uint64{id})
		c.covers = append(slices.Clone(c.covers), id)
		if err := c.saveLocked(); err != nil {
			c.logf("cut: a late trip's cover not saved, retried each tick: " + err.Error())
		}
	}
	err := c.liftedLocked()
	c.mu.Unlock()
	c.alerts.Refresh()
	if err != nil {
		c.logf("cut: the core is not cut but its alerts did not close, retried each tick: " + err.Error())
	}
}

// saveLocked writes the stage in force, with the last lift's covers on an
// open core; c.mu is held. A failure marks the state unsaved.
func (c *cut) saveLocked() error {
	st := cutState{Tripped: c.stage == channel.Tripped, Reason: c.reason}
	if !st.Tripped {
		st.Covers = c.covers
	}
	b, _ := json.Marshal(st)
	err := c.store.Save(b)
	c.unsaved = err != nil
	return err
}

// Persist retries an unsaved trip's write. The run loop calls it each
// tick and Close once more, so a trip outlives a disk that failed for a
// while; only a power loss before any write lands loses it (ASSUMPTIONS
// ENF-l-5).
// It also retries closing an open core's alerts, logging a failure, so a
// light left red by a failed lift goes off once the journal takes it.
// The light is shown after c.mu is let go (#6015 item 3).
func (c *cut) Persist() error {
	c.mu.Lock()
	closed, err := c.persistLocked()
	c.mu.Unlock()
	if closed {
		c.alerts.Refresh()
	}
	return err
}

func (c *cut) persistLocked() (closed bool, err error) {
	if c.unlifted && c.stage == channel.Open {
		closed = true
		if err := c.liftedLocked(); err != nil {
			c.logf("cut: the core is not cut but its alerts did not close, retried each tick: " + err.Error())
		} else {
			c.logf("cut: the core's alerts closed")
		}
	}
	if !c.unsaved {
		return closed, nil
	}
	if err := c.saveLocked(); err != nil {
		return closed, err
	}
	c.logf("cut: trip saved")
	return closed, nil
}

// Unsaved reports whether a trip decided here is not yet on disk.
func (c *cut) Unsaved() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.unsaved
}

// Paused is the page's view of the channel: paused while the core is
// cut.
func (c *cut) Paused() bool { return c.Stage() != channel.Open }

// Resume lifts the cut. The page calls it only after the owner's passkey
// assertion on the page's own resume challenge (page ActResume); nothing
// on the channel reaches it. The alerts close only once the lift is
// saved, so the light stays red while the cut stands; on a core already
// open they close too, so a resume retries a close that failed (#4305).
// The light is shown after c.mu is let go (#6015 item 3).
func (c *cut) Resume() error {
	c.mu.Lock()
	err := c.resumeLocked()
	c.mu.Unlock()
	c.alerts.Refresh()
	return err
}

func (c *cut) resumeLocked() error {
	if c.stage != channel.Open {
		covers := c.alerts.Cover(coreDevice)
		b, _ := json.Marshal(cutState{Covers: covers})
		if err := c.store.Save(b); err != nil {
			return err // still cut: a lift that is not saved does not happen
		}
		c.stage, c.reason, c.unsaved, c.covers = channel.Open, "", false, covers
	}
	return c.liftedLocked()
}

// liftedLocked closes the open core's paused-channel alert and the trips
// and missing record its last lift covers (covers); c.mu is held, so no trip lands between the stage
// read and the close, where a late Lifted would close a trip whose cut
// stands. Alerts takes no lock of the cut's. A failure leaves it owed. It
// does not show the light, so Stage never waits on the bulb: the caller
// shows it (Refresh) once c.mu is let go (#6015 item 3).
func (c *cut) liftedLocked() error {
	err := c.alerts.CloseCovered(coreDevice, c.covers, true)
	c.unlifted = err != nil
	return err
}

// recordMissing raises the alert for a box whose cut record is missing or
// does not read back (#5399): the light turns red, and the owner's lift
// or resume resolves it (alert.Lifted).
func recordMissing(alerts *alert.Alerts, device string, logf func(string)) {
	if _, err := alerts.Raise(alert.RecordMissing, device); err != nil {
		logf(fmt.Sprintf("cut: %v alert for %s: %v", alert.RecordMissing, device, err))
	}
}
