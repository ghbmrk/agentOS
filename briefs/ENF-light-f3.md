# ENF-light-f3: the trip light and the cut agree across a restart, a racing lift and a slow bulb

Board section: Devices, hardware and image (SPEC §13-14). Work item #6015 (parent #4305). Release findings from the reviews of #6012 (ENF-light-f1): Security comment 6924095548, L3 comment 6924122763, and the lens screen folded into the issue (comment 6924842047, item 1).

**Problem, checked on main f4d77d46:**
1. `cut.Trip` and `edgeCut.Trip` save the record before they raise the `Trip` alert. If the append fails, or the process exits between the two, a restart reads a tripped record and raises nothing: the box is cut with the light off and no open trip.
2. `Trip` raises its alert after it releases the cut's lock. A `Resume` or `Lift` between the unlock and the `Raise` saves a lift that does not cover the trip's alert, so the alert opens on an open box: the page offers no step for it and the light stays red.
3. The converse of 1 (lens item 1): a trip whose alert landed but whose cut record did not restarts with the box open, its trip open and the light red, and the page offers no resume or lift because the box is not cut.
4. `liftedLocked` calls `Resumed`/`LiftedCovered`, which call `Light.Show` while the cut's lock is held, so `Stage()` (every channel request) and `held()` wait on the bulb.

**Requirements:** KRN-12 (Trips, Response), NET-2 (Texts and calls).

1. **Start-up agrees with the record.** `openCut` and `openEdgeCut`, on a record that reads cut, raise `Trip` for that box when no open trip or missing record from it is open (`alert.Uncovered`). Test: the item-1 repro ends with the box cut, one trip open and the light red.
2. **Start-up cuts a trip it finds uncovered.** On a record that reads open, after the saved lift's close, an open trip or missing record from that box that no lift covers (not sealed: `alert.Uncovered`) is a trip whose cut record never landed. The box starts cut again, the record is saved (retried each tick if refused), and the log says why, so the owner has the page's resume or lift step and the light clears with it (fails closed, P5).
3. **A late trip alert on a lifted box is covered.** After `Trip`'s `Raise`, it takes the cut's lock again; if the box is open, a lift ran after this trip's stage was set, so that lift covers this trip: its alert is sealed (`alert.Reseal`), its ID added to the record's `Covers` and saved (retried each tick if refused), and the close runs. A box cut again meanwhile keeps the alert open for the next lift.
4. **The light is shown after the cut's lock is released.** `alert.CloseCovered` closes the paused-channel alert (core only) and the covered trips without showing the light; the cuts call it under their lock and `Alerts.Refresh` after the unlock. `Resumed` and `LiftedCovered` keep showing the light for other callers.
5. ASSUMPTIONS ENF-l-5 and ENF-l-15 drop the residuals this row closes.

**Scope:** `broker/enforcer/alert/alert.go`, `broker/enforcer/alert/zz_light_f3_test.go`, `broker/cmd/agentos-enforcer/cut.go`, `broker/cmd/agentos-enforcer/edgecut.go`, `broker/cmd/agentos-enforcer/zz_light_f3_test.go`, `broker/cmd/agentos-enforcer/daemon_test.go` (one test's comment and its added stage check), `broker/cmd/agentos-enforcer/ASSUMPTIONS.md`, this brief.

**Acceptance tests:**
- KRN-12: `agentos-enforcer::TestTrippedRecordRaisesTrip`. With the alert journal failing, a core and an edge trip, a close, the journal fixed and a start: the box is cut, one trip open, the light red. Catches item 1.
- KRN-12: `agentos-enforcer::TestUncoveredTripCutsAgainAtRestart`. A trip whose cut write is refused, then a restart: the box is cut, the trip open and the light red, and the owner's resume or lift turns it off. Catches item 3 of the problem.
- KRN-12: `agentos-enforcer::TestResumeRacingTripRaise`. A `Resume` (or edge `Lift`) run between the trip's stage and its `Raise` leaves the box open, no trip open and the light off, and a restart keeps it so. Catches item 2.
- KRN-12: `agentos-enforcer::TestSlowBulbDoesNotHoldStage`. With `Light.Show` blocked, a `Resume` or `Lift` in flight does not delay `Stage()` or `Cut()`. Catches item 4.
- KRN-12: `alert::TestCloseCoveredShowsNoLight` and `alert::TestUncoveredSkipsSealed`, `alert::TestCloseCoveredNoPause`.
- Mutgate kills (KRN-12): `agentos-enforcer::TestLateCoverSealed`, `agentos-enforcer::TestLateCoverSaveRetried`, `agentos-enforcer::TestBulbShownAfterUnlock`, `agentos-enforcer::TestStartUpRepairLogged`.

**Guard files:** none.

**Dependencies:** none open. #6751 (ENF-light-f2) edits page files only.

**Tier / gate:** tier A (`broker/enforcer`, `broker/cmd/agentos-enforcer`). L3 on the strongest model, the lens screen and a separate Security accept.

**Usage estimate:** one session, about 90k.
