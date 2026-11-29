package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/enforcer/alert"
	"github.com/ghbmrk/agentos/broker/enforcer/channel"
	"github.com/ghbmrk/agentos/broker/enforcer/page"
	"github.com/ghbmrk/agentos/broker/enforcer/wire"
)

// REQ: KRN-12, NET-2

// TestTrippedRecordRaisesTrip (KRN-12 Response, #6015 item 1; Security
// point 1 on #6012): a trip whose cut record landed but whose alert append
// was refused, then a restart, finds the box cut with no trip open. Start-
// up raises the trip again, so the light is red while the cut stands, and
// the owner's lift clears it. For the core and the edge. Catches a cut
// with the light off.
func TestTrippedRecordRaisesTrip(t *testing.T) {
	fail := failAlertSync(t)
	x, _ := enrolled(t, true)
	for _, b := range liftBoxes(x) {
		fail.Store(true)
		b.trip() // the record lands, the alert does not
		x.d.Close()
		fail.Store(false)
		x.start()
		if x.colour() != alert.Red || x.openTrips(b.device) != 1 || !boxCut(x, b.device) {
			t.Fatalf("%s: a saved cut restarted with light %v, %d trips open, cut %v", b.name, x.colour(), x.openTrips(b.device), boxCut(x, b.device))
		}
		// A second restart raises nothing more: the trip is open.
		x.d.Close()
		x.start()
		if x.openTrips(b.device) != 1 || x.logs(map[string]string{coreDevice: "cut: the core is cut but no trip", edgeDevice: "edge cut: the edge is cut but no trip"}[b.device]) != 1 {
			t.Fatalf("%s: the second restart raised again: %d open", b.name, x.openTrips(b.device))
		}
		if err := b.lift(); err != nil || x.colour() != alert.Off || x.openTrips(b.device) != 0 {
			t.Fatalf("%s: the lift: %v, light %v", b.name, err, x.colour())
		}
	}
}

// TestUncoveredTripCutsAgainAtRestart (KRN-12 Response, NET-2, #6015 lens
// item 1): a trip whose alert landed but whose cut record write was
// refused, then a restart, finds the box open with a trip no saved lift
// covers. Start-up cuts the box again and saves that, so the page offers
// the owner's resume or lift, and that clears the light. Catches a red
// light over an open box with no step on the page.
func TestUncoveredTripCutsAgainAtRestart(t *testing.T) {
	x, a := enrolled(t, true)
	for _, b := range liftBoxes(x) {
		x.fail(b.file, true)
		b.trip()
		x.advance(time.Second)
		x.d.Close()
		x.fail(b.file, false)
		x.start()
		if x.colour() != alert.Red || x.openTrips(b.device) != 1 || !boxCut(x, b.device) {
			t.Fatalf("%s: restarted with light %v, %d trips open, cut %v", b.name, x.colour(), x.openTrips(b.device), boxCut(x, b.device))
		}
		// The cut is saved: another restart keeps it.
		x.d.Close()
		x.start()
		if !boxCut(x, b.device) {
			t.Fatalf("%s: the restored cut was not saved", b.name)
		}
		act := page.ActResume
		if b.device == edgeDevice {
			act = page.ActLiftEdge
		}
		if w := x.b.act(a, act, ""); w.Code != http.StatusOK {
			t.Fatalf("%s: the page's step: %d %s", b.name, w.Code, w.Body)
		}
		if x.colour() != alert.Off || x.openTrips(b.device) != 0 || boxCut(x, b.device) {
			t.Fatalf("%s: after the owner's step: light %v, %d open", b.name, x.colour(), x.openTrips(b.device))
		}
	}
}

func boxCut(x *box, device string) bool {
	if device == coreDevice {
		return x.d.cut.Stage() == channel.Tripped
	}
	cut, _ := x.d.edge.Cut()
	return cut
}

// memJournal is an alert journal in memory.
type memJournal struct {
	mu sync.Mutex
	b  []byte
}

func (j *memJournal) Load() ([]byte, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return slices.Clone(j.b), nil
}

func (j *memJournal) Append(b []byte) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.b = append(j.b, b...)
	return nil
}

func (j *memJournal) Truncate(n int) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.b = j.b[:n]
	return nil
}

// racingAlerts is alerts whose clock runs (*hook) once, at its next read:
// Raise reads it before it takes its lock, so a hook armed just before a
// Trip runs between the trip's stage and its Raise.
func racingAlerts(t *testing.T, j alert.Journal, light alert.Light, hook *func()) *alert.Alerts {
	t.Helper()
	at := time.UnixMilli(1_800_000_000_000)
	a, err := alert.New(alert.Config{Send: func(wire.Alert) error { return nil }, Light: light, Journal: j,
		Now: func() time.Time {
			if h := *hook; h != nil {
				*hook = nil
				h()
			}
			return at
		}})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func lit(a *alert.Alerts, device string) int {
	n := 0
	for _, r := range a.Status().Open {
		if r.Kind.Lights() && r.Device == device || r.Kind == alert.ChannelPaused {
			n++
		}
	}
	return n
}

// TestResumeRacingTripRaise (KRN-12 Response, #6015 item 2; L3 point 3
// and Security point 3 on #6012): a Resume (or the edge's Lift) that runs
// after a trip's stage is set but before its alert is raised lifts that
// trip's cut, so its late alert is covered: the box ends open with no
// alert open and the light off, the saved record names the alert, and a
// restart keeps it so. Catches a red light over an open box that only a
// restart or another lift clears.
func TestResumeRacingTripRaise(t *testing.T) {
	logf := func(string) {}
	t.Run("core", func(t *testing.T) {
		dir := t.TempDir()
		store := fileStore{path: filepath.Join(dir, fileCut)}
		if err := store.Save([]byte(`{"tripped":false}`)); err != nil {
			t.Fatal(err)
		}
		j, light := &memJournal{}, &fakeLight{}
		var hook func()
		a := racingAlerts(t, j, light, &hook)
		c, err := openCut(store, a, logf)
		if err != nil {
			t.Fatal(err)
		}
		var resumed error
		hook = func() { resumed = c.Resume() }
		c.Trip("test trip")
		if hook != nil || resumed != nil {
			t.Fatalf("the resume did not run in the gap: %v", resumed)
		}
		if c.Stage() != channel.Open || lit(a, coreDevice) != 0 || light.c != alert.Off {
			t.Fatalf("stage %v, %d open, light %v", c.Stage(), lit(a, coreDevice), light.c)
		}
		var st cutState
		b, _ := store.Load()
		if err := json.Unmarshal(b, &st); err != nil || st.Tripped || len(st.Covers) != 1 {
			t.Fatalf("saved record %s: %v", b, err)
		}
		a2 := racingAlerts(t, j, light, &hook)
		c2, err := openCut(store, a2, logf)
		if err != nil || c2.Stage() != channel.Open || lit(a2, coreDevice) != 0 || light.c != alert.Off {
			t.Fatalf("restart: %v, stage %v, %d open", err, c2.Stage(), lit(a2, coreDevice))
		}
	})
	t.Run("edge", func(t *testing.T) {
		dir := t.TempDir()
		store := fileStore{path: filepath.Join(dir, fileEdgeCut)}
		if err := store.Save([]byte(`{"cut":false}`)); err != nil {
			t.Fatal(err)
		}
		j, light := &memJournal{}, &fakeLight{}
		var hook func()
		a := racingAlerts(t, j, light, &hook)
		c, err := openEdgeCut(store, a, logf)
		if err != nil {
			t.Fatal(err)
		}
		var lifted error
		hook = func() { lifted = c.Lift(3, false) }
		if !c.Trip(3, "test trip") || hook != nil || lifted != nil {
			t.Fatalf("the lift did not run in the gap: %v", lifted)
		}
		if cut, _ := c.Cut(); cut || lit(a, edgeDevice) != 0 || light.c != alert.Off {
			t.Fatalf("cut %v, %d open, light %v", cut, lit(a, edgeDevice), light.c)
		}
		var st edgeCutState
		b, _ := store.Load()
		if err := json.Unmarshal(b, &st); err != nil || st.Cut || st.Lifted != 3 || len(st.Covers) != 1 {
			t.Fatalf("saved record %s: %v", b, err)
		}
		a2 := racingAlerts(t, j, light, &hook)
		c2, err := openEdgeCut(store, a2, logf)
		if cut, _ := c2.Cut(); err != nil || cut || lit(a2, edgeDevice) != 0 {
			t.Fatalf("restart: %v, cut %v, %d open", err, cut, lit(a2, edgeDevice))
		}
	})
}

// gateLight is a bulb whose Show blocks while shut, until opened.
type gateLight struct {
	mu      sync.Mutex
	shut    bool
	entered chan struct{}
	release chan struct{}
}

func (l *gateLight) Show(alert.Colour) error {
	l.mu.Lock()
	shut, entered, release := l.shut, l.entered, l.release
	l.mu.Unlock()
	if shut {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	}
	return nil
}

func (l *gateLight) close() {
	l.mu.Lock()
	l.shut, l.entered, l.release = true, make(chan struct{}, 1), make(chan struct{})
	l.mu.Unlock()
}

func (l *gateLight) open() {
	l.mu.Lock()
	l.shut = false
	close(l.release)
	l.mu.Unlock()
}

// TestSlowBulbDoesNotHoldStage (KRN-12 Response, NET-2, #6015 item 3; L3
// point 4 on #6012): with the bulb's Show blocked, a Resume (or the
// edge's Lift) in flight does not hold the cut's lock, so the channel's
// Stage and the drop's Cut still answer at once. Catches a slow bulb that
// stalls the channel.
func TestSlowBulbDoesNotHoldStage(t *testing.T) {
	logf := func(string) {}
	for _, b := range []struct {
		name, file, record string
		open               func(fileStore, *alert.Alerts) (trip, lift, ask func())
	}{
		{"core", fileCut, `{"tripped":false}`, func(s fileStore, a *alert.Alerts) (func(), func(), func()) {
			c, err := openCut(s, a, logf)
			if err != nil {
				t.Fatal(err)
			}
			return func() { c.Trip("test trip") }, func() { _ = c.Resume() }, func() { c.Stage() }
		}},
		{"edge", fileEdgeCut, `{"cut":false}`, func(s fileStore, a *alert.Alerts) (func(), func(), func()) {
			c, err := openEdgeCut(s, a, logf)
			if err != nil {
				t.Fatal(err)
			}
			return func() { c.Trip(3, "test trip") }, func() { _ = c.Lift(3, false) }, func() { c.Cut(); c.held(3) }
		}},
	} {
		t.Run(b.name, func(t *testing.T) {
			store := fileStore{path: filepath.Join(t.TempDir(), b.file)}
			if err := store.Save([]byte(b.record)); err != nil {
				t.Fatal(err)
			}
			light := &gateLight{}
			var hook func()
			trip, lift, ask := b.open(store, racingAlerts(t, &memJournal{}, light, &hook))
			trip()
			light.close()
			done := make(chan struct{})
			go func() { lift(); close(done) }()
			select {
			case <-light.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("the lift never showed the light")
			}
			asked := make(chan struct{})
			go func() { ask(); close(asked) }()
			select {
			case <-asked:
			case <-time.After(2 * time.Second):
				light.open()
				t.Fatal("the cut's lock was held while the bulb was shown")
			}
			light.open()
			<-done
		})
	}
}

// failJournal is a memJournal whose appends fail while fail is set.
type failJournal struct {
	memJournal
	fail atomic.Bool
}

func (j *failJournal) Append(b []byte) error {
	if j.fail.Load() {
		return errors.New("disk: no space left")
	}
	return j.memJournal.Append(b)
}

// logBook is a daemon log for the unit tests.
type logBook struct {
	mu  sync.Mutex
	got []string
}

func (l *logBook) logf(s string) { l.mu.Lock(); l.got = append(l.got, s); l.mu.Unlock() }

func (l *logBook) has(prefix string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.ContainsFunc(l.got, func(s string) bool { return strings.HasPrefix(s, prefix) })
}

// faultStore is a fileStore whose Save fails while fail is set.
func faultStore(t *testing.T, name, record string, fail *atomic.Bool) fileStore {
	t.Helper()
	s := fileStore{path: filepath.Join(t.TempDir(), name)}
	if err := s.Save([]byte(record)); err != nil {
		t.Fatal(err)
	}
	s.fault = func(string) error {
		if fail.Load() {
			return errors.New("disk: no space left")
		}
		return nil
	}
	return s
}

// TestLateCoverSealed (KRN-12 Response, #6015 item 2): a lift that races
// a trip's Raise covers the late alert and seals it, even when its close
// is refused (logged, retried). A trip after that, whose own cut write is
// refused, opens a new alert rather than counting on the covered one, so
// a restart cuts the box again for it instead of closing it with the old
// cover. Catches a late cover that is not sealed, and a dropped log line.
func TestLateCoverSealed(t *testing.T) {
	for _, b := range []struct {
		name, file, record, device string
		open                       func(fileStore, *alert.Alerts, func(string)) (trip func(n uint32), lift func() error, cut func() bool)
	}{
		{"core", fileCut, `{"tripped":false}`, coreDevice, func(s fileStore, a *alert.Alerts, logf func(string)) (func(uint32), func() error, func() bool) {
			c, err := openCut(s, a, logf)
			if err != nil {
				t.Fatal(err)
			}
			return func(uint32) { c.Trip("test trip") }, c.Resume, func() bool { return c.Stage() == channel.Tripped }
		}},
		{"edge", fileEdgeCut, `{"cut":false}`, edgeDevice, func(s fileStore, a *alert.Alerts, logf func(string)) (func(uint32), func() error, func() bool) {
			c, err := openEdgeCut(s, a, logf)
			if err != nil {
				t.Fatal(err)
			}
			day := uint32(3)
			return func(n uint32) { c.Trip(n, "test trip") }, func() error { return c.Lift(day, false) }, func() bool { cut, _ := c.Cut(); return cut }
		}},
	} {
		t.Run(b.name, func(t *testing.T) {
			var storeFail atomic.Bool
			store := faultStore(t, b.file, b.record, &storeFail)
			j, light, log := &failJournal{}, &fakeLight{}, &logBook{}
			var hook func()
			a := racingAlerts(t, j, light, &hook)
			trip, lift, cut := b.open(store, a, log.logf)
			var lifted error
			hook = func() { lifted = lift(); j.fail.Store(true) }
			trip(3)
			if hook != nil || lifted != nil || cut() {
				t.Fatalf("the lift did not run in the gap: %v", lifted)
			}
			want := map[string]string{coreDevice: "cut: the core is not cut but its alerts did not close", edgeDevice: "edge cut: the edge is not cut but its alerts did not close"}[b.device]
			if !log.has(want) {
				t.Fatalf("the refused close of the late cover was not logged: %q", log.got)
			}
			j.fail.Store(false)
			storeFail.Store(true)
			trip(4) // its cut write is refused
			storeFail.Store(false)
			a2 := racingAlerts(t, j, light, &hook)
			_, _, cut2 := b.open(store, a2, log.logf)
			if !cut2() || !a2.Uncovered(b.device) {
				t.Fatalf("the trip after the late cover closed at the restart: cut %v", cut2())
			}
		})
	}
}

// TestLateCoverSaveRetried (KRN-12 Response, #6015 item 2): a late
// cover whose record write is refused is logged and left unsaved, and
// Persist writes it, so a restart finds the cover. Catches a dropped log
// line and a cover kept only in memory.
func TestLateCoverSaveRetried(t *testing.T) {
	for _, b := range []struct{ name, file, record, want string }{
		{"core", fileCut, `{"tripped":false}`, "cut: a late trip's cover not saved, retried each tick"},
		{"edge", fileEdgeCut, `{"cut":false}`, "edge cut: a late trip's cover not saved, retried each tick"},
	} {
		t.Run(b.name, func(t *testing.T) {
			var storeFail atomic.Bool
			store := faultStore(t, b.file, b.record, &storeFail)
			log := &logBook{}
			var hook func()
			a := racingAlerts(t, &memJournal{}, &fakeLight{}, &hook)
			var persist func() error
			if b.name == "core" {
				c, err := openCut(store, a, log.logf)
				if err != nil {
					t.Fatal(err)
				}
				hook = func() { _ = c.Resume(); storeFail.Store(true) }
				c.Trip("test trip")
				persist = c.Persist
			} else {
				c, err := openEdgeCut(store, a, log.logf)
				if err != nil {
					t.Fatal(err)
				}
				hook = func() { _ = c.Lift(3, false); storeFail.Store(true) }
				c.Trip(3, "test trip")
				persist = c.Persist
			}
			if !log.has(b.want) {
				t.Fatalf("the refused cover save was not logged: %q", log.got)
			}
			var st struct{ Covers []uint64 }
			raw, _ := store.Load()
			if json.Unmarshal(raw, &st) != nil || len(st.Covers) != 0 {
				t.Fatalf("the refused save landed: %s", raw)
			}
			storeFail.Store(false)
			if err := persist(); err != nil {
				t.Fatal(err)
			}
			raw, _ = store.Load()
			if json.Unmarshal(raw, &st) != nil || len(st.Covers) != 1 {
				t.Fatalf("Persist did not save the late cover: %s", raw)
			}
		})
	}
}

// TestBulbShownAfterUnlock (KRN-12 Response, #6015 item 3): the closes
// the cuts run under their lock show nothing, so each path that closes
// shows the bulb after it: start-up on an open record whose lift's close
// was owed, and Persist's retry. The bulb, not only the alert log, goes
// off. Catches a path that closes and leaves the bulb red.
func TestBulbShownAfterUnlock(t *testing.T) {
	for _, b := range []struct{ name, file, device string }{
		{"core", fileCut, coreDevice},
		{"edge", fileEdgeCut, edgeDevice},
	} {
		t.Run(b.name+" start-up", func(t *testing.T) {
			j, light, log := &memJournal{}, &fakeLight{}, &logBook{}
			var hook func()
			a := racingAlerts(t, j, light, &hook)
			if _, err := a.Raise(alert.Trip, b.device); err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(map[string][]uint64{"covers": a.Cover(b.device)})
			var never atomic.Bool
			store := faultStore(t, b.file, string(raw), &never)
			a2 := racingAlerts(t, j, light, &hook)
			if light.c != alert.Red {
				t.Fatal("the restart's bulb did not start red")
			}
			var err error
			if b.device == coreDevice {
				_, err = openCut(store, a2, log.logf)
			} else {
				_, err = openEdgeCut(store, a2, log.logf)
			}
			if err != nil || light.c != alert.Off || a2.Status().Colour != alert.Off {
				t.Fatalf("start-up closed the owed lift: %v, bulb %v, log %v", err, light.c, a2.Status().Colour)
			}
		})
		t.Run(b.name+" persist", func(t *testing.T) {
			var never atomic.Bool
			record := `{"tripped":false}`
			if b.device == edgeDevice {
				record = `{"cut":false}`
			}
			store := faultStore(t, b.file, record, &never)
			j, light, log := &failJournal{}, &fakeLight{}, &logBook{}
			var hook func()
			a := racingAlerts(t, j, light, &hook)
			var trip func()
			var lift, persist func() error
			if b.device == coreDevice {
				c, err := openCut(store, a, log.logf)
				if err != nil {
					t.Fatal(err)
				}
				trip, lift, persist = func() { c.Trip("test trip") }, c.Resume, c.Persist
			} else {
				c, err := openEdgeCut(store, a, log.logf)
				if err != nil {
					t.Fatal(err)
				}
				trip, lift, persist = func() { c.Trip(3, "test trip") }, func() error { return c.Lift(3, false) }, c.Persist
			}
			trip()
			j.fail.Store(true)
			if err := lift(); err == nil || light.c != alert.Red {
				t.Fatalf("a refused close: %v, bulb %v", err, light.c)
			}
			j.fail.Store(false)
			if err := persist(); err != nil || light.c != alert.Off {
				t.Fatalf("Persist's retry: %v, bulb %v", err, light.c)
			}
		})
	}
}

// TestStartUpRepairLogged (KRN-12 Response, #6015 items 1 and 2): each
// start-up repair is logged and lands on disk. A cut record whose trip is
// raised again while the journal still refuses logs the refusal; a trip
// cut again at start-up is logged, saved to the record, and, when that
// write is refused, logged and retried on the tick. Catches a dropped log
// line, and a cut again that lives only in memory.
func TestStartUpRepairLogged(t *testing.T) {
	fail := failAlertSync(t)
	x, _ := enrolled(t, true)
	prefix := map[string]string{coreDevice: "cut: ", edgeDevice: "edge cut: "}
	recut := map[string]string{coreDevice: "cut: a trip of the core was open with no cut saved", edgeDevice: "edge cut: a trip of the edge was open with no cut saved"}
	refused := map[string]string{coreDevice: "cut: trip not saved, retried each tick", edgeDevice: "edge cut: trip not saved, retried each tick"}
	cutOnDisk := func(file string) bool {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(x.dir, file))
		var st struct{ Tripped, Cut bool }
		if err != nil || json.Unmarshal(raw, &st) != nil {
			t.Fatalf("%s: %v", file, err)
		}
		return st.Tripped || st.Cut
	}
	for _, b := range liftBoxes(x) {
		// A cut record, the journal refusing at the restart too.
		raise := fmt.Sprintf("%s%v alert for %s: ", prefix[b.device], alert.Trip, b.device)
		fail.Store(true)
		b.trip()
		x.d.Close()
		before := x.logs(raise)
		x.start()
		if x.logs(raise) <= before {
			t.Fatalf("%s: the refused re-raise was not logged", b.name)
		}
		fail.Store(false)
		if err := b.lift(); err != nil {
			t.Fatal(err)
		}

		// A trip whose cut write was refused: cut again and saved.
		x.fail(b.file, true)
		b.trip()
		x.d.Close()
		x.fail(b.file, false)
		x.start()
		if x.logs(recut[b.device]) == 0 || !cutOnDisk(b.file) {
			t.Fatalf("%s: the start-up cut: logged %d, on disk %v", b.name, x.logs(recut[b.device]), cutOnDisk(b.file))
		}
		if err := b.lift(); err != nil {
			t.Fatal(err)
		}

		// The same with that save refused: logged, then saved on a tick.
		x.fail(b.file, true)
		b.trip()
		x.d.Close()
		before = x.logs(refused[b.device])
		x.start()
		if x.logs(refused[b.device]) <= before || !boxCut(x, b.device) || cutOnDisk(b.file) {
			t.Fatalf("%s: the refused start-up cut: logged %v, cut %v", b.name, x.logs(refused[b.device]) > before, boxCut(x, b.device))
		}
		x.fail(b.file, false)
		x.advance(time.Second)
		if !cutOnDisk(b.file) {
			t.Fatalf("%s: the tick did not save the start-up cut", b.name)
		}
		if err := b.lift(); err != nil {
			t.Fatal(err)
		}
	}
}
