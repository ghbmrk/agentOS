package main

// REQ: NET-3, NET-4

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/enforcer/alert"
	"github.com/ghbmrk/agentos/broker/enforcer/ap"
	"github.com/ghbmrk/agentos/broker/enforcer/ap/push"
	"github.com/ghbmrk/agentos/broker/enforcer/page"
	"github.com/ghbmrk/agentos/broker/enforcer/policy"
	"github.com/ghbmrk/agentos/broker/enforcer/wire"
)

// handOverStep is the step a failed hand-over gives the owner (#6018).
const handOverStep = "your new Wi-Fi networks did not reach every access point. Check that each access point is powered on and that its cable runs to the enforcer's access-point port. If your phone left the setup network, join it again. Then try again in a minute."

// TestHandOverFailureNamesTheStep (NET-4, CH-12; #6018): a hand-over an
// access point refused, or one that ran out of time, answers the owner
// with the step to take, including rejoining the setup network, and no
// SSH detail, address or bound; the detail stays in the enforcer's log.
// Catches an alarm that names SSH internals and no step.
func TestHandOverFailureNamesTheStep(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		x, _ := twoAPs(t)
		waitFor(t, func() bool { return strings.Contains(x.ap.wireless(apAddr), setupPW) })
		x.ap.mu.Lock()
		x.ap.failing = errors.New("push: ssh: handshake failed: host key mismatch")
		x.ap.mu.Unlock()
		w := finishEnrol(x, newAuthenticator(t), 5*time.Second)
		body := w.Body.String()
		if w.Code == http.StatusOK || !strings.Contains(body, handOverStep) {
			t.Fatalf("hand-over refusal: %d %s", w.Code, body)
		}
		for _, bad := range []string{"ssh", "handshake", "10.70.0.", ":22"} {
			if strings.Contains(body, bad) {
				t.Errorf("the owner's answer names %q: %s", bad, body)
			}
		}
		if !x.logContains(": push: ssh: handshake failed: host key mismatch") || !x.logContains("enrolment hand-over: access point 10.70.0.") {
			t.Fatal("the hand-over's detail is not in the log")
		}
	})
	t.Run("timed out", func(t *testing.T) {
		x, second := twoAPs(t)
		x.d.Close()
		x.waits.APWait = 100 * time.Millisecond
		x.ap = &fakeAP{}
		x.start()
		waitFor(t, func() bool { return strings.Contains(x.ap.wireless(second), setupPW) })
		x.ap.mu.Lock()
		x.ap.silent = map[string]bool{second: true}
		x.ap.mu.Unlock()
		w := finishEnrol(x, newAuthenticator(t), 5*time.Second)
		body := w.Body.String()
		if w.Code == http.StatusOK || !strings.Contains(body, handOverStep) || strings.Contains(body, "100ms") {
			t.Fatalf("hand-over deadline: %d %s", w.Code, body)
		}
		if !x.logContains("enrolment hand-over: the access points did not take the new networks within 100ms") {
			t.Fatal("the deadline's detail is not in the log")
		}
	})
}

// cardsOf is the daemon's Wi-Fi cards as the page reads them.
func (x *box) cardsOf() []page.WiFiCard { return pageAPs{x.d.ap}.Cards() }

func newCards(cs []page.WiFiCard) []string {
	var out []string
	for _, c := range cs {
		if c.New {
			out = append(out, c.Device)
		}
	}
	return out
}

// TestNewDeviceCardsUntilEntered (NET-3 batched entry, #6019): a device
// given a password is marked new until the owner confirms the passwords
// entered at the mark home showed. The mark and the set survive a
// restart; a device added later is the only one marked, under a new mark,
// so a confirm at the old mark is refused and clears nothing; a device
// removed leaves the set with its password. Catches a daemon that drops
// Keys.Sync's ids.
func TestNewDeviceCardsUntilEntered(t *testing.T) {
	x, a := enrolled(t, false)
	aps := pageAPs{x.d.ap}
	waitFor(t, func() bool { return slices.Equal(newCards(x.cardsOf()), []string{"tv"}) })
	first := aps.Fresh()
	if first == 0 {
		t.Fatal("no mark with the tv's password new")
	}
	x.restart()
	aps = pageAPs{x.d.ap}
	if got := newCards(x.cardsOf()); !slices.Equal(got, []string{"tv"}) || aps.Fresh() != first {
		t.Fatalf("after a restart: new %v mark %d, want [tv] %d", got, aps.Fresh(), first)
	}
	// The lamp joins: it alone is new, under a new mark.
	if w := x.b.act(a, page.ActWiFiEntered, strconv.FormatUint(first, 10)); w.Code != http.StatusOK {
		t.Fatalf("confirm: %d %s", w.Code, w.Body)
	}
	if got := newCards(x.cardsOf()); got != nil || aps.Fresh() != 0 {
		t.Fatalf("after the confirm: new %v mark %d", got, aps.Fresh())
	}
	doc := home()
	doc.Devices = append(doc.Devices, policy.Device{ID: "lamp", Network: policy.NetDevices, WiFi: "vlan102", Everyday: true})
	if w := x.b.approve(a, doc); w.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
	x.advance(time.Duration(policy.Wait) * time.Millisecond)
	waitFor(t, func() bool { return slices.Equal(newCards(x.cardsOf()), []string{"lamp"}) })
	second := aps.Fresh()
	if second <= first {
		t.Fatalf("mark %d after %d: a confirm at the old mark would clear the lamp", second, first)
	}
	if err := aps.Entered(first); err == nil || !slices.Equal(newCards(x.cardsOf()), []string{"lamp"}) {
		t.Fatalf("a confirm at the old mark: %v, new %v", err, newCards(x.cardsOf()))
	}
	// The lamp goes before it was entered: nothing is left to enter.
	if w := x.b.approve(a, home()); w.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
	x.advance(time.Duration(policy.Wait) * time.Millisecond)
	waitFor(t, func() bool { return x.current().Device("lamp") == nil })
	x.d.ap.nudge()
	waitFor(t, func() bool { return aps.Fresh() == 0 })
	if got := newCards(x.cardsOf()); got != nil {
		t.Fatalf("a removed device is still new: %v", got)
	}
}

// TestEnteredSaveFails (#6019, ENF-l-ap-4): a confirm whose save fails is
// refused and the cards stay marked, so a restart cannot bring back marks
// the page said were gone, nor the reverse.
func TestEnteredSaveFails(t *testing.T) {
	x, _ := enrolled(t, false)
	aps := pageAPs{x.d.ap}
	waitFor(t, func() bool { return aps.Fresh() != 0 })
	x.fail(fileAPKeys, true)
	if err := aps.Entered(aps.Fresh()); err == nil || aps.Fresh() == 0 {
		t.Fatalf("a confirm with its save failing: %v", err)
	}
	x.fail(fileAPKeys, false)
	if err := aps.Entered(aps.Fresh()); err != nil || aps.Fresh() != 0 {
		t.Fatalf("confirm: %v", err)
	}
}

// TestFreshAfter (#6019): the set keeps the devices still held, takes
// Sync's new ids, and the mark grows whenever Sync gave any password,
// a device already in the set included, so a confirm drawn before a
// device's password changed clears nothing.
func TestFreshAfter(t *testing.T) {
	keys := ap.Keys{Device: map[string]ap.DeviceKey{"lamp": {}, "tv": {}}}
	st := apState{Fresh: []string{"gone", "tv"}, Mark: 4}
	for _, c := range []struct {
		fresh []string
		want  []string
		mark  uint64
	}{
		{nil, []string{"tv"}, 4},
		{[]string{"lamp"}, []string{"lamp", "tv"}, 5},
		{[]string{"tv"}, []string{"tv"}, 5},
	} {
		got, mark := freshAfter(st, keys, c.fresh)
		if !slices.Equal(got, c.want) || mark != c.mark {
			t.Errorf("freshAfter(%v) = %v %d, want %v %d", c.fresh, got, mark, c.want, c.mark)
		}
	}
	if got, _ := freshAfter(apState{}, ap.Keys{}, nil); got != nil {
		t.Errorf("an empty set is %v, want nil, so the page's Fresh reads 0", got)
	}
}

// refuseJournal is an alert journal that refuses every append.
type refuseJournal struct{ memJournal }

func (*refuseJournal) Append([]byte) error { return errors.New("disk full") }

// TestStallAlertRefusedIsLogged (#6017, P6): a stall whose alert the
// journal refuses still reaches the log, with the alert's kind and the
// refusal, so a stall with an unsaved alert is not silent there too.
func TestStallAlertRefusedIsLogged(t *testing.T) {
	var log []string
	var mu sync.Mutex
	n := bareAP(&log, &mu, nil)
	var err error
	if n.d.alerts, err = alert.New(alert.Config{Send: func(wire.Alert) error { return errNoCore }, Light: &fakeLight{}, Journal: &refuseJournal{}}); err != nil {
		t.Fatal(err)
	}
	n.report(n.points[0], 1, push.Result{Abandoned: push.MaxAbandoned}, push.ErrStalled)
	mu.Lock()
	defer mu.Unlock()
	if !slices.ContainsFunc(log, func(l string) bool {
		return strings.Contains(l, "access point ap0: APStalled alert: ") && strings.Contains(l, "disk full")
	}) {
		t.Fatalf("log %q lacks the refused alert", log)
	}
}
