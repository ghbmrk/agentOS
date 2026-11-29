package page

// REQ: NET-3, NET-4

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// fakeFreshAPs is fakeAPs with device passwords waiting to be entered.
type fakeFreshAPs struct {
	fakeAPs
	mark    uint64
	entered []uint64
	err     error
}

func (f *fakeFreshAPs) Fresh() uint64 { return f.mark }
func (f *fakeFreshAPs) Entered(mark uint64) error {
	if f.err != nil {
		return f.err
	}
	f.entered = append(f.entered, mark)
	f.mark = 0
	for i := range f.cards {
		f.cards[i].New = false
	}
	return nil
}

func withAPs(t *testing.T, g *rig, aps AccessPoints) {
	t.Helper()
	cfg := g.s.cfg
	cfg.AccessPoints, cfg.Lock = aps, nil
	var err error
	if g.s, err = New(cfg); err != nil {
		t.Fatal(err)
	}
}

// TestHomeShowsFailingAccessPoint (NET-3, #6016): an access point whose
// last push failed for a reason other than a stall shows on home with
// what it means (a removed device may still join) and the step to take,
// its address quoted in ASCII; a push that succeeded shows nothing.
// Catches a failure that reaches only the log while a removed device's
// password still works.
func TestHomeShowsFailingAccessPoint(t *testing.T) {
	g := newRig(t)
	aps := &fakeFreshAPs{fakeAPs: fakeAPs{points: []APState{{Addr: "10.70.0.2:22"}}}}
	withAPs(t, g, aps)
	if h := g.homeHTML(); strings.Contains(h, "could not send its Wi-Fi settings") {
		t.Fatalf("home shows a failure with none:\n%s", h)
	}
	aps.points = []APState{{Addr: "10.70.0.2:22"}, {Addr: "10.70.0.3:22\u202e", Failing: true}}
	h := g.homeHTML()
	for _, want := range []string{
		"<h2>Wi-Fi access point</h2>",
		"The enforcer could not send its Wi-Fi settings to the access point at &#34;",
		`10.70.0.3:22\u202e&#34; on its last try.`,
		"a device you removed since may still be able to join",
		"Check that the access point is powered on and that its cable runs between it and the enforcer's access-point port.",
		"The enforcer tries again every minute, and this goes away once a try succeeds.",
	} {
		if !strings.Contains(h, want) {
			t.Errorf("home lacks %q:\n%s", want, h)
		}
	}
	if strings.ContainsRune(h, '\u202e') || strings.Contains(h, "10.70.0.2:22 on its last try") {
		t.Fatalf("home shows the wrong access point, or its address unquoted:\n%s", h)
	}
	if strings.Contains(h, "is stalled") {
		t.Fatal("a failing access point reads as stalled")
	}
}

// TestStallCardNamesRestart (#6017, CH-12): the stall card names how to
// restart the enforcer and that the home networks stop meanwhile.
func TestStallCardNamesRestart(t *testing.T) {
	g := newRig(t)
	withAPs(t, g, &fakeFreshAPs{fakeAPs: fakeAPs{points: []APState{{Addr: "10.70.0.2:22", Stalled: true, Abandoned: 16}}}})
	h := g.homeHTML()
	for _, want := range []string{"Then restart the enforcer: unplug its power, wait ten seconds and plug it back in.",
		"Your home networks stop working while it starts again.", "The restart clears this and sends your settings again."} {
		if !strings.Contains(h, want) {
			t.Errorf("stall card lacks %q:\n%s", want, h)
		}
	}
}

// TestNewDeviceCardsMarked (NET-3 "entering the passwords into devices is
// batched in the setup session", #6019): home marks the cards of devices
// given a password since the owner last confirmed them, lists them above
// the closed Wi-Fi details, and a passkey tap confirms them entered at the
// mark home showed; a mark that moved (another device got a password
// since) or none waiting is refused, and the cards stay marked. Catches
// an owner who cannot tell which devices still need their password.
func TestNewDeviceCardsMarked(t *testing.T) {
	g := newRig(t)
	aps := &fakeFreshAPs{fakeAPs: fakeAPs{cards: []WiFiCard{
		{Network: "owner", SSID: "Home", Shown: "CANA RYOW NERA AAAA"},
		{Device: "lamp", SSID: "Home devices", Shown: "CANA RYLA MPAA AAAA"},
		{Device: "tv", SSID: "Home devices", Shown: "CANA RYTV AAAA AAAA", New: true},
	}}}
	withAPs(t, g, aps)
	if h := g.homeHTML(); strings.Contains(h, "New: enter this password") || strings.Contains(h, `data-action="wifi-entered"`) {
		t.Fatalf("home marks cards with no mark:\n%s", h)
	}
	if code, _ := g.tapState(g.a, ActWiFiEntered, "0"); code != http.StatusNotFound {
		t.Fatalf("confirm with nothing waiting: %d", code)
	}
	aps.mark = 7
	h := g.homeHTML()
	for _, want := range []string{
		"<p>New device Wi-Fi passwords to enter: Device tv. Enter each one into its device from the card below, then confirm here.</p>",
		`<button class="act" data-action="wifi-entered" data-target="7"`,
		"<details open><summary>Show the Wi-Fi networks and their passwords</summary>",
		"<p><strong>New: enter this password into the device.</strong></p>\n<p>Device tv: network",
	} {
		if !strings.Contains(h, want) {
			t.Errorf("home lacks %q", want)
		}
	}
	if strings.Count(h, "New: enter this password") != 1 {
		t.Fatalf("home marks a card not new:\n%s", h)
	}
	if code, _ := g.tapState(g.a, ActWiFiEntered, "6"); code != http.StatusConflict || len(aps.entered) != 0 {
		t.Fatalf("a moved mark: %d %v", code, aps.entered)
	}
	if code, _ := g.tapState(g.a, ActWiFiEntered, "x"); code != http.StatusBadRequest {
		t.Fatalf("a malformed mark: %d", code)
	}
	if code, _ := g.tapState(newAuthenticator(t), ActWiFiEntered, strconv.Itoa(7)); code != http.StatusForbidden || len(aps.entered) != 0 {
		t.Fatalf("another passkey confirmed: %d", code)
	}
	aps.err = errors.New("a device got a new Wi-Fi password since; open the home page again")
	if code, res := g.tapState(g.a, ActWiFiEntered, "7"); code != http.StatusConflict || res["error"] != aps.err.Error() {
		t.Fatalf("a refused confirm: %d %v", code, res)
	}
	aps.err = nil
	if code, _ := g.tapState(g.a, ActWiFiEntered, "7"); code != http.StatusOK || len(aps.entered) != 1 || aps.entered[0] != 7 {
		t.Fatalf("confirm: %d %v", code, aps.entered)
	}
	if h := g.homeHTML(); strings.Contains(h, "New: enter this password") || strings.Contains(h, "<details open>") {
		t.Fatal("home still marks confirmed cards")
	}
}

// TestWiFiEnteredNeedsAccessPoints (#6019): with no access point wired
// the confirm is not drawn, whatever its mark.
func TestWiFiEnteredNeedsAccessPoints(t *testing.T) {
	g := newRig(t)
	if code, res := g.tapState(g.a, ActWiFiEntered, "1"); code != http.StatusNotFound || res["error"] != errMalformed.Error() {
		t.Fatalf("confirm with no access points: %d %v", code, res)
	}
}
