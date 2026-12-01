package page

// REQ: NET-4, HW-10

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/enforcer/enrol"
)

// TestEnrolJoinStep (NET-4, HW-10; #6338): a first enrolment's tap is
// answered, while the setup network is still up, with the join step: the
// Owner network's card and the ticket, and no recovery code. Only that
// ticket starts the hand-over, at /enrol/handover, an enrolment post like
// the others. The same tap after it enrols and shows the recovery code.
// Catches an answer that needs the setup network after the hand-over.
func TestEnrolJoinStep(t *testing.T) {
	g := newEnrolRig(t)
	a := newAuthenticator(t)
	code, out, as := g.finishAs(a, caseCode)
	card, _ := out["network"].(map[string]any)
	if code != http.StatusOK || out["join"] != true || out["id"] != as.ID || out["recovery"] != nil || card["ssid"] != "Home" || card["qr"] == nil || card["setup_replaced"] != true {
		t.Fatalf("join step: %d %v", code, out)
	}
	if g.book.Owner().Valid() {
		t.Fatal("the join step enrolled")
	}
	// Each refusal is one JSON answer and says nothing of a hand-over or a
	// recovery code (#6821 mutgate).
	var refused map[string]any
	if w := g.do(http.MethodPost, "/enrol/handover", map[string]string{"id": "00112233445566778899aabbccddeeff"}); w.Code != http.StatusGone || json.Unmarshal(w.Body.Bytes(), &refused) != nil || refused["done"] != nil {
		t.Errorf("hand-over on an unknown ticket: %d %s", w.Code, w.Body)
	}
	stray := as
	stray.ID = "00112233445566778899aabbccddeeff"
	refused = nil
	if w := g.do(http.MethodPost, "/enrol/finish", stray); w.Code != http.StatusGone || json.Unmarshal(w.Body.Bytes(), &refused) != nil || refused["recovery"] != nil {
		t.Errorf("finish on an unknown ticket: %d %s", w.Code, w.Body)
	}
	var handed map[string]any
	if w := g.do(http.MethodPost, "/enrol/handover", map[string]string{"id": as.ID}); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &handed) != nil || handed["done"] != true {
		t.Fatalf("hand-over: %d %s", w.Code, w.Body)
	}
	w := g.do(http.MethodPost, "/enrol/finish", as)
	var done map[string]any
	json.Unmarshal(w.Body.Bytes(), &done)
	rec, _ := done["recovery"].(string)
	if w.Code != http.StatusOK || len(strings.ReplaceAll(rec, " ", "")) == 0 || done["join"] != nil || done["network"] == nil {
		t.Fatalf("enrolment after the hand-over: %d %v", w.Code, done)
	}
	if g.book.Owner() != a.Public() {
		t.Fatal("not enrolled")
	}
	// The same tap again, the answer above lost (#6821 L3 point 2): the
	// screen hears the passkey is in force, and no code.
	w = g.do(http.MethodPost, "/enrol/finish", as)
	var again map[string]any
	json.Unmarshal(w.Body.Bytes(), &again)
	if w.Code != http.StatusOK || again["enrolled"] != true || again["recovery"] != nil || again["error"] != nil {
		t.Fatalf("repeated tap after the enrolment: %d %v", w.Code, again)
	}
}

// TestEnrolSwitchingMarked (ENF-c-7; #6821 L3 point 1): a Finish or a
// hand-over refused because the push still runs is answered 409 and
// marked switching, which the screen reads to say "join and tap again"
// rather than "Not enrolled" or "Not switched". Other refusals carry no
// mark. Catches a screen sending the owner back to the case code while
// the hand-over completes.
func TestEnrolSwitchingMarked(t *testing.T) {
	w := httptest.NewRecorder()
	failEnrol(w, enrol.ErrSwitching)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusConflict || out["switching"] != true || out["error"] == "" {
		t.Errorf("switching: %d %v", w.Code, out)
	}
	w = httptest.NewRecorder()
	failEnrol(w, enrol.ErrGone)
	out = nil
	json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusGone || out["switching"] != nil {
		t.Errorf("gone: %d %v", w.Code, out)
	}
}

// TestEnrolScreenStatesItsStatus (HW-10, ENF-c-7; #6821 step back): every
// enrolment screen, rendered as the book moves through first boot, a
// passkey in force, a recovery waiting and a factory reset, opens with one
// Status line, and it names exactly one of the two conditions the "page
// closed" fallback keys the owner's next step to. The fallback names no
// code a form asks for, since the enrolled screen's reset form asks for
// the case code too. Catches a fallback condition with two causes, and a
// screen that states no status or the wrong one.
func TestEnrolScreenStatesItsStatus(t *testing.T) {
	const (
		enrolled = "your passkey is enrolled"
		none     = "no passkey is enrolled"
	)
	line := regexp.MustCompile(`<p id="state">([^<]*)</p>`)
	g := newEnrolScreens(t)
	dir := t.TempDir()
	check := func(name, want string) {
		t.Helper()
		_, page := g.screen(dir, name)
		got := line.FindAllStringSubmatch(page, -1)
		if len(got) != 1 {
			t.Fatalf("%s screen: %d Status lines", name, len(got))
		}
		s := got[0][1]
		if s != "Status: "+want+"." || strings.Contains(s, enrolled) == strings.Contains(s, none) {
			t.Errorf("%s screen states %q, want %q", name, s, want)
		}
		f := regexp.MustCompile(`<p id="finish-text">([^<]*)</p>`).FindStringSubmatch(page)
		if f == nil || !strings.Contains(f[1], "read its Status line. If it says "+enrolled+",") || !strings.Contains(f[1], "If it says "+none+", enrol with the code inside the case.") {
			t.Errorf("%s screen's fallback is not keyed to the Status line: %v", name, f)
		}
		if strings.Contains(page, "If it asks for") {
			t.Errorf("%s screen keys a step to the code a form asks for", name)
		}
		// A lost recovery answer keys the step to the waiting line, which
		// only a screen with a replacement waiting shows.
		if strings.Contains(page, "A new passkey is already waiting") != (name == "waiting") {
			t.Errorf("%s screen: waiting line shown %v", name, !(name == "waiting"))
		}
	}
	check("factory", none)
	code := g.enrol(caseCode)
	check("enrolled", enrolled)
	g.enrol(code)
	if _, ok := g.book.Recovery(); !ok {
		t.Fatal("no recovery waiting")
	}
	check("waiting", enrolled)
	if err := g.book.FactoryReset(caseCode); err != nil {
		t.Fatal(err)
	}
	check("reset", none)
	g.enrol(caseCode)
	check("re-enrolled", enrolled)
}

// TestLostRecoveryAnswerSteps (HW-10; #6821 UX at 690b07f5): the steps the
// page gives after a recovery's Finish answer is lost hold in each state
// the enforcer can be in. Committed: the reopened screen shows the waiting
// line, a new code cannot be made until the replacement is in force, and
// then it can, while the typed code is spent (so "type it again" would
// fail). Not committed: nothing waits and the typed code still works.
// Catches guidance that leaves the owner with no working recovery code.
func TestLostRecoveryAnswerSteps(t *testing.T) {
	const waitLine = "A new passkey is already waiting"
	g := newEnrolScreens(t)
	dir := t.TempDir()
	code := g.enrol(caseCode)
	if _, s := g.screen(dir, "enrolled"); strings.Contains(s, waitLine) {
		t.Fatal("waiting line before any recovery")
	}
	// Not committed: the typed code still starts a recovery.
	if _, _, err := g.book.Begin(code, newAuthenticator(t).Public()); err != nil {
		t.Fatalf("typed code after an uncommitted recovery: %v", err)
	}
	g.enrol(code) // committed, its answer (the new code) lost
	if _, s := g.screen(dir, "waiting"); !strings.Contains(s, waitLine) {
		t.Fatal("no waiting line after a committed recovery")
	}
	if _, err := g.book.Rotate(); !errors.Is(err, enrol.ErrPhase) {
		t.Fatalf("new code while the replacement waits: %v", err)
	}
	g.now = g.now.Add(enrol.Wait + time.Second)
	if ok, err := g.book.Tick(); !ok || err != nil {
		t.Fatalf("tick: %v %v", ok, err)
	}
	if _, s := g.screen(dir, "replaced"); strings.Contains(s, waitLine) {
		t.Fatal("waiting line after the replacement took effect")
	}
	if _, _, err := g.book.Begin(code, newAuthenticator(t).Public()); err == nil {
		t.Fatal("the spent recovery code still works")
	}
	if c, err := g.book.Rotate(); err != nil || c == "" {
		t.Fatalf("new code once the replacement is in force: %q %v", c, err)
	}
}
