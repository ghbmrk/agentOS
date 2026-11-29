package page

// REQ: NET-4, HW-10

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
	if w := g.do(http.MethodPost, "/enrol/handover", map[string]string{"id": "00112233445566778899aabbccddeeff"}); w.Code != http.StatusGone {
		t.Errorf("hand-over on an unknown ticket: %d %s", w.Code, w.Body)
	}
	if w := g.do(http.MethodPost, "/enrol/handover", map[string]string{"id": as.ID}); w.Code != http.StatusOK {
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

// TestEnrolFallbackKeyedToScreen (HW-10; #6821 UX round 3): the "page
// closed" fallback on the enrol screen keys the owner's next step to what
// the reopened screen asks for (the case code, or a recovery code once a
// passkey is in force), never to a refused code, which a typo also
// causes. Catches an instruction that infers enrolment from a refusal.
func TestEnrolFallbackKeyedToScreen(t *testing.T) {
	b, err := files.ReadFile("templates/enrol.html")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"If it asks for the code inside the case, enrol with it.", "If it asks for a recovery code instead, you are already enrolled", `<label>Recovery code<br>`} {
		if !strings.Contains(s, want) {
			t.Errorf("enrol screen lacks %q", want)
		}
	}
	if strings.Contains(s, "is refused, you are already enrolled") {
		t.Error("enrol screen infers enrolment from a refused code")
	}
}
