package page

// REQ: NET-4, HW-10

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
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
}
