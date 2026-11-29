package enrol

// REQ: NET-4, HW-10

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/enforcer/alert"
)

// TestFirstFinishShowsCardEnrolsNothing (NET-4, HW-10; #6338, #6013 UX
// point 1): with the setup network still up, the first Finish answers
// with the Owner network's card and ErrJoinOwner, while the phone can
// still hear it. Nothing enrols, nothing is pushed, no recovery code is
// made and nobody is texted. After the hand-over the same tap, sent
// again from the Owner network, enrols and shows the recovery code.
// Catches an enrolment whose only showing of the card and the code goes
// out on a network the hand-over has just removed.
func TestFirstFinishShowsCardEnrolsNothing(t *testing.T) {
	g := newRig(t)
	setup := g.ap.keys.Setup
	a := newAuthenticator(t)
	id, msg, err := g.b.Begin(caseCode, a.Public())
	if err != nil {
		t.Fatal(err)
	}
	sig := a.sign(msg)
	saves := g.bs.n
	res, err := g.b.Finish(id, sig)
	if !errors.Is(err, ErrJoinOwner) {
		t.Fatalf("first finish: %+v %v", res, err)
	}
	if res.Card.SSID != "Home" || res.Card.Shown == "" || res.Card.QR == "" || res.Recovery != "" || !res.SetupReplaced {
		t.Errorf("join step: %+v", res)
	}
	if !g.ap.opens(setup) || g.ap.Replaced() || g.ap.replace != 0 {
		t.Fatal("the setup network went before the owner could have seen the card")
	}
	if g.b.Phase() != Factory || g.b.Owner().Valid() || g.bs.n != saves || len(g.alerts.raised) != 0 {
		t.Fatalf("the join step enrolled or saved: phase %s saves %d alerts %v", g.b.Phase(), g.bs.n-saves, g.alerts.raised)
	}
	// The card is the one the hand-over pushes: its password is saved now.
	owner := g.ap.keys.Owner
	if owner == "" || g.ap.opens(owner) {
		t.Fatal("fixture: the Owner password is not saved, or already pushed")
	}
	// Until the hand-over, the same tap answers the join step again.
	g.now = g.now.Add(TicketLife - time.Second)
	if again, err := g.b.Finish(id, sig); !errors.Is(err, ErrJoinOwner) || again.Card != res.Card {
		t.Fatalf("finish before the hand-over: %+v %v", again, err)
	}
	// The ticket's life restarts at each step, so joining a network does
	// not outrun it.
	g.now = g.now.Add(TicketLife - time.Second)
	if err := g.b.Handover(id); err != nil {
		t.Fatal(err)
	}
	if g.ap.opens(setup) || !g.ap.opens(owner) || !g.ap.Replaced() {
		t.Fatal("the hand-over did not replace the setup network")
	}
	if g.b.Phase() != Factory || g.b.Owner().Valid() {
		t.Fatal("the hand-over enrolled")
	}
	g.now = g.now.Add(TicketLife - time.Second)
	done, err := g.b.Finish(id, sig)
	if err != nil {
		t.Fatal(err)
	}
	if len(done.Recovery) != CodeLen || done.Card != res.Card || !done.SetupReplaced {
		t.Errorf("enrolment: %+v", done)
	}
	if g.b.Phase() != Enrolled || g.b.Owner() != a.Public() || !slices.Equal(g.alerts.raised, []alert.Kind{alert.Enrolment}) {
		t.Fatalf("not enrolled: phase %s alerts %v", g.b.Phase(), g.alerts.raised)
	}
	// The ticket is spent.
	if _, err := g.b.Finish(id, sig); !errors.Is(err, ErrGone) {
		t.Errorf("ticket reused: %v", err)
	}
	if err := g.b.Handover(id); !errors.Is(err, ErrGone) {
		t.Errorf("hand-over on a spent ticket: %v", err)
	}
}

// TestHandoverNeedsProvedTicket (ENF-c-7, NET-4; #6338): only a ticket
// whose tap Finish checked can start the hand-over, and only within its
// life. Anyone else on the setup network, the sticker's password in hand,
// cannot drop it before the owner has the card. Catches a hand-over open
// to whoever reaches the page.
func TestHandoverNeedsProvedTicket(t *testing.T) {
	g := newRig(t)
	a, x := newAuthenticator(t), newAuthenticator(t)
	if err := g.b.Handover("00112233445566778899aabbccddeeff"); !errors.Is(err, ErrGone) {
		t.Errorf("unknown ticket: %v", err)
	}
	id, msg, err := g.b.Begin(caseCode, a.Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := g.b.Handover(id); !errors.Is(err, ErrGone) {
		t.Errorf("begun, not tapped: %v", err)
	}
	// A wrong tap burns the ticket, as before.
	if _, err := g.b.Finish(id, x.sign(msg)); !errors.Is(err, ErrProof) {
		t.Fatalf("wrong tap: %v", err)
	}
	if err := g.b.Handover(id); !errors.Is(err, ErrGone) {
		t.Errorf("after a wrong tap: %v", err)
	}
	id, msg, err = g.b.Begin(caseCode, a.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.b.Finish(id, a.sign(msg)); !errors.Is(err, ErrJoinOwner) {
		t.Fatal(err)
	}
	g.now = g.now.Add(TicketLife)
	if err := g.b.Handover(id); !errors.Is(err, ErrGone) {
		t.Errorf("expired: %v", err)
	}
	if g.ap.replace != 0 || g.ap.Replaced() || !g.ap.opens(g.ap.keys.Setup) {
		t.Fatal("a refused hand-over pushed")
	}
	// A failed push enrols nothing and keeps the ticket for a retry.
	id, msg, err = g.b.Begin(caseCode, a.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.b.Finish(id, a.sign(msg)); !errors.Is(err, ErrJoinOwner) {
		t.Fatal(err)
	}
	g.ap.fail = true
	if err := g.b.Handover(id); err == nil || errors.Is(err, ErrGone) {
		t.Fatalf("failed push: %v", err)
	}
	g.ap.fail = false
	if err := g.b.Handover(id); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if res, err := g.b.Finish(id, a.sign(msg)); err != nil || len(res.Recovery) != CodeLen {
		t.Fatalf("enrol after a retried hand-over: %+v %v", res, err)
	}
	// With a passkey in force there is no hand-over.
	if err := g.b.Handover(id); !errors.Is(err, ErrGone) {
		t.Errorf("enrolled: %v", err)
	}
}
