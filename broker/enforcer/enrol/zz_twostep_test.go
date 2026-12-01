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
	// The ticket is spent: the same tap again enrols nothing more and
	// shows no code (ErrEnrolled, TestRepeatTapAfterEnrolSaysEnrolled).
	if again, err := g.b.Finish(id, sig); !errors.Is(err, ErrEnrolled) || again.Recovery != "" {
		t.Errorf("ticket reused: %+v %v", again, err)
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

// blockingNet is the rig's access point with a Replace that, while block
// is set, waits until release closes: a push still running, the setup
// network still up.
type blockingNet struct {
	*accessPoint
	block   bool
	entered chan struct{}
	release chan struct{}
}

func (n *blockingNet) Replace() (Card, error) {
	if n.block {
		n.block = false
		close(n.entered)
		<-n.release
	}
	return n.accessPoint.Replace()
}

// TestFinishDuringHandoverEnrolsNothing (ENF-c-7, NET-4; #6821 L3 point
// 1): a Finish sent while the hand-over's push still runs, so perhaps
// over a setup network the push is removing, is answered at once with
// ErrSwitching: it neither waits for the push nor then enrols and shows
// the recovery code. The ticket is kept, and the same tap after the push
// enrols. Catches a hand-over holding the book's lock across the push, so
// a Finish queued behind it enrols over the dropped setup network.
func TestFinishDuringHandoverEnrolsNothing(t *testing.T) {
	g := newRig(t)
	net := &blockingNet{accessPoint: g.ap, block: true, entered: make(chan struct{}), release: make(chan struct{})}
	b, err := Open(Config{Name: rp, Store: g.bs, Network: net, Alerts: g.alerts, Now: func() time.Time { return g.now },
		Log: func(string) {}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.OpenPolicy(g.es); err != nil {
		t.Fatal(err)
	}
	a := newAuthenticator(t)
	id, msg, err := b.Begin(caseCode, a.Public())
	if err != nil {
		t.Fatal(err)
	}
	sig := a.sign(msg)
	if _, err := b.Finish(id, sig); !errors.Is(err, ErrJoinOwner) {
		t.Fatal(err)
	}
	handed := make(chan error, 1)
	go func() { handed <- b.Handover(id) }()
	<-net.entered
	type answer struct {
		res Result
		err error
	}
	fin := make(chan answer, 1)
	go func() { r, err := b.Finish(id, sig); fin <- answer{r, err} }()
	var got answer
	select {
	case got = <-fin:
	case <-time.After(5 * time.Second):
		close(net.release)
		got = <-fin
		t.Errorf("Finish waited for the running push")
	}
	if !errors.Is(got.err, ErrSwitching) || got.res.Recovery != "" || b.Owner().Valid() {
		t.Errorf("finish during the push: %+v %v, enrolled %v", got.res, got.err, b.Owner().Valid())
	}
	if err := b.Handover(id); !errors.Is(err, ErrSwitching) {
		t.Errorf("second hand-over during the push: %v", err)
	}
	select {
	case <-net.release:
	default:
		close(net.release)
	}
	if err := <-handed; err != nil {
		t.Fatal(err)
	}
	if g.ap.opens(g.ap.keys.Setup) || !g.ap.Replaced() {
		t.Fatal("the hand-over did not replace the setup network")
	}
	res, err := b.Finish(id, sig)
	if err != nil || len(res.Recovery) != CodeLen || b.Owner() != a.Public() {
		t.Fatalf("finish after the push: %+v %v", res, err)
	}
}

// TestRepeatTapAfterEnrolSaysEnrolled (NET-4, HW-10; #6821 L3 point 2):
// the same tap sent again after the Finish that enrolled, whose answer
// was lost, hears ErrEnrolled, not ErrGone: the page then says the
// passkey is in force and points to a new recovery code, instead of "Not
// enrolled" and a case code that no longer works. Another key's tap over
// the spent ticket hears ErrProof, and the repeat changes nothing.
// Catches a page claiming "Not enrolled" while the passkey is in force.
func TestRepeatTapAfterEnrolSaysEnrolled(t *testing.T) {
	g := newRig(t)
	a, x := newAuthenticator(t), newAuthenticator(t)
	id, msg, err := g.b.Begin(caseCode, a.Public())
	if err != nil {
		t.Fatal(err)
	}
	sig := a.sign(msg)
	if _, err := g.b.Finish(id, sig); !errors.Is(err, ErrJoinOwner) {
		t.Fatal(err)
	}
	if err := g.b.Handover(id); err != nil {
		t.Fatal(err)
	}
	if res, err := g.b.Finish(id, sig); err != nil || len(res.Recovery) != CodeLen {
		t.Fatalf("enrol: %+v %v", res, err)
	}
	saves, raised := g.bs.n, len(g.alerts.raised)
	for i := 0; i < 2; i++ {
		if res, err := g.b.Finish(id, sig); !errors.Is(err, ErrEnrolled) || res.Recovery != "" {
			t.Fatalf("repeat %d: %+v %v", i, res, err)
		}
	}
	if g.bs.n != saves || len(g.alerts.raised) != raised || g.b.Owner() != a.Public() {
		t.Fatal("the repeated tap changed the book")
	}
	if err := g.b.Handover(id); !errors.Is(err, ErrGone) {
		t.Errorf("hand-over on a spent ticket: %v", err)
	}
	if _, err := g.b.Finish(id, x.sign(msg)); !errors.Is(err, ErrProof) {
		t.Errorf("another key over the spent ticket: %v", err)
	}
	if _, err := g.b.Finish(id, sig); !errors.Is(err, ErrGone) {
		t.Errorf("after a wrong tap the spent ticket is burned: %v", err)
	}
}

// TestRecoveryNeedsNoHandover (NET-4; #6821 L3 release note): with a
// passkey in force, the recovery code's Finish starts the replacement's
// wait whatever the access point reports, and never answers the join
// step, which is only for a first enrolment. Pins the Phase guard on the
// join branch (Enrolled implies Replaced in every state the daemon
// reaches, so only a fake access point that forgot its hand-over tells
// the two apart).
func TestRecoveryNeedsNoHandover(t *testing.T) {
	g, _, code := enrolled(t)
	g.ap.replaced = false
	n := newAuthenticator(t)
	id, msg, err := g.b.Begin(code, n.Public())
	if err != nil {
		t.Fatal(err)
	}
	res, err := g.b.Finish(id, n.sign(msg))
	if err != nil || res.Due.IsZero() || len(res.Recovery) != CodeLen {
		t.Fatalf("recovery with the access point's hand-over forgotten: %+v %v", res, err)
	}
	if _, pending := g.b.Recovery(); !pending {
		t.Fatal("no replacement waiting")
	}
}

// TestEnrolFailsWhenCardUnreadable (ENF-c-7, NET-4; #6821 mutgate): after
// the hand-over, an enrolling Finish whose Replace fails (the Owner
// network's card cannot be read back) enrols nothing: no passkey, no
// recovery code, no text. A new tap once the access point answers again
// enrols. Catches an enrolment that goes ahead without the card the
// answer must carry.
func TestEnrolFailsWhenCardUnreadable(t *testing.T) {
	g := newRig(t)
	a := newAuthenticator(t)
	id, msg, err := g.b.Begin(caseCode, a.Public())
	if err != nil {
		t.Fatal(err)
	}
	sig := a.sign(msg)
	if _, err := g.b.Finish(id, sig); !errors.Is(err, ErrJoinOwner) {
		t.Fatalf("first finish: %v", err)
	}
	if err := g.b.Handover(id); err != nil {
		t.Fatalf("hand-over: %v", err)
	}
	g.ap.fail = true
	res, err := g.b.Finish(id, sig)
	if err == nil || errors.Is(err, ErrJoinOwner) || res != (Result{}) {
		t.Fatalf("finish with the card unreadable: %+v %v", res, err)
	}
	if g.b.Phase() != Factory || g.b.Owner().Valid() || len(g.alerts.raised) != 0 {
		t.Fatalf("enrolled without a card: phase %s alerts %v", g.b.Phase(), g.alerts.raised)
	}
	g.ap.fail = false
	if res, err := g.enrol(a, caseCode); err != nil || len(res.Recovery) != CodeLen || g.b.Owner() != a.Public() {
		t.Fatalf("retry: %+v %v", res, err)
	}
}

// prepFailNet is the rig's access point with a Prepare that cannot save
// the Owner network's password.
type prepFailNet struct{ *accessPoint }

func (prepFailNet) Prepare() (Card, error) { return Card{}, errors.New("passwords not saved") }

// TestJoinStepNeedsSavedPassword (ENF-c-7, NET-4; #6821 mutgate): when the
// join step's Prepare fails, the first Finish answers that error, with no
// card and no join step, and the ticket is not proved, so no hand-over can
// follow it. Catches a join step that shows a card whose password was
// never saved, which the hand-over would then not broadcast.
func TestJoinStepNeedsSavedPassword(t *testing.T) {
	g := newRig(t)
	b, err := Open(Config{Name: rp, Store: g.bs, Network: prepFailNet{g.ap}, Alerts: g.alerts, Now: func() time.Time { return g.now },
		Log: func(string) {}})
	if err != nil {
		t.Fatal(err)
	}
	a := newAuthenticator(t)
	id, msg, err := b.Begin(caseCode, a.Public())
	if err != nil {
		t.Fatal(err)
	}
	res, err := b.Finish(id, a.sign(msg))
	if err == nil || errors.Is(err, ErrJoinOwner) || res != (Result{}) {
		t.Fatalf("finish with the password unsaved: %+v %v", res, err)
	}
	if err := b.Handover(id); err == nil {
		t.Error("hand-over after a failed join step")
	}
	if b.Owner().Valid() || g.ap.Replaced() {
		t.Fatal("enrolled or handed over with the password unsaved")
	}
}
