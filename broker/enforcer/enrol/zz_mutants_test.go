package enrol

// REQ: NET-4, HW-10

// Tests that kill the statement-deletion and boundary mutants of enrol.go
// that the earlier tests left alive (#6994, from #6821's mutgate run):
// known-answer vectors for the code verifier and the signed enrolment
// message, a corrupt-state table for check, and failing store, reader and
// wiring fakes for the error branches.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/enforcer/policy"
	"github.com/ghbmrk/agentos/broker/kernel/key"
)

// loadFailStore is a store whose Load fails.
type loadFailStore struct{ saved []byte }

var errLoad = errors.New("store: unreadable")

func (s *loadFailStore) Load() ([]byte, error) { return nil, errLoad }
func (s *loadFailStore) Save(b []byte) error   { s.saved = b; return nil }

// flipRand reads crypto/rand until fail is set, then fails; with once set,
// it fails one read and then works again.
type flipRand struct{ fail, once bool }

func (f *flipRand) Read(p []byte) (int, error) {
	if f.fail {
		if f.once {
			f.fail = false
		}
		return 0, errors.New("entropy: unavailable")
	}
	return rand.Read(p)
}

// bookOn opens a second book on g's stores with r as its randomness and a
// lock the test can inspect, binding the policy only when withPolicy.
func bookOn(t *testing.T, g *rig, r *flipRand, withPolicy bool) *Book {
	t.Helper()
	b, err := Open(Config{Name: rp, Store: g.bs, Network: g.ap, Alerts: g.alerts, Rand: r,
		Lock: &sync.Mutex{}, Now: func() time.Time { return g.now }, Log: func(string) {}})
	if err != nil {
		t.Fatal(err)
	}
	if withPolicy {
		if _, err := b.OpenPolicy(g.es); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

// recovering is an enrolled rig with a second passkey's replacement
// waiting out Wait.
func recovering(t *testing.T) (*rig, *authenticator) {
	t.Helper()
	g, _, code := enrolled(t)
	n := newAuthenticator(t)
	id, msg, err := g.b.Begin(code, n.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.b.Finish(id, n.sign(msg)); err != nil {
		t.Fatal(err)
	}
	if _, pending := g.b.Recovery(); !pending {
		t.Fatal("no replacement waiting")
	}
	return g, n
}

// TestCodeVerifierVector (HW-10): a code's verifier is SHA-256 over the
// domain, the salt read from the reader, and the normalised code. Catches
// a verifier that drops its domain or its salt, which a test comparing
// the book's own sums with each other cannot see.
func TestCodeVerifierVector(t *testing.T) {
	salt := bytes.Repeat([]byte{0x5a}, 16)
	v, err := newVerifier(bytes.NewReader(salt), "ab-cd ef")
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(append(append([]byte("agentos.enforcer.code.v1\x00"), salt...), "ABCDEF"...))
	if !bytes.Equal(v.Salt, salt) || !bytes.Equal(v.Hash, want[:]) {
		t.Fatalf("verifier: salt %x hash %x, want %x", v.Salt, v.Hash, want)
	}
	if got := Normal("az-AZ a z"); got != "AZAZAZ" {
		t.Errorf("Normal: %q", got)
	}
}

// TestProvisionRefuses (HW-10): Provision fails, writing nothing, on a
// store it cannot read, a store already provisioned, and with no entropy
// for the salt. Catches a first boot that overwrites a provisioned book or
// saves a verifier with no salt.
func TestProvisionRefuses(t *testing.T) {
	ls := &loadFailStore{}
	if err := Provision(ls, caseCode, nil); !errors.Is(err, errLoad) || ls.saved != nil {
		t.Errorf("unreadable store: %v, saved %q", err, ls.saved)
	}
	g := newRig(t)
	before := slices0(g.bs.b)
	if err := Provision(g.bs, caseCode, nil); !errors.Is(err, ErrPhase) || !bytes.Equal(g.bs.b, before) {
		t.Errorf("provisioned store: %v", err)
	}
	ms := &memStore{}
	if err := Provision(ms, caseCode, failRand{}); err == nil || ms.b != nil {
		t.Errorf("no entropy: %v, saved %q", err, ms.b)
	}
}

func slices0(b []byte) []byte { return append([]byte(nil), b...) }

// TestOpenRefuses (NET-4): Open refuses a config missing its name, a store
// it cannot read, an empty store, and saved state with an unknown field;
// with no clock given it uses the real one. Catches a book that opens on
// state it cannot vouch for.
func TestOpenRefuses(t *testing.T) {
	g := newRig(t)
	if _, err := Open(Config{Store: g.bs, Network: g.ap, Alerts: g.alerts}); !errors.Is(err, ErrConfig) {
		t.Errorf("no name: %v", err)
	}
	if _, err := Open(Config{Name: rp, Store: &loadFailStore{}, Network: g.ap, Alerts: g.alerts}); !errors.Is(err, errLoad) {
		t.Errorf("unreadable store: %v", err)
	}
	if _, err := Open(Config{Name: rp, Store: &memStore{}, Network: g.ap, Alerts: g.alerts}); !errors.Is(err, ErrNotProvisioned) {
		t.Errorf("empty store: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(g.bs.b, &m); err != nil {
		t.Fatal(err)
	}
	m["extra"] = 1
	raw, _ := json.Marshal(m)
	if _, err := Open(Config{Name: rp, Store: &memStore{b: raw}, Network: g.ap, Alerts: g.alerts}); err == nil {
		t.Error("an unknown field opened")
	}
	b, err := Open(Config{Name: rp, Store: g.bs, Network: g.ap, Alerts: g.alerts})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Begin(caseCode, newAuthenticator(t).Public()); err != nil {
		t.Errorf("begin on the default clock: %v", err)
	}
}

// TestCorruptStateRefused (NET-4, HW-10): Open refuses each saved state no
// sequence of the book's calls makes, and opens the one they do make.
// Catches a corrupt or edited book opening with a foreign passkey in
// force, a passkey in a phase that has none, or no recovery code.
func TestCorruptStateRefused(t *testing.T) {
	g, _ := recovering(t)
	var base state
	if err := json.Unmarshal(g.bs.b, &base); err != nil {
		t.Fatal(err)
	}
	if base.Phase != Enrolled || base.Owner == nil || base.Policy == nil || base.Recovery == nil || base.Pending == nil {
		t.Fatalf("base state: %+v", base)
	}
	point, _ := newAuthenticator(t).priv.PublicKey.Bytes()
	other, err := key.ES256("other.home.arpa", point)
	if err != nil {
		t.Fatal(err)
	}
	foreign := other.Encode()
	open := func(st state) error {
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Open(Config{Name: rp, Store: &memStore{b: raw}, Network: g.ap, Alerts: g.alerts})
		return err
	}
	if err := open(base); err != nil {
		t.Fatalf("a state the book made: %v", err)
	}
	cases := map[string]func(*state){
		"no case code":       func(s *state) { s.Case.Hash = nil },
		"foreign owner":      func(s *state) { s.Owner, s.Policy = foreign, foreign },
		"foreign keeping":    func(s *state) { s.Keeping = foreign },
		"factory with owner": func(s *state) { s.Phase, s.Pending = Factory, nil },
		"factory, policy key": func(s *state) {
			s.Phase, s.Owner, s.Recovery, s.Pending = Factory, nil, nil, nil
		},
		"enrolled, no recovery": func(s *state) { s.Recovery = nil },
		"reset with owner":      func(s *state) { s.Phase, s.Recovery, s.Pending = Reset, nil, nil },
		"unknown phase":         func(s *state) { s.Phase = "phase-unknown" },
		"foreign pending":       func(s *state) { s.Pending = &replacement{Key: foreign, Recovery: s.Pending.Recovery, DueMS: s.Pending.DueMS} },
	}
	for name, edit := range cases {
		st := base
		if base.Pending != nil {
			p := *base.Pending
			st.Pending = &p
		}
		edit(&st)
		if err := open(st); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	// "factory, policy key" refuses only through Policy; with it gone the
	// state is a real one.
	st := base
	st.Phase, st.Owner, st.Recovery, st.Pending, st.Policy = Factory, nil, nil, nil, nil
	if err := open(st); err != nil {
		t.Errorf("factory state: %v", err)
	}
}

// TestEnrolMessageVector (NET-4): the message a new passkey signs is the
// enrolment domain, the ticket, a NUL and the passkey. Catches a message
// with no domain, which a tap for another purpose could then satisfy.
func TestEnrolMessageVector(t *testing.T) {
	g := newRig(t)
	a := newAuthenticator(t)
	id, msg, err := g.b.Begin(caseCode, a.Public())
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte(DomainEnrol+id+"\x00"), a.Public().Encode()...)
	if len(id) != 32 || !bytes.Equal(msg, want) {
		t.Fatalf("message %q, want %q", msg, want)
	}
}

// TestOpenPolicyFailure (NET-4): a policy store the engine cannot open
// fails OpenPolicy and binds nothing.
func TestOpenPolicyFailure(t *testing.T) {
	g := newRig(t)
	b := bookOn(t, g, &flipRand{}, false)
	if e, err := b.OpenPolicy(&memStore{b: []byte("not a policy")}); err == nil || e != nil {
		t.Fatalf("corrupt policy store: %v %v", e, err)
	}
	if b.pol != nil {
		t.Error("a policy was bound")
	}
}

// TestNoEntropyEnrolsNothing (NET-4): a Finish, a Cancel or a Rotate that
// cannot make the new recovery code fails and changes nothing, even when
// the randomness fails once and then works. Catches a replacement or a
// rotation saved with a verifier of nothing.
func TestNoEntropyEnrolsNothing(t *testing.T) {
	g, _, code := enrolled(t)
	r := &flipRand{}
	b := bookOn(t, g, r, true)
	n := newAuthenticator(t)
	id, msg, err := b.Begin(code, n.Public())
	if err != nil {
		t.Fatal(err)
	}
	r.fail = true
	if _, err := b.Finish(id, n.sign(msg)); err == nil {
		t.Error("finish without entropy")
	}
	if _, pending := b.Recovery(); pending {
		t.Error("a replacement waits with no recovery code")
	}

	r.fail, r.once = true, true
	saved := slices0(g.bs.b)
	if c, err := b.Rotate(); err == nil || c != "" || !bytes.Equal(g.bs.b, saved) {
		t.Errorf("rotate after a failed read: %q %v", c, err)
	}

	g, _ = recovering(t)
	r = &flipRand{}
	b = bookOn(t, g, r, true)
	r.fail = true
	if c, err := b.Cancel(); err == nil || c != "" {
		t.Errorf("cancel without entropy: %q %v", c, err)
	}
	if _, pending := b.Recovery(); !pending {
		t.Error("the replacement was dropped")
	}
}

// TestCancelNeedsReplacement (NET-4): Cancel with no replacement waiting
// is refused and leaves the recovery code as it was.
func TestCancelNeedsReplacement(t *testing.T) {
	g, _, code := enrolled(t)
	if c, err := g.b.Cancel(); !errors.Is(err, ErrPhase) || c != "" {
		t.Fatalf("cancel: %q %v", c, err)
	}
	if _, _, err := g.b.Begin(code, newAuthenticator(t).Public()); err != nil {
		t.Errorf("the recovery code stopped working: %v", err)
	}
}

// TestUnboundPolicyRefused (NET-4): a Tick or a factory reset before
// OpenPolicy is refused with ErrConfig, never run against no policy.
func TestUnboundPolicyRefused(t *testing.T) {
	g, _ := recovering(t)
	g.now = g.now.Add(Wait + time.Second)
	b := bookOn(t, g, &flipRand{}, false)
	if ok, err := b.Tick(); !errors.Is(err, ErrConfig) || ok {
		t.Errorf("tick: %v %v", ok, err)
	}
	if err := b.FactoryReset(caseCode); !errors.Is(err, ErrConfig) {
		t.Errorf("factory reset: %v", err)
	}
	if b.Phase() != Enrolled {
		t.Errorf("phase %v", b.Phase())
	}
}

// TestFactoryResetInFactory (HW-10): a factory reset with nothing enrolled
// is refused and texts no one.
func TestFactoryResetInFactory(t *testing.T) {
	g := newRig(t)
	if err := g.b.FactoryReset(caseCode); !errors.Is(err, ErrPhase) {
		t.Fatalf("reset: %v", err)
	}
	if g.b.Phase() != Factory || len(g.alerts.raised) != 0 {
		t.Errorf("phase %v, alerts %v", g.b.Phase(), g.alerts.raised)
	}
}

// TestKeepGuardsAndLock (NET-4): with the policy already the passkey's,
// KeepProposal and Keep answer ErrKept; a Keep the engine refuses returns
// its error and leaves the shared lock free. Catches a Keep that holds the
// page's and the daemon's lock forever after a bad tap.
func TestKeepGuardsAndLock(t *testing.T) {
	g, _, _ := enrolled(t)
	if _, _, err := g.b.KeepProposal(2); !errors.Is(err, ErrKept) {
		t.Errorf("keep proposal when kept: %v", err)
	}
	if err := g.b.Keep(policy.Proposal{}, nil); !errors.Is(err, ErrKept) {
		t.Errorf("keep when kept: %v", err)
	}

	g, _ = recovering(t)
	g.now = g.now.Add(Wait + time.Second)
	if ok, err := g.b.Tick(); err != nil || !ok {
		t.Fatalf("tick: %v %v", ok, err)
	}
	if g.b.Kept() {
		t.Fatal("kept before a Keep")
	}
	if err := g.b.Keep(policy.Proposal{}, nil); err == nil || errors.Is(err, ErrKept) {
		t.Fatalf("keep with no signature: %v", err)
	}
	m := g.b.cfg.Lock.(*sync.Mutex)
	if !m.TryLock() {
		t.Fatal("keep left the lock held")
	}
	m.Unlock()
}

// TestSaveDropsTickets (NET-4): a ticket begun before a save authorises
// nothing after it.
func TestSaveDropsTickets(t *testing.T) {
	g, _, code := enrolled(t)
	n := newAuthenticator(t)
	id, msg, err := g.b.Begin(code, n.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.b.Rotate(); err != nil {
		t.Fatal(err)
	}
	if _, err := g.b.Finish(id, n.sign(msg)); !errors.Is(err, ErrGone) {
		t.Errorf("finish on a ticket from before the save: %v", err)
	}
	if _, pending := g.b.Recovery(); pending {
		t.Error("a replacement started")
	}
}

// TestSaveRefusesBadState (NET-4): save checks the state it writes as Open
// does, so a defect in any caller writes nothing Open would then refuse,
// and leaves the book's state as it was.
func TestSaveRefusesBadState(t *testing.T) {
	g, _, _ := enrolled(t)
	before, saved := g.b.st, slices0(g.bs.b)
	bad := g.b.st
	bad.Recovery = nil
	if err := g.b.save(bad); err == nil {
		t.Fatal("saved an enrolled state with no recovery code")
	}
	if !bytes.Equal(g.bs.b, saved) || g.b.st.Recovery != before.Recovery {
		t.Error("the refused state was written or taken")
	}
}
