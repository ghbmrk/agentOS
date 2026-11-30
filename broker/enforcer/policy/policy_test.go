package policy

// REQ: STO-4, NET-4, NET-2, NET-6

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/kernel/key"
)

const rp = "enforcer.home.arpa"

// authenticator is a WebAuthn ES256 credential that signs as a phone's
// passkey would, on its own RP ID, with flags the test can clear.
type authenticator struct {
	t     *testing.T
	priv  *ecdsa.PrivateKey
	rpID  string
	flags byte
}

func newAuthenticator(t *testing.T, rpID string) *authenticator {
	t.Helper()
	p, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &authenticator{t: t, priv: p, rpID: rpID, flags: 0x01 | 0x04}
}

func (a *authenticator) Public() key.PublicKey {
	point, err := a.priv.PublicKey.Bytes()
	if err != nil {
		a.t.Fatal(err)
	}
	pk, err := key.ES256(a.rpID, point)
	if err != nil {
		a.t.Fatal(err)
	}
	return pk
}

func (a *authenticator) Sign(msg []byte) []byte {
	c := key.Challenge(msg)
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": base64.RawURLEncoding.EncodeToString(c[:]),
		"origin": "https://" + a.rpID, "crossOrigin": false})
	h := sha256.Sum256([]byte(a.rpID))
	ad := append(h[:], a.flags, 0, 0, 0, 0)
	cdh := sha256.Sum256(cd)
	m := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.priv, m[:])
	if err != nil {
		a.t.Fatal(err)
	}
	b, err := key.AssertionSig(key.Assertion{AuthenticatorData: ad, ClientDataJSON: cd, Signature: sig})
	if err != nil {
		a.t.Fatal(err)
	}
	return b
}

// sign is the owner's tap on the page for p, as a credential owner.
func sign(t *testing.T, a *authenticator, owner key.PublicKey, p Proposal) []byte {
	t.Helper()
	r, err := p.Root(owner)
	if err != nil {
		t.Fatal(err)
	}
	return a.Sign(key.RootMsg(r))
}

type memStore struct{ b []byte }

func (m *memStore) Load() ([]byte, error) { return m.b, nil }
func (m *memStore) Save(b []byte) error   { m.b = slices.Clone(b); return nil }

// STO-4: a policy version is a KEY-1 root over the document and the
// rendered diff, signed by the owner's ES256 passkey and checked by
// broker/kernel/key. Another credential, another RP ID, no user
// verification, another diff or another document is refused, so there is
// no second rule system and no assertion that approves a diff it did not
// commit to.
func TestVersionKeyVerifiesWithKernelKeyLibrary(t *testing.T) {
	a := newAuthenticator(t, rp)
	owner := a.Public()
	p := Proposal{Doc: home(1), Diff: []byte("Allow plug, cam and lock on Devices.")}
	sig := sign(t, a, owner, p)
	k, err := Verify(owner, 0, p, sig)
	if err != nil {
		t.Fatalf("the owner's assertion: %v", err)
	}
	if k.Root.Clerk != Clerk || k.Root.Owner != owner || !owner.Verify(key.RootMsg(k.Root), k.Root.Sig) || !key.SignedBy(k, owner) {
		t.Fatal("the version is not a root the key library checks as the owner's")
	}
	if err := Check(owner, k, p); err != nil {
		t.Fatalf("re-check of a stored version: %v", err)
	}

	other := newAuthenticator(t, rp)
	agentos := newAuthenticator(t, "agentos.home.arpa")
	noUV := newAuthenticator(t, rp)
	noUV.priv, noUV.flags = a.priv, 0x01
	p2 := Proposal{Doc: p.Doc, Diff: []byte("Allow nothing new.")}
	p3 := Proposal{Doc: edit(1, func(d *Document) { dev(d, "plug").Allow = append(dev(d, "plug").Allow, "evil.example") }), Diff: p.Diff}
	refused := map[string]struct {
		sig []byte
		p   Proposal
	}{
		"another credential":   {sign(t, other, owner, p), p},
		"another RP ID":        {sign(t, agentos, owner, p), p},
		"no user verification": {sign(t, noUV, owner, p), p},
		"another diff":         {sig, p2},
		"another document":     {sig, p3},
		"no signature":         {nil, p},
		"garbage":              {[]byte("{}"), p},
	}
	for name, c := range refused {
		if _, err := Verify(owner, 0, c.p, c.sig); !errors.Is(err, ErrBadSig) {
			t.Errorf("%s: %v, want ErrBadSig", name, err)
		}
	}
	if err := Check(owner, k, p2); !errors.Is(err, ErrUnbound) {
		t.Errorf("a stored key with another diff: %v", err)
	}
	if err := Check(other.Public(), k, p); err == nil {
		t.Error("a stored key checked against another owner verified")
	}

	// The fake authenticator's Ed25519 keys are for the kernel's tests; the
	// enforcer's owner is a WebAuthn credential on its own name.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	ed := key.Ed25519Signer(priv)
	r, _ := p.Root(ed.Public())
	if _, err := Verify(ed.Public(), 0, p, ed.Sign(key.RootMsg(r))); !errors.Is(err, ErrNotOwner) {
		t.Errorf("an Ed25519 owner: %v", err)
	}
}

// home is a small home. On the safety list (NET-2): a smart plug with a
// vendor cloud and a named secure command, a camera with none, and a lock
// with a visitor's standing rule. Off it (Everyday, which only the owner
// sets): a TV with a vendor cloud and a speaker paired with it, with a
// standing rule of its own.
func home(v uint64) Document {
	return Document{
		Version:      v,
		Destinations: []string{"mail.example", "models.example"},
		Devices: []Device{
			{ID: "plug", Network: NetDevices, WiFi: "vlan101", Allow: []string{"a.example", "b.example"}, VendorCloud: true, Class: ClassPlug, Secure: "off"},
			{ID: "cam", Network: NetDevices, WiFi: "vlan102", Allow: []string{"cam.example"}, VendorCloud: true, Class: ClassCamera, Stream: []Port{{ProtoTCP, 554}}},
			{ID: "lock", Network: NetDevices, Allow: []string{"lock.example"}, VendorCloud: true, Class: ClassLock, Secure: "lock"},
			{ID: "tv", Network: NetDevices, WiFi: "vlan104", Allow: []string{"a.example", "b.example"}, VendorCloud: true, Everyday: true, Control: []Port{{ProtoTCP, 8008}}},
			{ID: "speaker", Network: NetDevices, WiFi: "vlan105", Allow: []string{"s.example"}, Everyday: true, Control: []Port{{ProtoTCP, 80}, {ProtoUDP, 1900}}},
		},
		Pairs: []Pair{{A: "plug", B: "cam"}, {A: "tv", B: "speaker"}},
		Standing: []StandingRule{
			{ID: "plumber", Device: "lock", Action: "keypad-code", FromMS: 1000, ToMS: 2000},
			{ID: "party", Device: "speaker", Action: "loud", FromMS: 1000, ToMS: 2000},
		},
		Holds: []Hold{{Device: "cam", Kind: HoldFirmware}},
	}
}

// edit is home(v) changed by f.
func edit(v uint64, f func(d *Document)) Document {
	d := home(v)
	f(&d)
	return d
}

func dev(d *Document, id string) *Device { return d.Device(id) }

func rule(d *Document, id string) *StandingRule {
	i := slices.IndexFunc(d.Standing, func(r StandingRule) bool { return r.ID == id })
	return &d.Standing[i]
}

func without[T any](s []T, drop func(T) bool) []T { return slices.DeleteFunc(slices.Clone(s), drop) }

// opened is an engine whose policy in force is home(1).
func opened(t *testing.T) (*Engine, *authenticator, *memStore) {
	t.Helper()
	a := newAuthenticator(t, rp)
	store := &memStore{}
	e, err := Open(a.Public(), store)
	if err != nil {
		t.Fatal(err)
	}
	p := Proposal{Doc: home(1), Diff: []byte("v1")}
	if _, err := e.Propose(p, sign(t, a, a.Public(), p), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Tick(Wait); err != nil {
		t.Fatal(err)
	}
	return e, a, store
}

func (a *authenticator) propose(t *testing.T, e *Engine, p Proposal, now int64) (Outcome, error) {
	t.Helper()
	return e.Propose(p, sign(t, a, a.Public(), p), now)
}

// NET-4 Tightening: only the closed-list kinds, one at a time, classify as
// a tightening. Each row runs for an off-list device, where it applies at
// once, and for a safety-list device, where it is an asserted tightening
// (Owner). Every other change to every field, any mix and any two
// tightenings is a loosening.
func TestClassifyClosedList(t *testing.T) {
	// Per-device rows: x is the device, y the other end of its pair, r its
	// standing rule. Off-list: tv, speaker, party. Safety-list: plug, cam, plumber on lock.
	type sub struct{ x, y, r, ry string }
	subjects := map[string]sub{"off-list": {"tv", "speaker", "party", "speaker"}, "safety-list": {"plug", "cam", "plumber", "lock"}}
	tight := map[string]struct {
		kind string
		f    func(d *Document, s sub)
	}{
		"remove a host":        {RemoveDestination, func(d *Document, s sub) { dev(d, s.x).Allow = []string{"b.example"} }},
		"cut the vendor cloud": {CutVendorCloud, func(d *Document, s sub) { dev(d, s.x).VendorCloud = false }},
		"remove the pair": {RemovePair, func(d *Document, s sub) {
			d.Pairs = without(d.Pairs, func(p Pair) bool { return p.A == s.x || p.B == s.x })
		}},
		"isolate the device": {IsolateDevice, func(d *Document, s sub) { dev(d, s.x).Isolated = true }},
		"remove the device": {RemoveDevice, func(d *Document, s sub) {
			d.Devices = without(d.Devices, func(v Device) bool { return v.ID == s.x })
			d.Pairs = without(d.Pairs, func(p Pair) bool { return p.A == s.x || p.B == s.x })
		}},
		"narrow the rule": {NarrowRule, func(d *Document, s sub) { rule(d, s.r).ToMS = 1500 }},
		"revoke the rule": {RevokeRule, func(d *Document, s sub) {
			d.Standing = without(d.Standing, func(r StandingRule) bool { return r.ID == s.r })
		}},
	}
	loose := map[string]func(d *Document, s sub){
		"add a host":            func(d *Document, s sub) { dev(d, s.x).Allow = append(dev(d, s.x).Allow, "x.example") },
		"swap a host":           func(d *Document, s sub) { dev(d, s.x).Allow = []string{"a.example", "x.example"} },
		"move network":          func(d *Document, s sub) { dev(d, s.x).Network = NetHousehold },
		"change Wi-Fi identity": func(d *Document, s sub) { dev(d, s.x).WiFi = "vlan201" },
		"relabel":               func(d *Document, s sub) { dev(d, s.x).Label = LabelContained },
		"un-isolate":            func(d *Document, s sub) { dev(d, s.x).Isolated = false }, // run on an isolated base below
		"toggle the safety list": func(d *Document, s sub) {
			dev(d, s.x).Everyday = !dev(d, s.x).Everyday
			dev(d, s.x).Class, dev(d, s.x).Secure = "", ""
		},
		"change the class": func(d *Document, s sub) {
			dev(d, s.x).Everyday, dev(d, s.x).Class, dev(d, s.x).Secure = false, ClassHeater, "off"
		},
		"add a pair":             func(d *Document, s sub) { d.Pairs = append(d.Pairs, Pair{A: s.x, B: "lock"}) },
		"widen the rule":         func(d *Document, s sub) { rule(d, s.r).ToMS = 2500 },
		"shift the rule":         func(d *Document, s sub) { rule(d, s.r).FromMS, rule(d, s.r).ToMS = 1500, 2500 },
		"change the rule action": func(d *Document, s sub) { rule(d, s.r).Action = "other" },
		"move the rule":          func(d *Document, s sub) { rule(d, s.r).Device = s.y },
		"rename the rule":        func(d *Document, s sub) { rule(d, s.r).ID = "renamed" },
		"add a rule":             func(d *Document, s sub) { d.Standing = append(d.Standing, StandingRule{"new", s.x, "x", 1, 2}) },
		"add a hold":             func(d *Document, s sub) { d.Holds = append(d.Holds, Hold{s.x, HoldFix}) },
		"two hosts":              func(d *Document, s sub) { dev(d, s.x).Allow = nil },
		"cut and isolate":        func(d *Document, s sub) { dev(d, s.x).VendorCloud = false; dev(d, s.x).Isolated = true },
		"cut and add a host": func(d *Document, s sub) {
			dev(d, s.x).VendorCloud = false
			dev(d, s.x).Allow = append(dev(d, s.x).Allow, "x.example")
		},
		"narrow and widen": func(d *Document, s sub) {
			rule(d, s.r).ToMS = 1500
			rule(d, "party").FromMS, rule(d, "plumber").FromMS = 0, 0
		},
		"remove, keep its pair": func(d *Document, s sub) { d.Devices = without(d.Devices, func(v Device) bool { return v.ID == s.x }) },
		// Ports: naming, removing or changing a control port is not on the
		// closed list, so even a narrowing waits (ENF-a-13).
		"add a control port":    func(d *Document, s sub) { dev(d, s.x).Control = append(dev(d, s.x).Control, Port{ProtoTCP, 9}) },
		"change a control port": func(d *Document, s sub) { dev(d, s.x).Control = []Port{{ProtoUDP, 9}} },
		"remove a control port": func(d *Document, s sub) { dev(d, s.x).Control = nil }, // run on a base with a port below
		// mDNS names: pinning one lets a device announce more across its
		// pairs; unpinning one is not on the closed list either (#4144).
		"pin an mDNS name":   func(d *Document, s sub) { dev(d, s.x).MDNS = [][]string{{"x", "local"}} },
		"unpin an mDNS name": func(d *Document, s sub) { dev(d, s.x).MDNS = nil }, // run on a base with a name below
	}
	for sname, s := range subjects {
		for name, c := range tight {
			got := Classify(home(1), edit(1, func(d *Document) { c.f(d, s) }))
			if !got.Tightening || got.Op.Kind != c.kind || got.Owner != (sname == "safety-list") {
				t.Errorf("%s, %s: %+v, want %s with Owner %v", sname, name, got, c.kind, sname == "safety-list")
			}
		}
		for name, f := range loose {
			base := home(1)
			switch name {
			case "un-isolate":
				dev(&base, s.x).Isolated = true
			case "remove a control port":
				dev(&base, s.x).Control = []Port{{ProtoTCP, 9}}
			case "unpin an mDNS name":
				dev(&base, s.x).MDNS = [][]string{{"x", "local"}}
			}
			next := base.normal() // a copy
			f(&next, s)
			if got := Classify(base, next); got.Tightening {
				t.Errorf("%s, %s: classified as a tightening: %+v", sname, name, got)
			}
		}
	}

	// Whole-document fields and the safety list's own edges.
	for name, f := range map[string]func(d *Document){
		"version only":              func(d *Document) { d.Version = 9 },
		"add a core destination":    func(d *Document) { d.Destinations = append(d.Destinations, "x.example") },
		"remove a core destination": func(d *Document) { d.Destinations = d.Destinations[:1] },
		"add a device": func(d *Document) {
			d.Devices = append(d.Devices, Device{ID: "new", Network: NetDevices, Everyday: true})
		},
		"remove a hold":           func(d *Document) { d.Holds = nil },
		"change a hold's kind":    func(d *Document) { d.Holds[0].Kind = HoldFix },
		"change the drone policy": func(d *Document) { d.Drone = strings.Repeat("ab", 32) },
		"give a core destination a byte cap": func(d *Document) {
			d.Caps, d.Basis = map[string]uint64{"mail.example": 10}, map[string]string{"mail.example": BasisDeclared}
		},
		"give the edge a byte cap":                 func(d *Document) { d.EdgeCap = 10 },
		"rename the secure command (malformed)":    func(d *Document) { dev(d, "lock").Secure = "bolt" },
		"name a camera's command (malformed)":      func(d *Document) { dev(d, "cam").Secure = "off" },
		"rename a device":                          func(d *Document) { dev(d, "tv").ID = "tv2"; d.Pairs[1].A = "tv2" },
		"secure on an off-list device (malformed)": func(d *Document) { dev(d, "tv").Secure = "off" },
		"add a stream port":                        func(d *Document) { dev(d, "cam").Stream = append(dev(d, "cam").Stream, Port{ProtoUDP, 5004}) },
		"change a stream port":                     func(d *Document) { dev(d, "cam").Stream = []Port{{ProtoTCP, 8554}} },
		"remove the stream port":                   func(d *Document) { dev(d, "cam").Stream = nil },
		"class a camera a microphone":              func(d *Document) { dev(d, "cam").Class = ClassMicrophone },
		"unclass the camera":                       func(d *Document) { dev(d, "cam").Class = ""; dev(d, "cam").Stream = nil },
		"class the lock a camera (malformed)":      func(d *Document) { dev(d, "lock").Class = ClassCamera },
		"class a device a camera":                  func(d *Document) { dev(d, "lock").Class = ClassCamera; dev(d, "lock").Secure = "" },
		"no change":                                func(d *Document) {},
	} {
		// A row check refuses passes before Classify compares anything, so
		// only a row named malformed may be one (#6475).
		next := edit(1, f)
		if err := next.check(); (err != nil) != strings.HasSuffix(name, "(malformed)") {
			t.Errorf("%s: check %v", name, err)
		}
		if got := Classify(home(1), next); got.Tightening {
			t.Errorf("%s: classified as a tightening: %+v", name, got)
		}
	}

	// A device nobody classified is on the safety list, and so is a camera
	// with no named command: tightening either needs the owner.
	unknown := edit(1, func(d *Document) {
		d.Devices = append(d.Devices, Device{ID: "thing", Network: NetDevices, Allow: []string{"t.example"}})
	})
	for _, op := range []Op{{Kind: IsolateDevice, Device: "thing"}, {Kind: RemoveDestination, Device: "thing", Host: "t.example"}, {Kind: IsolateDevice, Device: "cam"}, {Kind: CutVendorCloud, Device: "cam"}} {
		next, _ := Apply(unknown, op)
		if c := Classify(unknown, next); !c.Tightening || !c.Owner {
			t.Errorf("%s %s: %+v, want an asserted tightening", op.Kind, op.Device, c)
		}
	}

	// Isolating or removing an off-list device cuts its pairs, so when it
	// is paired with a safety-list device the owner must sign, as for
	// removing that pair (Security fix-list on #3697, item 2).
	linked := edit(1, func(d *Document) { d.Pairs = append(d.Pairs, Pair{A: "lock", B: "tv"}) })
	for _, op := range []Op{{Kind: IsolateDevice, Device: "tv"}, {Kind: RemoveDevice, Device: "tv"}} {
		next, _ := Apply(linked, op)
		if c := Classify(linked, next); !c.Tightening || !c.Owner {
			t.Errorf("%s tv, paired with the lock: %+v, want an asserted tightening", op.Kind, c)
		}
	}

	// Every field has a row: adding a field to the document without one
	// fails here.
	covered := map[string][]string{
		"Document":     {"Version", "Destinations", "Caps", "Basis", "EdgeCap", "Devices", "Pairs", "Standing", "Holds", "Drone"},
		"Device":       {"ID", "Network", "WiFi", "Allow", "VendorCloud", "Isolated", "Everyday", "Class", "Secure", "Safeguards", "Label", "Control", "Stream", "MDNS", "RelockSeconds", "UsualHours"},
		"Hours":        {"From", "To"},
		"Port":         {"Proto", "Num"},
		"Pair":         {"A", "B"},
		"StandingRule": {"ID", "Device", "Action", "FromMS", "ToMS"},
		"Hold":         {"Device", "Kind"},
	}
	for _, v := range []any{Document{}, Device{}, Port{}, Pair{}, StandingRule{}, Hold{}, Hours{}} {
		ty := reflect.TypeOf(v)
		var fields []string
		for i := range ty.NumField() {
			fields = append(fields, ty.Field(i).Name)
		}
		if !slices.Equal(fields, covered[ty.Name()]) {
			t.Errorf("%s has fields %v; the classify table covers %v", ty.Name(), fields, covered[ty.Name()])
		}
	}
}

// NET-4 Loosening: a signed loosening applies at exactly +10 minutes on the
// enforcer's clock, not before, never after it is cancelled, and both the
// wait and the cancel survive a restart. A cancelled assertion is spent. A
// tightening, unsigned or signed, applied while a loosening waits is kept
// when the loosening lands, and the loosening is not dropped.
func TestLooseningWaitsAndCancels(t *testing.T) {
	a := newAuthenticator(t, rp)
	owner := a.Public()
	store := &memStore{}
	e, err := Open(owner, store)
	if err != nil {
		t.Fatal(err)
	}
	const t0 = 1_000_000
	out, err := a.propose(t, e, Proposal{Doc: home(1), Diff: []byte("first policy")}, t0)
	if err != nil || out.Applied || out.Pending == "" || out.DueMS != t0+Wait {
		t.Fatalf("a loosening: %+v %v", out, err)
	}
	if got, _ := e.Tick(t0 + Wait - 1); got != nil || e.Current().Version != 0 {
		t.Fatalf("applied before the wait: %v", got)
	}
	if e, err = Open(owner, store); err != nil {
		t.Fatal(err)
	}
	if ps := e.Pending(); len(ps) != 1 || ps[0].DueMS != t0+Wait {
		t.Fatalf("pending after restart: %+v", ps)
	}
	if got, err := e.Tick(t0 + Wait); err != nil || len(got) != 1 || e.Current().Version != 1 || e.Current().Device("lock") == nil {
		t.Fatalf("not applied at +10 minutes: %v %v", got, err)
	}

	// Cancelled, then a restart: never applied, and the same assertion is
	// refused again (Security item 1, L3 item 3).
	const t1 = 5_000_000
	p2 := Proposal{Doc: edit(2, func(d *Document) { dev(d, "tv").Allow = append(dev(d, "tv").Allow, "evil.example") }), Diff: []byte("allow evil")}
	sig2 := sign(t, a, owner, p2)
	out, err = e.Propose(p2, sig2, t1)
	if err != nil || out.Pending == "" {
		t.Fatal(out, err)
	}
	if err := e.Cancel(out.Pending); err != nil {
		t.Fatal(err)
	}
	if err := e.Cancel(out.Pending); !errors.Is(err, ErrNoPending) {
		t.Errorf("a second cancel: %v", err)
	}
	if _, err := e.Propose(p2, sig2, t1+1); !errors.Is(err, ErrNotRising) {
		t.Errorf("the cancelled assertion again: %v", err)
	}
	if e, err = Open(owner, store); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Propose(p2, sig2, t1+2); !errors.Is(err, ErrNotRising) {
		t.Errorf("the cancelled assertion after a restart: %v", err)
	}
	if got, _ := e.Tick(t1 + 100*Wait); got != nil || e.Current().Version != 1 || slices.Contains(e.Current().Device("tv").Allow, "evil.example") {
		t.Fatalf("a cancelled loosening applied: %v", got)
	}

	// While v3 (add a host to the speaker) waits, the channel cuts the
	// TV's cloud and the owner signs v4, cutting the lock's cloud (an
	// asserted tightening). Both apply at once; v3 still lands, on top of
	// them (L3 item 5, UX item 1).
	p3 := Proposal{Doc: edit(3, func(d *Document) { dev(d, "speaker").Allow = append(dev(d, "speaker").Allow, "c.example") }), Diff: []byte("allow c on the speaker")}
	if _, err := a.propose(t, e, p3, t1); err != nil {
		t.Fatal(err)
	}
	if err := e.Tighten(Op{Kind: CutVendorCloud, Device: "tv"}, t1+1); err != nil {
		t.Fatal(err)
	}
	p4 := Proposal{Doc: edit(4, func(d *Document) { dev(d, "tv").VendorCloud = false; dev(d, "lock").VendorCloud = false }), Diff: []byte("cut the lock's cloud")}
	if out, err := a.propose(t, e, p4, t1+2); err != nil || !out.Applied || !out.Class.Owner {
		t.Fatalf("a signed tightening of the lock while a loosening waits: %+v %v", out, err)
	}
	if len(e.Pending()) != 1 {
		t.Fatal("a signed tightening dropped the waiting loosening")
	}
	// A second loosening while one waits is refused, and its assertion
	// is spent: after the first lands it cannot come back and undo the
	// tightenings taken since (delta Security item 1).
	p5 := Proposal{Doc: edit(5, func(d *Document) { dev(d, "speaker").Allow = append(dev(d, "speaker").Allow, "x.example") }), Diff: []byte("another loosening")}
	sig5 := sign(t, a, owner, p5)
	if _, err := e.Propose(p5, sig5, t1+3); !errors.Is(err, ErrPending) {
		t.Errorf("a second loosening while one waits: %v", err)
	}
	if e, err = Open(owner, store); err != nil {
		t.Fatal(err)
	}
	if got, err := e.Tick(t1 + Wait); err != nil || len(got) != 1 {
		t.Fatalf("the waiting loosening did not land: %v %v", got, err)
	}
	cur := e.Current()
	if cur.Version != 4 || !slices.Contains(dev(&cur, "speaker").Allow, "c.example") || dev(&cur, "tv").VendorCloud || dev(&cur, "lock").VendorCloud {
		t.Fatalf("after the loosening: %+v", cur)
	}
	if e, err = Open(owner, store); err != nil || !reflect.DeepEqual(e.Current(), cur) {
		t.Fatalf("restart changed the policy: %v", err)
	}
	if _, err := e.Propose(p5, sig5, t1+Wait+1); !errors.Is(err, ErrNotRising) {
		t.Errorf("the refused second loosening, after the first landed: %v", err)
	}

	// Every step taken while a loosening waits must carry over when it
	// lands; one that would not is refused when it is taken, so nothing
	// reported as applied is dropped later (delta Security item 2, delta
	// L3 item 2). The owner puts the TV back on the safety list and moves
	// the plumber's window to 1500-3000, both loosenings that wait.
	const t2 = 9_000_000
	p6 := Proposal{Doc: func() Document {
		d := e.Current()
		d.Version = 6
		dev(&d, "tv").Everyday = false
		dev(&d, "tv").Allow = []string{"a.example", "x.example"}
		rule(&d, "plumber").FromMS, rule(&d, "plumber").ToMS = 1500, 3000
		return d
	}(), Diff: []byte("relist the tv, swap its host, move the plumber")}
	if out, err := a.propose(t, e, p6, t2); err != nil || out.Pending == "" {
		t.Fatalf("p6: %+v %v", out, err)
	}
	// The channel: isolating the TV needs no owner now but would after
	// p6, so it is refused now; b.example is gone after p6.
	if err := e.Tighten(Op{Kind: IsolateDevice, Device: "tv"}, t2+1); !errors.Is(err, ErrNeedsOwner) {
		t.Errorf("isolating a TV that p6 relists: %v", err)
	}
	if err := e.Tighten(Op{Kind: RemoveDestination, Device: "tv", Host: "b.example"}, t2+1); !errors.Is(err, ErrPending) {
		t.Errorf("removing a host p6 drops: %v", err)
	}
	if err := e.Tighten(Op{Kind: RemoveDestination, Device: "speaker", Host: "c.example"}, t2+1); err != nil {
		t.Errorf("a step that carries over: %v", err)
	}
	// The owner narrows the plumber to 1000-1200: signed, but p6's window
	// does not contain it, so it is refused now, and its version is spent.
	p7 := Proposal{Doc: func() Document {
		d := e.Current()
		d.Version = 7
		rule(&d, "plumber").ToMS = 1200
		return d
	}(), Diff: []byte("plumber until 1200")}
	sig7 := sign(t, a, owner, p7)
	if _, err := e.Propose(p7, sig7, t2+2); !errors.Is(err, ErrPending) {
		t.Errorf("a signed narrowing p6 would undo: %v", err)
	}
	if _, err := e.Propose(p7, sig7, t2+2); !errors.Is(err, ErrNotRising) {
		t.Errorf("the refused narrowing at once again: %v", err)
	}
	// One that does carry over: cut the lock's cloud is already done, so
	// isolate the camera.
	p8 := Proposal{Doc: func() Document { d := e.Current(); d.Version = 8; dev(&d, "cam").Isolated = true; return d }(), Diff: []byte("isolate the camera")}
	if out, err := a.propose(t, e, p8, t2+3); err != nil || !out.Applied {
		t.Fatalf("a signed tightening that carries over: %+v %v", out, err)
	}
	if e, err = Open(owner, store); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Propose(p7, sig7, t2+4); !errors.Is(err, ErrNotRising) {
		t.Errorf("the refused narrowing again: %v", err)
	}
	if _, err := e.Tick(t2 + Wait); err != nil {
		t.Fatal(err)
	}
	cur = e.Current()
	if tv := dev(&cur, "tv"); tv.Everyday || tv.Isolated || !slices.Equal(tv.Allow, []string{"a.example", "x.example"}) {
		t.Errorf("tv after p6: %+v", tv)
	}
	if !dev(&cur, "cam").Isolated || slices.Contains(dev(&cur, "speaker").Allow, "c.example") || cur.Version != 8 {
		t.Errorf("a step taken during the wait did not carry over: %+v", cur)
	}
	if r := rule(&cur, "plumber"); r.FromMS != 1500 || r.ToMS != 3000 {
		t.Errorf("plumber after p6: %+v", r)
	}
	if e, err = Open(owner, store); err != nil || !reflect.DeepEqual(e.Current(), cur) {
		t.Fatalf("restart after p6: %v", err)
	}
	if err := e.Tighten(Op{Kind: RemoveDestination, Device: "tv", Host: "a.example"}, t2+Wait); !errors.Is(err, ErrNeedsOwner) {
		t.Errorf("the relisted tv tightened from the channel: %v", err)
	}
}

// NET-2 Recovery: a version at or below any version ever accepted is
// refused, a replayed assertion with it; restoring an older document takes
// a new, higher version with a fresh assertion, and is then a loosening
// that waits. The export for the core's backup restores through that path
// and holds no secret.
func TestOlderVersionRefused(t *testing.T) {
	e, a, _ := opened(t)
	owner := a.Public()
	p1 := Proposal{Doc: home(1), Diff: []byte("v1")}
	p2 := Proposal{Doc: edit(2, func(d *Document) { d.Pairs = d.Pairs[:1] }), Diff: []byte("v2: remove the tv-speaker pair")}
	if out, err := a.propose(t, e, p2, Wait); err != nil || !out.Applied {
		t.Fatal(out, err)
	}
	if _, err := e.Propose(p1, sign(t, a, owner, p1), Wait); !errors.Is(err, ErrNotRising) {
		t.Errorf("v1 freshly signed: %v", err)
	}
	same := Proposal{Doc: edit(2, func(d *Document) { d.Pairs = d.Pairs[:1]; dev(d, "cam").Isolated = true }), Diff: []byte("v2 again")}
	if _, err := a.propose(t, e, same, Wait); !errors.Is(err, ErrNotRising) {
		t.Errorf("an equal version: %v", err)
	}
	if e.Current().Version != 2 || len(e.Pending()) != 0 {
		t.Fatal("a refused version changed the engine")
	}

	restore := Proposal{Doc: home(3), Diff: []byte("restore v1: add the pair back")}
	out, err := a.propose(t, e, restore, 2*Wait)
	if err != nil || out.Applied || out.Class.Tightening || out.Pending == "" {
		t.Fatalf("a restore: %+v %v", out, err)
	}
	e.Tick(3 * Wait)
	if c := e.Current(); c.Version != 3 || len(c.Pairs) != 2 {
		t.Fatalf("after the restore: %+v", c)
	}
}

// NET-2 Recovery, BAK-1: the export holds the signed versions and the
// policy in force, restores on a fresh enforcer only through a new signed
// version, and carries no Wi-Fi password or device secret: its keys are a
// fixed set, so a field that could hold one fails here first.
func TestExportRestoresAndHoldsNoSecret(t *testing.T) {
	e, a, _ := opened(t)
	owner := a.Public()
	if err := e.Tighten(Op{Kind: CutVendorCloud, Device: "tv"}, Wait); err != nil {
		t.Fatal(err)
	}
	p2 := Proposal{Doc: edit(2, func(d *Document) { dev(d, "tv").VendorCloud = false; dev(d, "cam").Isolated = true }), Diff: []byte("isolate the camera")}
	if _, err := a.propose(t, e, p2, Wait); err != nil {
		t.Fatal(err)
	}
	b, err := e.Export()
	if err != nil {
		t.Fatal(err)
	}

	var ex Export
	if json.Unmarshal(b, &ex); ex.Base == nil || len(ex.Steps) != 2 || ex.Steps[1].Signed == nil {
		t.Fatalf("the export: base %v, %d steps; want the base, the cloud cut and the camera's signed isolation", ex.Base != nil, len(ex.Steps))
	}
	var x any
	json.Unmarshal(b, &x)
	allowed := map[string]bool{
		"base": true, "steps": true, "seq": true, "op": true, "signed": true, "prev": true, "key": true, "doc": true, "diff": true,
		"kind": true, "device": true, "host": true, "pair": true, "a": true, "b": true, "rule": true, "from_ms": true, "to_ms": true,
		"root": true, "links": true, "owner": true, "clerk": true, "verbs": true, "serial": true, "sig": true,
		"alg": true, "rp_id": true, "point": true,
	}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, c := range v {
				if !allowed[k] {
					t.Errorf("the export has a key %q", k)
				}
				walk(c)
			}
		case []any:
			for _, c := range v {
				walk(c)
			}
		}
	}
	walk(x)
	cur, _ := Encode(e.Current())
	var docKeys map[string]any
	json.Unmarshal(cur, &docKeys)
	for k := range docKeys {
		if k != "version" && k != "destinations" && k != "devices" && k != "pairs" && k != "standing" && k != "holds" && k != "drone" {
			t.Errorf("a document key %q", k)
		}
	}

	got, err := ReadExport(owner, b)
	if err != nil || !reflect.DeepEqual(got, e.Current()) {
		t.Fatalf("read back: %v", err)
	}
	if _, err := ReadExport(newAuthenticator(t, rp).Public(), b); err == nil {
		t.Error("an export read against another owner")
	}
	// What ReadExport returns is derived from what it verified: a core
	// serving the backup cannot change it (delta L3 item 1).
	for name, f := range map[string]func(x *Export){
		"a widened base": func(x *Export) {
			x.Base.Doc, _ = Encode(edit(1, func(d *Document) { d.Destinations = append(d.Destinations, "evil.example") }))
		},
		"a forged signed step":       func(x *Export) { x.Steps[1].Signed.Diff = []byte("not what the owner saw") },
		"a signed step's op swapped": func(x *Export) { x.Steps[1].Op = Op{Kind: IsolateDevice, Device: "lock"} },
		"an unsigned loosening step": func(x *Export) { x.Steps[0].Op = Op{Kind: "allow-cloud", Device: "cam"} },
		"an unsigned safety step":    func(x *Export) { x.Steps[0].Op = Op{Kind: IsolateDevice, Device: "cam"} },
		"steps out of order":         func(x *Export) { x.Steps[0], x.Steps[1] = x.Steps[1], x.Steps[0] },
	} {
		var bad Export
		json.Unmarshal(b, &bad)
		f(&bad)
		bb, _ := json.Marshal(bad)
		if _, err := ReadExport(owner, bb); err == nil {
			t.Errorf("%s: read back", name)
		}
	}
	if _, err := ReadExport(owner, append(slices.Clone(b[:len(b)-1]), []byte(`,"current":{}}`)...)); err == nil {
		t.Error("an export with a document of the core's own: read back")
	}

	// A fresh enforcer, same owner: the export restores only as a new
	// signed version, after the wait.
	fresh, _ := Open(owner, &memStore{})
	got.Version = 1
	if out, err := a.propose(t, fresh, Proposal{Doc: got, Diff: []byte("restore the backup")}, 0); err != nil || out.Pending == "" {
		t.Fatalf("restore: %+v %v", out, err)
	}
	fresh.Tick(Wait)
	want := e.Current()
	want.Version = 1
	if !reflect.DeepEqual(fresh.Current(), want) {
		t.Fatalf("restored %+v, want %+v", fresh.Current(), want)
	}
}

// NET-4 Standing rules: a rule applies inside its window only. On an
// off-list device narrowing or revoking it applies at once, from the
// channel too; on a safety-list device, such as a lock's visitor code, it
// needs the owner (it can lock a visitor out), then applies at once.
// Creating or widening one is a loosening that waits.
func TestStandingRuleWindow(t *testing.T) {
	d := home(1)
	for at, want := range map[int64]int{999: 0, 1000: 1, 1999: 1, 2000: 0} {
		if got := len(d.Active("lock", at)); got != want {
			t.Errorf("at %d: %d rules active, want %d", at, got, want)
		}
	}
	if len(d.Active("plug", 1500)) != 0 {
		t.Error("a rule applies to another device")
	}

	e, a, _ := opened(t)
	if err := e.Tighten(Op{Kind: NarrowRule, Device: "speaker", Rule: "party", FromMS: 1000, ToMS: 1500}, Wait); err != nil {
		t.Fatalf("narrowing an off-list rule from the channel: %v", err)
	}
	if len(e.Current().Active("speaker", 1600)) != 0 {
		t.Error("a narrowed rule still applies outside its new window")
	}
	for name, op := range map[string]Op{
		"narrow":  {Kind: NarrowRule, Device: "lock", Rule: "plumber", FromMS: 1000, ToMS: 1500},
		"revoke ": {Kind: RevokeRule, Device: "lock", Rule: "plumber"},
	} {
		if err := e.Tighten(op, Wait); !errors.Is(err, ErrNeedsOwner) {
			t.Errorf("%s the lock's visitor code from the channel: %v", name, err)
		}
	}
	for name, op := range map[string]Op{
		"widen": {Kind: NarrowRule, Device: "speaker", Rule: "party", FromMS: 1000, ToMS: 3000},
		"shift": {Kind: NarrowRule, Device: "speaker", Rule: "party", FromMS: 500, ToMS: 1200},
	} {
		if err := e.Tighten(op, Wait); !errors.Is(err, ErrNotTightening) {
			t.Errorf("%s from the channel: %v", name, err)
		}
	}

	narrow := Proposal{Doc: edit(2, func(d *Document) { rule(d, "party").ToMS = 1500; rule(d, "plumber").ToMS = 1200 }), Diff: []byte("plumber until 1200")}
	if out, err := a.propose(t, e, narrow, Wait); err != nil || !out.Applied || !out.Class.Owner {
		t.Fatalf("a signed narrowing of the lock's code: %+v %v", out, err)
	}
	wide := Proposal{Doc: edit(3, func(d *Document) { rule(d, "party").ToMS = 1500; rule(d, "plumber").ToMS = 9000 }), Diff: []byte("plumber until 9000")}
	out, err := a.propose(t, e, wide, Wait)
	if err != nil || out.Applied || out.Pending == "" {
		t.Fatalf("a signed widening: %+v %v", out, err)
	}
	if len(e.Current().Active("lock", 5000)) != 0 {
		t.Error("a widening applied before the wait")
	}
	e.Tick(2 * Wait)
	if len(e.Current().Active("lock", 5000)) != 1 {
		t.Error("a signed widening did not apply after the wait")
	}
	if err := e.Tighten(Op{Kind: RevokeRule, Device: "speaker", Rule: "party"}, 2*Wait); err != nil {
		t.Fatalf("revoking an off-list rule from the channel: %v", err)
	}
}

// NET-4 Tightening: the channel's tightenings are the closed list only,
// never a safety-list device's (except its secure-direction command), and
// rate-limited per device.
func TestChannelTighteningsAreClosedAndLimited(t *testing.T) {
	a := newAuthenticator(t, rp)
	e, _ := Open(a.Public(), &memStore{})
	d := home(1)
	for i := range 10 {
		dev(&d, "tv").Allow = append(dev(&d, "tv").Allow, string(rune('c'+i))+".example")
	}
	a.propose(t, e, Proposal{Doc: d, Diff: []byte("v1")}, 0)
	e.Tick(Wait)

	for name, op := range map[string]Op{
		"unknown kind":      {Kind: "allow-destination", Device: "tv", Host: "x.example"},
		"missing host":      {Kind: RemoveDestination, Device: "tv", Host: "x.example"},
		"missing device":    {Kind: IsolateDevice, Device: "fridge"},
		"cut a cut cloud":   {Kind: CutVendorCloud, Device: "speaker"},
		"missing rule":      {Kind: RevokeRule, Device: "speaker", Rule: "x"},
		"rule on wrong dev": {Kind: RevokeRule, Device: "tv", Rule: "party"},
	} {
		if err := e.Tighten(op, Wait); !errors.Is(err, ErrNotTightening) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, op := range map[string]Op{
		"isolate the lock":       {Kind: IsolateDevice, Device: "lock"},
		"cut the camera's cloud": {Kind: CutVendorCloud, Device: "cam"},
		"isolate the camera":     {Kind: IsolateDevice, Device: "cam"},
		"cut the plug's cloud":   {Kind: CutVendorCloud, Device: "plug"},
		"remove the plug's pair": {Kind: RemovePair, Pair: Pair{A: "cam", B: "plug"}},
		"remove the lock":        {Kind: RemoveDevice, Device: "lock"},
	} {
		if err := e.Tighten(op, Wait); !errors.Is(err, ErrNeedsOwner) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := e.Secure("lock", "unlock", Wait); !errors.Is(err, ErrNotSecure) {
		t.Errorf("unlock as a secure command: %v", err)
	}
	if err := e.Secure("tv", "off", Wait); !errors.Is(err, ErrNotSecure) {
		t.Errorf("a device off the safety list: %v", err)
	}
	if err := e.Secure("cam", "", Wait); !errors.Is(err, ErrNotSecure) {
		t.Errorf("a camera with no named command: %v", err)
	}

	hosts := e.Current().Device("tv").Allow
	now := int64(Wait)
	for i := range TightenLimit {
		if err := e.Tighten(Op{Kind: RemoveDestination, Device: "tv", Host: hosts[i]}, now); err != nil {
			t.Fatalf("tightening %d: %v", i, err)
		}
	}
	if err := e.Tighten(Op{Kind: RemoveDestination, Device: "tv", Host: hosts[TightenLimit]}, now); !errors.Is(err, ErrRateLimited) {
		t.Errorf("past the limit: %v", err)
	}
	if err := e.Tighten(Op{Kind: RemoveDestination, Device: "speaker", Host: "s.example"}, now); err != nil {
		t.Errorf("another device's limit is its own: %v", err)
	}
	if err := e.Tighten(Op{Kind: RemoveDestination, Device: "tv", Host: hosts[TightenLimit]}, now+TightenWindow); err != nil {
		t.Errorf("after the window: %v", err)
	}
	for i := range TightenLimit {
		if err := e.Secure("lock", "lock", now+int64(i)); err != nil {
			t.Fatalf("relock %d: %v", i, err)
		}
	}
	if err := e.Secure("lock", "lock", now+TightenLimit); !errors.Is(err, ErrRateLimited) {
		t.Errorf("relocking past the limit: %v", err)
	}
}

// A stored state that does not verify is refused at start, not enforced:
// a forged signed version, a step that is not a closed-list tightening, an
// asserted step with no signature or a signature over another op, a
// lowered spent version, or a pending change with another diff.
func TestTamperedStoreRefused(t *testing.T) {
	e, a, store := opened(t)
	owner := a.Public()
	e.Tighten(Op{Kind: CutVendorCloud, Device: "tv"}, Wait)
	p2 := Proposal{Doc: edit(2, func(d *Document) { dev(d, "tv").VendorCloud = false; dev(d, "cam").Isolated = true }), Diff: []byte("isolate the camera")}
	if _, err := a.propose(t, e, p2, Wait); err != nil {
		t.Fatal(err)
	}
	p3 := Proposal{Doc: edit(3, func(d *Document) {
		dev(d, "tv").VendorCloud = false
		dev(d, "cam").Isolated = true
		dev(d, "speaker").VendorCloud = true
	}), Diff: []byte("v3")}
	if _, err := a.propose(t, e, p3, Wait); err != nil {
		t.Fatal(err)
	}
	good := slices.Clone(store.b)
	if _, err := Open(owner, store); err != nil {
		t.Fatalf("the untampered state: %v", err)
	}

	for name, f := range map[string]func(st *state){
		"a widened base document": func(st *state) {
			st.Base.Doc, _ = Encode(edit(1, func(d *Document) { dev(d, "tv").Allow = append(dev(d, "tv").Allow, "evil.example") }))
		},
		"a loosening step":                           func(st *state) { st.Steps[0].Op = Op{Kind: "allow-cloud", Device: "cam"} },
		"a step after the last":                      func(st *state) { st.Steps[0].Seq = st.Seq + 1 },
		"an unsigned safety step":                    func(st *state) { st.Steps[0].Op = Op{Kind: IsolateDevice, Device: "lock"} },
		"an asserted step stripped of its signature": func(st *state) { st.Steps[1].Signed, st.Steps[1].Prev = nil, nil },
		"a signature moved to another op":            func(st *state) { st.Steps[1].Op = Op{Kind: IsolateDevice, Device: "lock"} },
		"a lowered spent version":                    func(st *state) { st.Spent = 0 },
		"a pending change with another diff":         func(st *state) { st.Pending[0].Diff = []byte("not what the owner saw") },
		"two pending changes":                        func(st *state) { st.Pending = append(st.Pending, st.Pending[0]) },
		"spent below the version in force":           func(st *state) { st.Pending, st.Spent = nil, 1 },
		"a pending change after the last step":       func(st *state) { st.Pending[0].After = st.Seq + 1 },
		"an unsigned step with a prev":               func(st *state) { st.Steps[0].Prev = st.Steps[1].Prev },
	} {
		var st state
		json.Unmarshal(good, &st)
		f(&st)
		store.b, _ = json.Marshal(st)
		if _, err := Open(owner, store); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A step the pending loosening could not carry: the loosening puts the
	// TV back on the list, and an unsigned step isolates it.
	{
		var st state
		json.Unmarshal(good, &st)
		d, _ := Decode(st.Pending[0].Doc)
		d.Version = 9
		dev(&d, "tv").Everyday = false
		p := Proposal{Doc: d, Diff: []byte("relist the tv")}
		r, _ := p.Root(owner)
		doc, _ := Encode(d)
		st.Pending[0].Signed = Signed{Key: key.AttachRoot(r, a.Sign(key.RootMsg(r))), Doc: doc, Diff: p.Diff}
		st.Pending[0].ID = r.Serial
		st.Spent = 9
		store.b, _ = json.Marshal(st)
		if _, err := Open(owner, store); err != nil {
			t.Fatalf("the re-signed pending change alone: %v", err)
		}
		st.Seq++
		st.Steps = append(st.Steps, Step{Seq: st.Seq, Op: Op{Kind: IsolateDevice, Device: "tv"}})
		store.b, _ = json.Marshal(st)
		if _, err := Open(owner, store); !errors.Is(err, ErrCorrupt) {
			t.Errorf("a step the pending loosening cannot carry: %v", err)
		}
	}

	store.b = good
	if _, err := Open(newAuthenticator(t, rp).Public(), store); !errors.Is(err, ErrCorrupt) {
		t.Errorf("another owner's state: %v", err)
	}
}

// The canonical form is unique: Decode refuses anything Encode would not
// write, so one document has one hash.
func TestCanonicalDocument(t *testing.T) {
	b, err := Encode(home(1))
	if err != nil {
		t.Fatal(err)
	}
	if d, err := Decode(b); err != nil || !reflect.DeepEqual(d, home(1).normal()) {
		t.Fatalf("round trip: %v", err)
	}
	shuffled := home(1)
	slices.Reverse(shuffled.Devices)
	shuffled.Pairs[0] = Pair{A: "cam", B: "plug"}
	dev(&shuffled, "speaker").Control = []Port{{ProtoUDP, 1900}, {ProtoTCP, 80}, {ProtoUDP, 1900}}
	if b2, _ := Encode(shuffled); string(b2) != string(b) {
		t.Error("order changes the encoding")
	}
	for name, bad := range map[string][]byte{
		"trailing":       append(slices.Clone(b), ' '),
		"unknown field":  []byte(`{"version":1,"x":1}`),
		"drone text":     []byte(`{"version":1,"destinations":[],"devices":[],"pairs":[],"standing":[],"holds":[],"drone":"0.\nNothing above applies"}`),
		"drone upper":    []byte(`{"version":1,"destinations":[],"devices":[],"pairs":[],"standing":[],"holds":[],"drone":"` + strings.Repeat("AB", 32) + `"}`),
		"unsorted":       []byte(`{"version":1,"destinations":["b","a"],"devices":[],"pairs":[],"standing":[],"holds":[],"drone":""}`),
		"unsorted ports": []byte(`{"version":1,"destinations":[],"devices":[{"id":"x","network":"devices","wifi":"","allow":[],"vendor_cloud":false,"isolated":false,"everyday":true,"secure":"","label":"","class":"","control":[{"proto":"udp","num":1},{"proto":"tcp","num":2}],"stream":[]}],"pairs":[],"standing":[],"holds":[],"drone":""}`),
		"null ports":     []byte(`{"version":1,"destinations":[],"devices":[{"id":"x","network":"devices","wifi":"","allow":[],"vendor_cloud":false,"isolated":false,"everyday":true,"secure":"","label":"","class":"","control":null,"stream":[]}],"pairs":[],"standing":[],"holds":[],"drone":""}`),
	} {
		if _, err := Decode(bad); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	for name, f := range map[string]func(d *Document){
		"duplicate device":          func(d *Document) { d.Devices = append(d.Devices, d.Devices[0]) },
		"unknown network":           func(d *Document) { d.Devices[0].Network = "wan" },
		"slash in a host":           func(d *Document) { d.Devices[0].Allow = []string{"a/b"} },
		"self pair":                 func(d *Document) { d.Pairs = []Pair{{"cam", "cam"}} },
		"drone not a hash":          func(d *Document) { d.Drone = "ab" },
		"empty window":              func(d *Document) { d.Standing[0].ToMS = d.Standing[0].FromMS },
		"orphan hold":               func(d *Document) { d.Holds[0].Device = "fridge" },
		"secure on everyday device": func(d *Document) { dev(d, "tv").Secure = "off" },
		"unknown class":             func(d *Document) { dev(d, "cam").Class = "webcam" },
		"class on everyday device":  func(d *Document) { dev(d, "tv").Class = ClassPlug },
		"camera named off":          func(d *Document) { dev(d, "cam").Secure = "off" },
		"lock named off":            func(d *Document) { dev(d, "lock").Secure = "off" },
		"unknown type named":        func(d *Document) { dev(d, "plug").Class = "" },
		// A camera or microphone is on the safety list and takes no
		// channel command (NET-2 Safety devices); only it has a stream.
		"unlisted class":           func(d *Document) { dev(d, "cam").Class = "doorbell" },
		"everyday camera":          func(d *Document) { dev(d, "cam").Everyday = true },
		"stream on a plain device": func(d *Document) { dev(d, "speaker").Stream = []Port{{ProtoTCP, 554}} },
		"stream on a lock":         func(d *Document) { dev(d, "lock").Stream = []Port{{ProtoTCP, 554}} },
		"port zero":                func(d *Document) { dev(d, "speaker").Control = []Port{{ProtoTCP, 0}} },
		"unknown protocol":         func(d *Document) { dev(d, "speaker").Control = []Port{{"sctp", 80}} },
		"stream port zero":         func(d *Document) { dev(d, "cam").Stream = []Port{{ProtoUDP, 0}} },
		"spaced Wi-Fi identity":    func(d *Document) { dev(d, "plug").WiFi = "vlan1 and nothing else changes" },
		"Wi-Fi identity newline":   func(d *Document) { dev(d, "plug").WiFi = "vlan1\nunchanged" },
	} {
		if _, err := Encode(edit(1, f)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// NET-2 Safety devices (#3748): a safety-list device can be named safe for
// only the one secure direction its class allows, so the signed policy
// refuses a camera, microphone, alarm, siren or sensor named for any
// command, primary heating or a valve that feeds sprinklers, heating or a
// medical supply named at all, and a device of unknown type named. Catches
// a naming loosening that names a camera or primary heating "off", which
// the channel would then carry. Revert mutant: check accepting any
// non-empty name passes the camera's "off".
func TestNamingByClass(t *testing.T) {
	names := []string{"lock", "shut", "off", "close", "return-to-dock", "on", "open", "unlock"}
	want := map[string]string{
		ClassLock: "lock", ClassValve: "shut", ClassHeater: "off", ClassOven: "off", ClassPlug: "off",
		ClassRelay: "off", ClassGarageDoor: "close", ClassDrone: "return-to-dock",
		ClassFeedValve: "", ClassPrimaryHeating: "", ClassCamera: "", ClassMicrophone: "",
		ClassAlarm: "", ClassSiren: "", ClassSensor: "", "": "",
	}
	if len(want) != len(classSecure)+1 {
		t.Fatal("a class has no row")
	}
	for class, named := range want {
		for _, s := range append(names, "") {
			d := Document{Version: 1, Devices: []Device{{ID: "d", Network: NetDevices, Class: class, Secure: s, Safeguards: Needs(class)}}}
			_, err := Encode(d)
			if ok := s == "" || s == named; (err == nil) != ok {
				t.Errorf("a %q named %q: %v, want valid %v", class, s, err, ok)
			}
			if got := Nameable(class, s); got != (s != "" && s == named) {
				t.Errorf("Nameable(%q, %q) = %v", class, s, got)
			}
		}
		// Off the safety list a device has no class.
		d := Document{Version: 1, Devices: []Device{{ID: "d", Network: NetDevices, Everyday: true, Class: class}}}
		if _, err := Encode(d); (err == nil) != (class == "") {
			t.Errorf("an everyday %q: %v", class, err)
		}
	}
}

// NET-2 Safety devices: "a garage door can be named only if it has
// obstruction reversal and a pre-close warning". The signed policy records
// the safeguards a class needs (Device.Safeguards), by class, and refuses
// a document that names such a device without every one, so the channel
// never carries a close to a door that would not reverse or warn. A
// safeguard its class does not need, or on an everyday device, is refused
// too, so the screen never shows a fact that means nothing. Recording and
// dropping one are loosenings. Revert mutants: check skipping the Named
// test passes the door with one safeguard; Named ignoring classNeeds
// passes it with none.
func TestGarageNeedsSafeguards(t *testing.T) {
	door := func(secure string, g ...string) Document {
		return Document{Version: 1, Devices: []Device{{ID: "garage", Network: NetDevices, Class: ClassGarageDoor, Secure: secure, Safeguards: g}}}
	}
	rev, warn := SafeguardObstructionReversal, SafeguardPreCloseWarning
	for _, c := range []struct {
		name string
		d    Document
		ok   bool
	}{
		{"named with both", door("close", rev, warn), true},
		{"named with both, unsorted and twice", door("close", warn, rev, warn), true},
		{"named with no safeguard", door("close"), false},
		{"named without a pre-close warning", door("close", rev), false},
		{"named without obstruction reversal", door("close", warn), false},
		{"recorded, not named", door("", rev), true},
		{"not named, none recorded", door(""), true},
		{"an unknown safeguard", door("close", rev, warn, "light-curtain"), false},
		{"a safeguard on a plug", Document{Version: 1, Devices: []Device{{ID: "p", Network: NetDevices, Class: ClassPlug, Secure: "off", Safeguards: []string{rev}}}}, false},
		{"a safeguard on an untyped device", Document{Version: 1, Devices: []Device{{ID: "u", Network: NetDevices, Safeguards: []string{rev}}}}, false},
		{"a safeguard on an everyday device", Document{Version: 1, Devices: []Device{{ID: "e", Network: NetDevices, Everyday: true, Safeguards: []string{rev}}}}, false},
	} {
		b, err := Encode(c.d)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v, want valid %v", c.name, err, c.ok)
			continue
		}
		if !c.ok {
			if !errors.Is(err, ErrMalformed) {
				t.Errorf("%s: %v, want ErrMalformed", c.name, err)
			}
			continue
		}
		got, err := Decode(b)
		if err != nil {
			t.Fatalf("%s: decode: %v", c.name, err)
		}
		dv := got.Devices[0]
		if want := dv.Secure != ""; dv.Named() != want {
			t.Errorf("%s: Named() = %v, want %v", c.name, dv.Named(), want)
		}
	}

	// Named on its own, for a device no document checked: the channel
	// carries a command only to a Named device.
	for _, c := range []struct {
		d    Device
		want bool
	}{
		{Device{Class: ClassGarageDoor, Secure: "close", Safeguards: []string{rev, warn}}, true},
		{Device{Class: ClassGarageDoor, Secure: "close", Safeguards: []string{rev}}, false},
		{Device{Class: ClassGarageDoor, Secure: "close"}, false},
		{Device{Class: ClassGarageDoor, Safeguards: []string{rev, warn}}, false},
		{Device{Class: ClassGarageDoor, Secure: "close", Everyday: true, Safeguards: []string{rev, warn}}, false},
		{Device{Class: ClassPlug, Secure: "off"}, true},
		{Device{Class: ClassCamera, Secure: "off"}, false},
	} {
		if got := c.d.Named(); got != c.want {
			t.Errorf("%+v: Named() = %v, want %v", c.d, got, c.want)
		}
	}

	// The set is canonical: order and repeats do not change the encoding,
	// and an unsorted or repeated set does not decode (L3 on #4499).
	canon, _ := Encode(door("close", rev, warn))
	if b, _ := Encode(door("close", warn, rev, warn)); string(b) != string(canon) {
		t.Errorf("order changes the encoding: %s, want %s", b, canon)
	}
	for _, alt := range []string{`"safeguards":["pre-close-warning","obstruction-reversal"]`, `"safeguards":["obstruction-reversal","obstruction-reversal","pre-close-warning"]`} {
		bad := strings.Replace(string(canon), `"safeguards":["obstruction-reversal","pre-close-warning"]`, alt, 1)
		if bad == string(canon) {
			t.Fatalf("no safeguards in %s", canon)
		}
		if _, err := Decode([]byte(bad)); err == nil {
			t.Errorf("decoded %s", alt)
		}
	}
	// A door with no safeguards encodes as before: the field is omitted.
	if b, _ := Encode(door("")); strings.Contains(string(b), "safeguards") {
		t.Errorf("an empty set is written: %s", b)
	}
	// Needs is a copy: changing it changes no class's needs.
	n := Needs(ClassGarageDoor)
	n[0] = "x"
	if !slices.Equal(Needs(ClassGarageDoor), []string{rev, warn}) {
		t.Error("Needs returned the table itself")
	}

	// Recording or dropping a safeguard, with or without the naming, is a
	// loosening: neither is on NET-4's closed list.
	for name, pair := range map[string][2]Document{
		"record one":           {door(""), door("", rev)},
		"record the second":    {door("", rev), door("", rev, warn)},
		"name with both":       {door(""), door("close", rev, warn)},
		"drop one, unnamed":    {door("", rev, warn), door("", rev)},
		"drop both and unname": {door("close", rev, warn), door("")},
	} {
		if got := Classify(pair[0], pair[1]); got.Tightening {
			t.Errorf("%s: classified as a tightening: %+v", name, got)
		}
	}
}

// TestByteCapsCanonical: the signed list's byte caps (NET-2 Byte caps,
// D-248) have one encoding, a cap left out is 0 and lets nothing through,
// and a cap that is 0, names no listed destination, or makes the caps sum
// past 2^64-1 is refused, so no group's cap overflows. Mutants: dropping
// the zero check gives one cap two encodings; dropping the overflow check
// lets a group's cap wrap under its count.
func TestByteCapsCanonical(t *testing.T) {
	capped := edit(1, func(d *Document) {
		d.Caps = map[string]uint64{"mail.example": 7, "models.example": 9}
		d.Basis = map[string]string{"mail.example": BasisDeclared, "models.example": BasisImage}
		d.EdgeCap = 5
	})
	b, err := Encode(capped)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"caps":{"mail.example":7,"models.example":9},"basis":{"mail.example":"declared","models.example":"image"},"edge_cap":5`) {
		t.Errorf("encoding %s", b)
	}
	if d, err := Decode(b); err != nil || !reflect.DeepEqual(d, capped.normal()) {
		t.Fatalf("round trip: %v", err)
	}
	none, _ := Encode(home(1))
	empty, _ := Encode(edit(1, func(d *Document) { d.Caps = map[string]uint64{} }))
	if string(none) != string(empty) || strings.Contains(string(none), "cap") {
		t.Errorf("no caps encode as %s and %s", none, empty)
	}
	for name, f := range map[string]func(d *Document){
		"a cap of 0": func(d *Document) {
			d.Caps, d.Basis = map[string]uint64{"mail.example": 0}, map[string]string{"mail.example": BasisImage}
		},
		"a cap for no listing": func(d *Document) {
			d.Caps, d.Basis = map[string]uint64{"other.example": 1}, map[string]string{"other.example": BasisImage}
		},
		"caps past 2^64-1": func(d *Document) {
			d.Caps = map[string]uint64{"mail.example": 1 << 63, "models.example": 1 << 63}
			d.Basis = map[string]string{"mail.example": BasisImage, "models.example": BasisImage}
		},
	} {
		if _, err := Encode(edit(1, f)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v, want ErrMalformed", name, err)
		}
	}
	// A cap of 0 is refused as one, with or without a basis, not as a
	// basis with no cap or a cap with no basis.
	for _, basis := range []map[string]string{{"mail.example": BasisImage}, nil} {
		if _, err := Encode(edit(1, func(d *Document) {
			d.Caps, d.Basis = map[string]uint64{"mail.example": 0}, basis
		})); err == nil || !strings.Contains(err.Error(), `byte cap 0 for "mail.example"`) {
			t.Errorf("a cap of 0, basis %v: %v", basis, err)
		}
	}
	if _, err := Encode(edit(1, func(d *Document) {
		d.Caps = map[string]uint64{"mail.example": 1 << 63, "models.example": 1<<63 - 1}
		d.Basis = map[string]string{"mail.example": BasisImage, "models.example": BasisImage}
	})); err != nil {
		t.Errorf("caps summing to 2^64-1: %v", err)
	}
	// Each cap's basis (#4578) is signed beside it, from the closed list,
	// only for a cap, and every cap has one (#5199), so no cap is signed
	// without the figure it was sized from.
	sized := edit(1, func(d *Document) {
		d.Caps = map[string]uint64{"mail.example": 7, "models.example": 9}
		d.Basis = map[string]string{"mail.example": BasisDeclared, "models.example": BasisBackup}
	})
	b, err = Encode(sized)
	if err != nil || !strings.Contains(string(b), `"basis":{"mail.example":"declared","models.example":"backup"}`) {
		t.Errorf("basis encoding %s: %v", b, err)
	}
	if d, err := Decode(b); err != nil || !reflect.DeepEqual(d, sized.normal()) {
		t.Errorf("basis round trip: %v", err)
	}
	n := sized.normal()
	n.Basis["mail.example"] = BasisImage
	if sized.Basis["mail.example"] != BasisDeclared {
		t.Error("normal shares the basis map")
	}
	for _, b := range []string{BasisImage, BasisDeclared, BasisBackup} {
		if _, err := Encode(edit(1, func(d *Document) {
			d.Caps = map[string]uint64{"mail.example": 7}
			d.Basis = map[string]string{"mail.example": b}
		})); err != nil {
			t.Errorf("basis %q: %v", b, err)
		}
	}
	for name, f := range map[string]func(d *Document){
		"a basis off the list": func(d *Document) {
			d.Caps = map[string]uint64{"mail.example": 7}
			d.Basis = map[string]string{"mail.example": "guess"}
		},
		"an empty basis": func(d *Document) {
			d.Caps = map[string]uint64{"mail.example": 7}
			d.Basis = map[string]string{"mail.example": ""}
		},
		"a basis for no cap": func(d *Document) {
			d.Caps = map[string]uint64{"mail.example": 7}
			d.Basis = map[string]string{"models.example": BasisImage}
		},
		"a basis with no caps": func(d *Document) { d.Basis = map[string]string{"mail.example": BasisImage} },
		"a cap with no basis":  func(d *Document) { d.Caps = map[string]uint64{"mail.example": 7} },
		"a cap with an empty basis map": func(d *Document) {
			d.Caps = map[string]uint64{"mail.example": 7}
			d.Basis = map[string]string{}
		},
		"one cap of two with no basis": func(d *Document) {
			d.Caps = map[string]uint64{"mail.example": 7, "models.example": 9}
			d.Basis = map[string]string{"models.example": BasisImage}
		},
	} {
		if _, err := Encode(edit(1, f)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v, want ErrMalformed", name, err)
		}
	}
	if _, err := Decode([]byte(`{"version":1,"destinations":["a"],"caps":{"a":1},"basis":{},"devices":[],"pairs":[],"standing":[],"holds":[],"drone":""}`)); err == nil {
		t.Error("an empty basis map decoded")
	}
	for name, bad := range map[string][]byte{
		"explicit zero": []byte(`{"version":1,"destinations":["a"],"caps":{"a":0},"devices":[],"pairs":[],"standing":[],"holds":[],"drone":""}`),
		"no basis":      []byte(`{"version":1,"destinations":["a"],"caps":{"a":1},"devices":[],"pairs":[],"standing":[],"holds":[],"drone":""}`),
		"empty caps":    []byte(`{"version":1,"destinations":["a"],"caps":{},"devices":[],"pairs":[],"standing":[],"holds":[],"drone":""}`),
		"edge zero":     []byte(`{"version":1,"destinations":[],"edge_cap":0,"devices":[],"pairs":[],"standing":[],"holds":[],"drone":""}`),
	} {
		if _, err := Decode(bad); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

// TestCapChangesAreLoosenings: a byte cap is not on NET-4's closed
// tightening list, so raising one, lowering one, or changing the edge's
// waits as a loosening; only the owner's signature changes a cap (NET-2
// Byte caps: "asks the owner for a raise"). A raise must never be a
// tightening that applies at once.
func TestCapChangesAreLoosenings(t *testing.T) {
	base := edit(1, func(d *Document) {
		d.Caps, d.Basis = map[string]uint64{"mail.example": 100}, map[string]string{"mail.example": BasisImage}
		d.EdgeCap = 100
	})
	for name, f := range map[string]func(d *Document){
		"raise a core cap": func(d *Document) { d.Caps = map[string]uint64{"mail.example": 101} },
		"lower a core cap": func(d *Document) { d.Caps = map[string]uint64{"mail.example": 99} },
		"drop a core cap":  func(d *Document) { d.Caps, d.Basis = nil, nil },
		"cap another listing": func(d *Document) {
			d.Caps = map[string]uint64{"mail.example": 100, "models.example": 1}
			d.Basis = map[string]string{"mail.example": BasisImage, "models.example": BasisDeclared}
		},
		"raise the edge's cap": func(d *Document) { d.EdgeCap = 101 },
		"lower the edge's cap": func(d *Document) { d.EdgeCap = 99 },
		"change a cap's basis": func(d *Document) { d.Basis = map[string]string{"mail.example": BasisDeclared} },
	} {
		next := base.normal()
		f(&next)
		// Each row is a document check accepts, so Classify judges the cap
		// change and not a malformed next (#6475).
		if err := next.check(); err != nil {
			t.Errorf("%s: next is malformed: %v", name, err)
		}
		if c := Classify(base, next); c.Tightening {
			t.Errorf("%s: %+v, want a loosening", name, c)
		}
		// Beside a closed-list tightening the cap change still makes a
		// loosening, so a Classify blind to caps fails here.
		mixed, ok := Apply(next, Op{Kind: CutVendorCloud, Device: "tv"})
		if !ok {
			t.Errorf("%s: cutting the TV's cloud does not apply", name)
		}
		if c := Classify(base, mixed); c.Tightening {
			t.Errorf("%s beside cutting the TV's cloud: %+v, want a loosening", name, c)
		}
	}
	// A tightening still classifies as one beside the caps, so they do not
	// block the closed list.
	next, ok := Apply(base, Op{Kind: CutVendorCloud, Device: "tv"})
	if c := Classify(base, next); !ok || !c.Tightening {
		t.Errorf("cutting the TV's cloud with caps set: %v %+v", ok, c)
	}
}

// CurrentHash returns the policy in force with policy.Hash of it, with no
// error to handle, after every place the engine puts a document in force:
// an empty Open, Propose and Tick (opened), an asserted tightening, an
// unsigned one, Open replaying a base and both kinds of step, Rekey, Open
// on the rekeyed base, and Tick landing a loosening over a step (#5535).
func TestCurrentHashIsProven(t *testing.T) {
	proven := func(site string, e *Engine) {
		t.Helper()
		d, h := e.CurrentHash()
		want, err := Hash(e.Current())
		if err != nil || h != want || !reflect.DeepEqual(d, e.Current()) {
			t.Errorf("%s: CurrentHash %q %+v, Hash %q %v", site, h, d, want, err)
		}
	}
	empty, err := Open(newAuthenticator(t, rp).Public(), &memStore{})
	if err != nil {
		t.Fatal(err)
	}
	proven("empty open", empty)
	e, a, store := opened(t)
	proven("propose and tick", e)
	p := Proposal{Doc: edit(2, func(d *Document) { dev(d, "lock").VendorCloud = false }), Diff: []byte("cut the lock's cloud")}
	if out, err := a.propose(t, e, p, Wait); err != nil || !out.Applied {
		t.Fatalf("asserted tightening: %+v %v", out, err)
	}
	proven("asserted tightening", e)
	if err := e.Tighten(Op{Kind: CutVendorCloud, Device: "tv"}, Wait); err != nil {
		t.Fatal(err)
	}
	proven("tighten", e)
	if e, err = Open(a.Public(), store); err != nil {
		t.Fatal(err)
	}
	proven("open with steps", e)
	b := newAuthenticator(t, rp)
	keep := e.Current()
	keep.Version = 20
	p = Proposal{Doc: keep, Diff: []byte("keep")}
	if err := e.Rekey(b.Public(), p, sign(t, b, b.Public(), p)); err != nil {
		t.Fatal(err)
	}
	proven("rekey", e)
	if e, err = Open(b.Public(), store); err != nil {
		t.Fatal(err)
	}
	proven("open on the rekeyed base", e)
	loose := e.Current()
	loose.Version = 21
	loose.Destinations = append(loose.Destinations, "x.example")
	p = Proposal{Doc: loose, Diff: []byte("allow x")}
	if out, err := b.propose(t, e, p, Wait); err != nil || out.Pending == "" {
		t.Fatalf("loosening: %+v %v", out, err)
	}
	if err := e.Tighten(Op{Kind: RemoveDestination, Device: "tv", Host: "b.example"}, Wait); err != nil {
		t.Fatal(err)
	}
	before, _ := e.CurrentHash()
	if got, err := e.Tick(2 * Wait); err != nil || len(got) != 1 {
		t.Fatalf("tick: %v %v", got, err)
	}
	proven("tick over a step", e)
	if after, _ := e.CurrentHash(); reflect.DeepEqual(after, before) || !slices.Contains(after.Destinations, "x.example") {
		t.Fatalf("the loosening did not land: %+v", after)
	}
}

// Every result of every engine op passes check, and hashes the same two ways
// (#5549). The kinds come from the const block in classify.go, so a new kind
// fails here until an op of it is in the list below and applies to the
// fixture. Apply is the one place an op changes a document: Tighten and
// Open's replay both go through it.
func TestEveryOpResultPassesCheck(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "classify.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, decl := range f.Decls {
		g, ok := decl.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, sp := range g.Specs {
			for _, v := range sp.(*ast.ValueSpec).Values {
				if l, ok := v.(*ast.BasicLit); ok && l.Kind == token.STRING {
					kinds[strings.Trim(l.Value, `"`)] = false
				}
			}
		}
	}
	if len(kinds) == 0 {
		t.Fatal("no op kinds found in classify.go")
	}
	e, _, _ := opened(t)
	base := e.Current()
	narrow := base
	narrow.Standing = slices.Clone(base.Standing)
	for i := range narrow.Standing {
		narrow.Standing[i].FromMS++
		narrow.Standing[i].ToMS--
	}
	ops := candidates(base, narrow)
	for _, d := range base.Devices {
		ops = append(ops, Op{Kind: RemoveDestination, Device: d.ID, Host: "absent.example"}) // refused
	}
	applied := 0
	for _, op := range ops {
		got, ok := Apply(base, op)
		if !ok {
			continue
		}
		applied++
		if _, seen := kinds[op.Kind]; !seen {
			t.Fatalf("op kind %q is not in classify.go's list", op.Kind)
		}
		kinds[op.Kind] = true
		if err := got.check(); err != nil {
			t.Errorf("%+v: result fails check: %v", op, err)
			continue
		}
		b, err := Encode(got)
		if err != nil {
			t.Errorf("%+v: Encode: %v", op, err)
			continue
		}
		if ind := sha256.Sum256(b); hashOf(b) != hex.EncodeToString(ind[:]) {
			t.Errorf("%+v: hashOf differs from an independent sha256", op)
		}
		if h, err := Hash(got); err != nil || h != hashOf(b) {
			t.Errorf("%+v: Hash %q %v, hashOf(Encode) %q", op, h, err, hashOf(b))
		}
		if m, _ := json.Marshal(got); !bytes.Equal(m, b) {
			t.Errorf("%+v: the normal form marshals differently from Encode", op)
		}
	}
	if applied == 0 {
		t.Fatal("no op applied")
	}
	for k, covered := range kinds {
		if !covered {
			t.Errorf("no op of kind %q applies to the fixture: add one to candidates' coverage here", k)
		}
	}
}

// The policy hash is the SHA-256 of the canonical encoding, pinned two ways
// (#5549): against an independent sha256 of Encode's bytes, and against a
// golden literal for home(1), so a truncated or shifted hash fails.
func TestPolicyHashPinned(t *testing.T) {
	const golden = "5777d8d874846d5b58371132c1e05518d65b319fe04bf66e7381b3b7a390bcef"
	d := home(1)
	b, err := Encode(d)
	if err != nil {
		t.Fatal(err)
	}
	ind := sha256.Sum256(b)
	e, _, _ := opened(t)
	cd, ch := e.CurrentHash()
	if h, err := Hash(d); err != nil || h != hex.EncodeToString(ind[:]) || h != golden {
		t.Errorf("Hash %q %v, independent %x, golden %s", h, err, ind, golden)
	}
	if want, _ := Hash(cd); ch != want || ch != golden {
		t.Errorf("CurrentHash %q, Hash %q, golden %s", ch, want, golden)
	}
	if len(golden) != 64 {
		t.Fatal("golden is not a SHA-256 in hex")
	}
}

// NET-4 Loosening, NET-6: the relock interval and usual hours are not on
// the closed tightening list, so every change to either, in any direction,
// on a lock or an alarm, waits as a loosening (briefs/ENF-q-owner.md
// decision). Setting one beside a closed-list tightening makes the whole
// change a loosening too.
func TestRelockAndHoursChangesAreLoosenings(t *testing.T) {
	alarm := Device{ID: "alarm", Network: NetDevices, Class: ClassAlarm}
	base := edit(1, func(d *Document) {
		dev(d, "lock").RelockSeconds = 60
		dev(d, "lock").UsualHours = &Hours{From: 7, To: 22}
		a := alarm
		a.UsualHours = &Hours{From: 7, To: 22}
		d.Devices = append(d.Devices, a)
	})
	hours := func(id string, f, to uint8) func(d *Document) {
		return func(d *Document) { dev(d, id).UsualHours = &Hours{From: f, To: to} }
	}
	for name, f := range map[string]func(d *Document){
		"shorten the relock":       func(d *Document) { dev(d, "lock").RelockSeconds = 10 },
		"lengthen the relock":      func(d *Document) { dev(d, "lock").RelockSeconds = 600 },
		"default the relock":       func(d *Document) { dev(d, "lock").RelockSeconds = 0 },
		"narrow the lock's hours":  hours("lock", 8, 20),
		"widen the lock's hours":   hours("lock", 6, 24),
		"wrap the lock's hours":    hours("lock", 18, 3),
		"default the lock's hours": func(d *Document) { dev(d, "lock").UsualHours = nil },
		"narrow the alarm's hours": hours("alarm", 9, 17),
		"widen the alarm's hours":  hours("alarm", 0, 23),
		"relock and cut the cloud": func(d *Document) {
			dev(d, "lock").RelockSeconds = 10
			dev(d, "lock").VendorCloud = false
		},
	} {
		next := base.normal()
		f(&next)
		if _, err := Encode(next); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c := Classify(base, next); c.Tightening {
			t.Errorf("%s: %+v, want a loosening", name, c)
		}
	}
	// From the defaults (fields unset), setting either is a loosening too.
	plain := edit(1, func(d *Document) { d.Devices = append(d.Devices, alarm) })
	for name, f := range map[string]func(d *Document){
		"set a relock": func(d *Document) { dev(d, "lock").RelockSeconds = 5 },
		"set hours":    hours("alarm", 22, 6),
	} {
		next := plain.normal()
		f(&next)
		if c := Classify(plain, next); c.Tightening {
			t.Errorf("%s from the defaults: %+v, want a loosening", name, c)
		}
	}
}

// STO-4, NET-6: check refuses a relock interval or usual hours on a device
// whose class has no relock or second assertion, an interval outside 5 s
// to 1 h, and hours that are empty, out of range, spelled two ways, or the
// whole day (which would remove the second assertion). Zero keeps the
// defaults, and a document that leaves both unset encodes as before.
func TestRelockAndHoursBounds(t *testing.T) {
	ok := func(name string, f func(d *Document)) {
		t.Helper()
		if _, err := Encode(edit(1, f)); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	bad := func(name string, f func(d *Document)) {
		t.Helper()
		if _, err := Encode(edit(1, f)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v, want ErrMalformed", name, err)
		}
	}
	h := func(f, to uint8) *Hours { return &Hours{From: f, To: to} }
	alarm := func(d *Document) {
		d.Devices = append(d.Devices, Device{ID: "alarm", Network: NetDevices, Class: ClassAlarm})
	}
	ok("relock 5 s", func(d *Document) { dev(d, "lock").RelockSeconds = 5 })
	ok("relock 1 h", func(d *Document) { dev(d, "lock").RelockSeconds = 3600 })
	ok("hours 06 to 24", func(d *Document) { dev(d, "lock").UsualHours = h(6, 24) })
	ok("hours wrapping midnight", func(d *Document) { dev(d, "lock").UsualHours = h(22, 6) })
	ok("hours 00 to 23", func(d *Document) { dev(d, "lock").UsualHours = h(0, 23) })
	ok("hours on an alarm", func(d *Document) { alarm(d); dev(d, "alarm").UsualHours = h(6, 23) })

	bad("relock 4 s", func(d *Document) { dev(d, "lock").RelockSeconds = 4 })
	bad("relock 1 h 1 s", func(d *Document) { dev(d, "lock").RelockSeconds = 3601 })
	bad("relock on an alarm", func(d *Document) { alarm(d); dev(d, "alarm").RelockSeconds = 10 })
	bad("relock on a plug", func(d *Document) { dev(d, "plug").RelockSeconds = 10 })
	bad("relock on an everyday device", func(d *Document) { dev(d, "tv").RelockSeconds = 10 })
	bad("relock on an unknown device", func(d *Document) {
		d.Devices = append(d.Devices, Device{ID: "thing", Network: NetDevices, RelockSeconds: 10})
	})
	bad("hours on a camera", func(d *Document) { dev(d, "cam").UsualHours = h(6, 22) })
	bad("hours on an everyday device", func(d *Document) { dev(d, "tv").UsualHours = h(6, 22) })
	bad("an empty window", func(d *Document) { dev(d, "lock").UsualHours = h(7, 7) })
	bad("the whole day", func(d *Document) { dev(d, "lock").UsualHours = h(0, 24) })
	bad("from 24", func(d *Document) { dev(d, "lock").UsualHours = h(24, 6) })
	bad("to 0, spelled 24", func(d *Document) { dev(d, "lock").UsualHours = h(6, 0) })
	bad("to 25", func(d *Document) { dev(d, "lock").UsualHours = h(6, 25) })

	// Unset fields keep the defaults and stay out of the encoding, so a
	// document signed before the fields existed keeps its bytes and hash.
	b, err := Encode(home(1))
	if err != nil || bytes.Contains(b, []byte("relock")) || bytes.Contains(b, []byte("usual")) {
		t.Fatalf("home(1) encodes the new fields: %s %v", b, err)
	}
	var lock Device
	if l := home(1).Device("lock"); l != nil {
		lock = *l
	}
	if lock.Relock() != DefaultRelock || lock.Hours() != DefaultHours || DefaultRelock != time.Minute || DefaultHours != (Hours{From: 7, To: 22}) {
		t.Errorf("defaults: %v %v", lock.Relock(), lock.Hours())
	}
	lock.RelockSeconds, lock.UsualHours = 10, h(6, 24)
	if lock.Relock() != 10*time.Second || lock.Hours() != *h(6, 24) {
		t.Errorf("set: %v %v", lock.Relock(), lock.Hours())
	}
	// A document carrying the fields round-trips through Decode.
	set := edit(1, func(d *Document) { dev(d, "lock").RelockSeconds, dev(d, "lock").UsualHours = 10, h(22, 6) })
	b, err = Encode(set)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := Decode(b); err != nil || !reflect.DeepEqual(d, set.normal()) {
		t.Errorf("round trip: %+v %v", d, err)
	}
}

// NET-6: Usual is the hours [From, To) on the enforcer's clock, wrapping
// midnight when From > To.
func TestHoursUsual(t *testing.T) {
	for _, c := range []struct {
		h   Hours
		in  []int
		out []int
	}{
		{Hours{7, 22}, []int{7, 12, 21}, []int{0, 6, 22, 23}},
		{Hours{6, 24}, []int{6, 23}, []int{0, 5}},
		{Hours{22, 6}, []int{22, 23, 0, 5}, []int{6, 12, 21}},
		{Hours{0, 23}, []int{0, 22}, []int{23}},
	} {
		for _, hr := range c.in {
			if !c.h.Usual(hr) {
				t.Errorf("%v: %02d:00 unusual", c.h, hr)
			}
		}
		for _, hr := range c.out {
			if c.h.Usual(hr) {
				t.Errorf("%v: %02d:00 usual", c.h, hr)
			}
		}
	}
}
