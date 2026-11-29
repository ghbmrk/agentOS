package page

// REQ: NET-4, NET-6, HW-10

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/enforcer/alert"
	"github.com/ghbmrk/agentos/broker/enforcer/enrol"
)

// caseCode is a synthetic canary, never a real code.
const caseCode = "CANARY-CASE-CODE-AAAA-BBBB"

// fakeNetwork counts the hand-overs (n); Prepare pushes nothing.
type fakeNetwork struct{ n int }

func (f *fakeNetwork) Replaced() bool { return f.n > 0 }

func (f *fakeNetwork) Prepare() (enrol.Card, error) {
	// A synthetic canary password, never a real one.
	return enrol.Card{SSID: "Home", Shown: "CANA RYOW NER0", QR: "WIFI:T:WPA;S:Home;P:CANARYOWNER0;;"}, nil
}

func (f *fakeNetwork) Replace() (enrol.Card, error) {
	f.n++
	return f.Prepare()
}

type nopAlerts struct{}

func (n *nopAlerts) Raise(alert.Kind, string) (alert.Record, error) { return alert.Record{}, nil }

// enrolRig is a page in factory state over a real enrolment book and
// policy engine.
type enrolRig struct {
	*rig
	book *enrol.Book
	bs   *bookStore
	cert Cert
}

// bookStore is the book's store; with fail set, every save fails.
type bookStore struct {
	memStore
	fail bool
}

func (b *bookStore) Save(raw []byte) error {
	if b.fail {
		return errors.New("store failed")
	}
	return b.memStore.Save(raw)
}

func newEnrolRig(t *testing.T) *enrolRig {
	t.Helper()
	bs := &bookStore{}
	if err := enrol.Provision(bs, caseCode, nil); err != nil {
		t.Fatal(err)
	}
	g := &enrolRig{rig: &rig{t: t, now: time.UnixMilli(1_800_000_000_000), remote: ownerAddr, ch: &fakeChannel{}}, bs: bs}
	b, err := enrol.Open(enrol.Config{Name: rp, Store: bs, Network: &fakeNetwork{}, Alerts: &nopAlerts{}, Now: func() time.Time { return g.now }})
	if err != nil {
		t.Fatal(err)
	}
	if g.e, err = b.OpenPolicy(&memStore{}); err != nil {
		t.Fatal(err)
	}
	g.book = b
	if g.cert, err = NewCert(rp, g.now); err != nil {
		t.Fatal(err)
	}
	g.build()
	return g
}

// build is the daemon building the page for the passkey in force.
func (g *enrolRig) build() {
	g.t.Helper()
	s, err := New(Config{
		Name: rp, Owner: g.book.Owner(), Enrol: g.book, CA: g.cert.Root,
		Addrs:  []netip.AddrPort{netip.AddrPortFrom(ownerAddr, 443)},
		Allow:  []netip.Prefix{netip.PrefixFrom(ownerAddr, 32)},
		Policy: g.e, Channel: g.ch, Cert: g.cert.Leaf, Zone: zone,
		Now: func() time.Time { return g.now },
	})
	if err != nil {
		g.t.Fatal(err)
	}
	g.s = s
}

// enrolAs is the enrolment screen's script for passkey a with code: when
// the answer is the join step, the hand-over, then the same tap again.
func (g *enrolRig) enrolAs(a *authenticator, code string) (int, map[string]any) {
	g.t.Helper()
	code0, out, as := g.finishAs(a, code)
	if out["join"] != true {
		return code0, out
	}
	if w := g.do(http.MethodPost, "/enrol/handover", map[string]any{"id": out["id"]}); w.Code != http.StatusOK {
		g.t.Fatalf("hand-over: %d %s", w.Code, w.Body)
	}
	w := g.do(http.MethodPost, "/enrol/finish", as)
	out = map[string]any{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// finishAs is the screen's first two posts for passkey a with code, and
// the tap it sent.
func (g *enrolRig) finishAs(a *authenticator, code string) (int, map[string]any, assertion) {
	g.t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&a.priv.PublicKey)
	if err != nil {
		g.t.Fatal(err)
	}
	w := g.do(http.MethodPost, "/enrol/begin", map[string]string{"code": code, "public_key": base64.RawURLEncoding.EncodeToString(der)})
	var b map[string]string
	json.Unmarshal(w.Body.Bytes(), &b)
	if w.Code != http.StatusOK {
		return w.Code, map[string]any{"error": b["error"]}, assertion{}
	}
	as := a.get(b["challenge"])
	as.ID = b["id"]
	w = g.do(http.MethodPost, "/enrol/finish", as)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, as
}

// tapAct is the home page's act button for action, tapped by a.
func (g *enrolRig) tapAct(a *authenticator, action string) (int, map[string]any) {
	g.t.Helper()
	w := g.do(http.MethodPost, "/challenge", map[string]string{"action": action, "target": ""})
	if w.Code != http.StatusOK {
		return w.Code, nil
	}
	var c map[string]string
	json.Unmarshal(w.Body.Bytes(), &c)
	as := a.get(c["challenge"])
	as.ID = c["id"]
	body := map[string]any{"id": as.ID, "action": action, "authenticator_data": as.AuthenticatorData, "client_data_json": as.ClientDataJSON, "signature": as.Signature}
	w = g.do(http.MethodPost, "/act", body)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// TestEnrolmentScreens: in factory state only the enrolment screens
// answer; the case code and a new passkey's tap enrol it and show the
// recovery code and the Owner network once; a recovery shows on the home
// page with a cancel, and once it applies the old passkey's page takes no
// tap; the new passkey keeps the policy; a reset leaves only enrolment.
func TestEnrolmentScreens(t *testing.T) {
	g := newEnrolRig(t)
	if w := g.do(http.MethodGet, "/", nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/enrol" {
		t.Errorf("home in factory state: %d", w.Code)
	}
	for _, p := range []string{"/p?d=e30", "/a"} {
		if w := g.do(http.MethodGet, p, nil); w.Code != http.StatusForbidden {
			t.Errorf("%s in factory state: %d", p, w.Code)
		}
	}
	w := g.do(http.MethodGet, "/enrol", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Code printed inside the enforcer's case") ||
		w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("enrolment screen: %d\n%s", w.Code, w.Body)
	}
	if w := g.do(http.MethodGet, "/enrol/enforcer.crt", nil); w.Code != http.StatusOK || w.Body.Len() == 0 {
		t.Errorf("certificate: %d", w.Code)
	}
	// From another segment, nothing answers.
	g.remote = others["household"]
	func() {
		defer func() { recover() }()
		g.do(http.MethodGet, "/enrol", nil)
		t.Error("the enrolment screen answered the Household network")
	}()
	g.remote = ownerAddr

	a := newAuthenticator(t)
	if code, out := g.enrolAs(a, "WRONG"); code != http.StatusForbidden {
		t.Errorf("wrong code: %d %v", code, out)
	}
	// A cross-origin post is refused before the book sees it, also from
	// a browser that sends no Sec-Fetch-Site: the enrolment routes check
	// the Origin themselves (CH-9).
	der, _ := x509.MarshalPKIXPublicKey(&a.priv.PublicKey)
	for _, path := range []string{"/enrol/begin", "/enrol/finish", "/enrol/handover", "/enrol/reset"} {
		if w := g.do(http.MethodPost, path, map[string]string{"code": caseCode, "public_key": base64.RawURLEncoding.EncodeToString(der)},
			"Origin", "https://evil.example", "Sec-Fetch-Site", ""); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "cross-origin") {
			t.Errorf("cross-origin %s: %d %s", path, w.Code, w.Body)
		}
	}
	code, out := g.enrolAs(a, caseCode)
	if code != http.StatusOK {
		t.Fatalf("enrol: %d %v", code, out)
	}
	net, _ := out["network"].(map[string]any)
	if rec, _ := out["recovery"].(string); len(strings.ReplaceAll(rec, " ", "")) != enrol.CodeLen || net["ssid"] != "Home" || net["qr"] == nil {
		t.Fatalf("enrolment result %v", out)
	}
	recovery := strings.ReplaceAll(out["recovery"].(string), " ", "")
	// The page built before enrolment still takes no tap; the daemon
	// builds it again for the passkey in force.
	if w := g.do(http.MethodGet, "/", nil); w.Code != http.StatusSeeOther {
		t.Errorf("stale page: %d", w.Code)
	}
	g.build()
	if w := g.do(http.MethodGet, "/", nil); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "Keep my rules") {
		t.Fatalf("home after enrolment: %d\n%s", w.Code, w.Body)
	}

	// a puts a policy in force.
	_, id, ch := g.open(home(0), "add the tv")
	if w := g.approve(id, a.get(ch)); w.Code != http.StatusOK {
		t.Fatalf("owner's approval: %d %s", w.Code, w.Body)
	}
	g.now = g.now.Add(enrol.Wait)
	if _, err := g.e.Tick(g.now.UnixMilli()); err != nil || g.e.Current().Device("tv") == nil {
		t.Fatalf("policy not in force: %v", err)
	}

	// A recovery shows on the home page and a's tap cancels it.
	b := newAuthenticator(t)
	if code, out := g.enrolAs(b, recovery); code != http.StatusOK || out["due"] == nil || out["network"] != nil {
		t.Fatalf("recovery: %d %v", code, out)
	}
	if w := g.do(http.MethodGet, "/", nil); !strings.Contains(w.Body.String(), "Cancel the recovery") || !strings.Contains(w.Body.String(), "PST") {
		t.Errorf("home does not show the recovery:\n%s", w.Body)
	}
	if code, _ := g.tapAct(b, ActCancelRecovery); code != http.StatusForbidden {
		t.Errorf("the waiting passkey cancelled: %d", code)
	}
	code, out = g.tapAct(a, ActCancelRecovery)
	fresh, _ := out["recovery"].(string)
	if code != http.StatusOK || len(strings.ReplaceAll(fresh, " ", "")) != enrol.CodeLen {
		t.Fatalf("cancel: %d %v", code, out)
	}
	if _, ok := g.book.Recovery(); ok {
		t.Fatal("recovery still waiting after cancel")
	}
	// The code that started it is spent; the owner was shown its successor.
	if code, _ := g.enrolAs(b, recovery); code != http.StatusForbidden {
		t.Errorf("spent recovery code: %d", code)
	}
	recovery = strings.ReplaceAll(fresh, " ", "")

	// Uncancelled, it applies after the wait; a's page takes no tap.
	if code, _ := g.enrolAs(b, recovery); code != http.StatusOK {
		t.Fatal(code)
	}
	g.now = g.now.Add(enrol.Wait)
	if done, err := g.book.Tick(); !done || err != nil {
		t.Fatalf("tick: %v %v", done, err)
	}
	if code, _ := g.tapAct(a, ActKeep); code != http.StatusForbidden {
		t.Errorf("old passkey's page after recovery: %d", code)
	}
	g.build()
	if w := g.do(http.MethodGet, "/", nil); !strings.Contains(w.Body.String(), "Keep my rules") {
		t.Errorf("home does not ask to keep the rules:\n%s", w.Body)
	}
	if code, _ := g.tapAct(a, ActKeep); code != http.StatusForbidden {
		t.Errorf("old passkey kept: %d", code)
	}
	if code, _ := g.tapAct(b, ActKeep); code != http.StatusOK || !g.book.Kept() {
		t.Fatalf("keep: %d", code)
	}
	// The policy is b's: b approves a change.
	next := home(0)
	next.Devices[0].Allow = append(next.Devices[0].Allow, "tv2.example")
	_, id, ch = g.open(next, "widen the tv")
	if w := g.approve(id, b.get(ch)); w.Code != http.StatusOK {
		t.Errorf("new owner's approval: %d %s", w.Code, w.Body)
	}

	// A factory reset by the case code leaves only enrolment.
	if w := g.do(http.MethodPost, "/enrol/reset", map[string]string{"code": recovery}); w.Code == http.StatusOK {
		t.Error("reset by a wrong code")
	}
	if w := g.do(http.MethodPost, "/enrol/reset", map[string]string{"code": caseCode}); w.Code != http.StatusOK {
		t.Fatalf("reset: %d %s", w.Code, w.Body)
	}
	if code, _ := g.tapAct(b, ActResume); code != http.StatusForbidden {
		t.Errorf("tap after reset: %d", code)
	}
	if w := g.do(http.MethodGet, "/enrol", nil); !strings.Contains(w.Body.String(), "factory reset") {
		t.Errorf("enrolment screen after reset:\n%s", w.Body)
	}
}

// TestEnrolAnswerFollowsState (HW-10, NET-4; #4388 items 2 and 3,
// #6338): a first enrolment whose save fails comes after the hand-over, on
// the Owner network, so its answer carries no card and no word to join
// one; the answer says whether this enrolment replaced the setup network,
// so the screen does not tell an owner enrolling after a factory reset
// that a setup network just went away.
func TestEnrolAnswerFollowsState(t *testing.T) {
	g := newEnrolRig(t)
	a := newAuthenticator(t)
	g.bs.fail = true
	code, out := g.enrolAs(a, caseCode)
	if code == http.StatusOK || out["error"] == "" || out["recovery"] != nil || out["network"] != nil {
		t.Fatalf("failed save: %d %v", code, out)
	}
	g.bs.fail = false
	code, out = g.enrolAs(a, caseCode)
	net, _ := out["network"].(map[string]any)
	if code != http.StatusOK || out["recovery"] == nil || net == nil || net["setup_replaced"] != true {
		t.Fatalf("first enrolment: %d %v", code, out)
	}
	if w := g.do(http.MethodPost, "/enrol/reset", map[string]string{"code": caseCode}); w.Code != http.StatusOK {
		t.Fatalf("reset: %d %s", w.Code, w.Body)
	}
	code, out = g.enrolAs(newAuthenticator(t), caseCode)
	net, _ = out["network"].(map[string]any)
	if code != http.StatusOK || net == nil || net["setup_replaced"] != false {
		t.Fatalf("enrolment after a reset: %d %v", code, out)
	}
	page := g.do(http.MethodGet, "/enrol", nil).Body.String()
	for _, id := range []string{`id="net-new"`, `id="net-kept"`} {
		if !strings.Contains(page, id) {
			t.Errorf("enrolment screen lacks %s", id)
		}
	}
}

// TestNewRecoveryCodeAction (NET-4; ENF-c-f3 item 2): the home page offers
// "a new recovery code" behind the passkey in force's tap: another
// passkey's tap does nothing, the owner's spends the old code and shows the
// new one once, and the page offers none while a replacement waits (the
// cancel does that) or with no passkey enrolled. Catches an owner stuck
// with an unspent code after a failed recovery save. A page with no book
// (no Enrol) offers no action whose tap would answer 404 (ENF-c-f4 item 2).
func TestNewRecoveryCodeAction(t *testing.T) {
	if strings.Contains(newRig(t).homeHTML(), "new-recovery") {
		t.Error("a page with no book offers a new recovery code")
	}
	g := newEnrolRig(t)
	if w := g.do(http.MethodPost, "/challenge", map[string]string{"action": ActNewRecovery}); w.Code != http.StatusForbidden {
		t.Fatalf("offered with no passkey enrolled: %d", w.Code)
	}
	a := newAuthenticator(t)
	_, out := g.enrolAs(a, caseCode)
	old, _ := out["recovery"].(string)
	g.build()
	home := g.do(http.MethodGet, "/", nil).Body.String()
	if !strings.Contains(home, "Make a new recovery code") {
		t.Fatalf("home lacks the action:\n%s", home)
	}
	// A standing action, not something waiting: it sits under "Your
	// passkey", outside every pending box (ENF-c-f4 item 4).
	at, passkey := strings.Index(home, `data-action="new-recovery"`), strings.Index(home, "<h2>Your passkey</h2>")
	if passkey < 0 || at < passkey || strings.Contains(home[strings.LastIndex(home[:at], "<div"):at], "pending") {
		t.Errorf("the action is not under Your passkey, outside a pending box:\n%s", home)
	}
	if code, _ := g.tapAct(newAuthenticator(t), ActNewRecovery); code != http.StatusForbidden {
		t.Errorf("another passkey's tap: %d", code)
	}
	code, out := g.tapAct(a, ActNewRecovery)
	fresh, _ := out["recovery"].(string)
	if code != http.StatusOK || len(strings.ReplaceAll(fresh, " ", "")) != enrol.CodeLen || fresh == old || out["rotated"] != true {
		t.Fatalf("rotate: %d %v", code, out)
	}
	b := newAuthenticator(t)
	if code, _ := g.enrolAs(b, strings.ReplaceAll(old, " ", "")); code != http.StatusForbidden {
		t.Errorf("the spent code: %d", code)
	}
	if code, out := g.enrolAs(b, strings.ReplaceAll(fresh, " ", "")); code != http.StatusOK || out["due"] == nil {
		t.Fatalf("the new code: %d %v", code, out)
	}
	if w := g.do(http.MethodGet, "/", nil); strings.Contains(w.Body.String(), "Make a new recovery code") {
		t.Error("offered while a replacement waits")
	}
	if code, _ := g.tapAct(a, ActNewRecovery); code != http.StatusNotFound {
		t.Errorf("rotate with a replacement waiting: %d", code)
	}
}

// TestNewRecoveryChallengeRefusals (NET-4; ENF-c-f3 item 2): the challenge
// for a new recovery code answers one refusal and no challenge, whatever
// the state or a stray target. Catches a refusal that falls through and
// issues a challenge after it, or one that takes a target.
func TestNewRecoveryChallengeRefusals(t *testing.T) {
	g := newEnrolRig(t)
	a := newAuthenticator(t)
	g.enrolAs(a, caseCode)
	g.build()
	w := g.do(http.MethodPost, "/challenge", map[string]string{"action": ActNewRecovery, "target": "x"})
	if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "challenge") {
		t.Errorf("a target: %d %s", w.Code, w.Body)
	}
	recovery := strings.ReplaceAll(func() string { _, out := g.tapAct(a, ActNewRecovery); s, _ := out["recovery"].(string); return s }(), " ", "")
	if code, _ := g.enrolAs(newAuthenticator(t), recovery); code != http.StatusOK {
		t.Fatalf("recovery: %d", code)
	}
	w = g.do(http.MethodPost, "/challenge", map[string]string{"action": ActNewRecovery})
	if w.Code != http.StatusNotFound || strings.Count(w.Body.String(), "{") != 1 || strings.Contains(w.Body.String(), "challenge") {
		t.Errorf("a replacement waiting: %d %s", w.Code, w.Body)
	}
}

// CH-9: the enrolment step serves each certificate authority the daemon
// gave the page, byte for byte, and a certificate it was not given is not
// found rather than an empty answer the phone would try to install
// (ENF-c-f3b, #5041).
func TestEnrolCertificateNotGivenIsNotFound(t *testing.T) {
	g := newEnrolRig(t)
	w := g.do(http.MethodGet, "/enrol/enforcer.crt", nil)
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), g.cert.Root) ||
		w.Header().Get("Content-Type") != "application/x-x509-ca-cert" {
		t.Errorf("enforcer certificate: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	if w := g.do(http.MethodGet, "/enrol/core.crt", nil); w.Code != http.StatusNotFound ||
		w.Header().Get("Content-Type") == "application/x-x509-ca-cert" {
		t.Errorf("core certificate the page was not given: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
}
