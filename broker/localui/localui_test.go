package localui

import (
	"context"
	crand "crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"github.com/ghbmrk/agentos/broker/control"
	"html"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/card"
	"github.com/ghbmrk/agentos/broker/localapi"
	"github.com/ghbmrk/agentos/broker/modem"
	"github.com/ghbmrk/agentos/broker/owner"
)

const (
	boxNum   = "+15550000100"
	ownerNum = "+15550000001"
	phoneIP  = "10.42.0.23:51000"
	// apiCanary is a synthetic key; no response may ever echo it.
	apiCanary = "sk-synthetic-CANARY-9f3b2c71d0e44a8b"
)

func testPage() Page { return Page{Iface: "eth0"} }

// The box's own addresses in these tests: the one the phone reaches and
// another on a second port.
func init() {
	ownAddrs = func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.42.0.1"), netip.MustParseAddr("192.168.50.2"), netip.MustParseAddr("172.20.0.9")}, nil
	}
}

// boxReached is the address a phone's connection reaches on the box's
// port 1.
var boxReached = &net.TCPAddr{IP: net.IPv4(10, 42, 0, 1), Port: 80}

// reaching is r as the server sees it on port 1: its connection reached
// boxReached.
func reaching(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, boxReached))
}

// fakeHooks stands in for the uplink, modem, vault, host trust and provider
// adapters.
type fakeHooks struct {
	mu           sync.Mutex
	progress     Progress
	sent         []modem.SMS
	now          func() time.Time
	seed         []byte // the vault's sealed code-generator seed
	pending      []byte // the newest seed waiting for a code
	forcedSeed   []byte // when set, EnrollCode issues it instead of a random seed
	enrolls      int
	trusted      *bool
	trustErr     error // returned by TrustHost, which then saves nothing
	keys         map[string]string
	finished     string
	connected    bool
	device       bool // the device-code sign-in completes on the provider's site
	private      map[string]bool
	setUp        bool
	finishes     int
	finishCalls  int                    // Finish calls, refused ones too
	onConfirm    func()                 // runs inside ConfirmCode, for races
	finishErr    error                  // returned by Finish after the owner channel exists
	refuseFinish func() error           // when set and it errs, Finish refuses with it and sets nothing up
	sendFails    func(text string) bool // a send whose text it matches fails (after being recorded)
	// unavailable: the vault's enrollment was never opened for setup.
	unavailable bool
	noTexts     bool            // the box cannot text: BoxNumber answers "", false
	noNumber    bool            // the SIM reports no number: BoxNumber answers "", true
	keyErr      error           // ConnectAPIKey's answer when set; nothing is stored
	deviceErr   error           // StartDeviceCode's answer when set
	deviceLink  string          // StartDeviceCode's link when set
	privateErr  error           // SetPrivateOK's answer when set; nothing is recorded
	privates    int             // SetPrivateOK calls
	byConfig    map[string]bool // PrivateByConfig per provider
	// owed is agentosd's owed answers (#1544): each answer is owed before
	// the vault hears it and cleared once it records it; Finish refuses
	// while any is owed.
	owed map[string]bool
	// down is agentosd's socket down: SetPrivateOK fails before agentosd
	// hears the answer, so nothing is owed either (ONB-private-save-fail s3).
	down bool
}

func (f *fakeHooks) Progress() Progress { f.mu.Lock(); defer f.mu.Unlock(); return f.progress }
func (f *fakeHooks) BoxNumber() (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.noTexts {
		return "", false
	}
	if f.noNumber {
		return "", true
	}
	return boxNum, true
}
func (f *fakeHooks) HostInfo() string { return "GEEKOM Air12, 8 GB" }
func (f *fakeHooks) Send(to, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, modem.SMS{To: to, Text: text})
	if f.sendFails != nil && f.sendFails(text) {
		return errors.New("modem busy")
	}
	return nil
}

// EnrollCode and ConfirmCode act as the vault process does (egress K17):
// each enroll makes a new seed, only the newest confirms, and a confirmed
// seed is sealed.
func (f *fakeHooks) EnrollCode() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enrolls++
	if f.unavailable {
		return "", ErrCodesUnavailable
	}
	if f.seed != nil {
		return "", ErrCodesEnrolled
	}
	f.pending = make([]byte, 20)
	if f.forcedSeed != nil {
		f.pending = append([]byte(nil), f.forcedSeed...)
	} else if _, err := crand.Read(f.pending); err != nil {
		return "", err
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(f.pending)
	return "otpauth://totp/AgentOS:AgentOS?secret=" + secret + "&issuer=AgentOS&algorithm=SHA1&digits=6&period=30", nil
}
func (f *fakeHooks) ConfirmCode(code string) (bool, error) {
	if f.onConfirm != nil {
		f.onConfirm()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.unavailable:
		return false, ErrCodesUnavailable
	case f.seed != nil:
		return false, ErrCodesEnrolled
	case f.pending == nil:
		return false, ErrNoCodeEnrollment
	}
	for _, d := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		if code == owner.TOTP(f.pending, f.now().Add(d)) {
			f.seed, f.pending = f.pending, nil
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeHooks) TrustHost(t bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.trustErr != nil {
		return f.trustErr
	}
	f.trusted = &t
	return nil
}
func (f *fakeHooks) Providers() []Provider {
	f.mu.Lock()
	defer f.mu.Unlock()
	ps := []Provider{{ID: "anthropic", Name: "Anthropic", APIKey: true, DeviceCode: true, Connected: f.connected, PrivateOK: f.private["anthropic"], SigningIn: !f.connected},
		{ID: "openai", Name: "OpenAI", APIKey: true}}
	for i := range ps {
		ps[i].PrivateByConfig = f.byConfig[ps[i].ID]
		if ok, owed := f.owed[ps[i].ID]; owed {
			ps[i].Owed = &ok
		}
	}
	return ps
}
func (f *fakeHooks) SetPrivateOK(id string, ok bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.privates++
	if f.down {
		return errors.New("localui.sock: connection refused")
	}
	if f.owed == nil {
		f.owed = map[string]bool{}
	}
	f.owed[id] = ok
	if f.privateErr != nil {
		return f.privateErr
	}
	if f.private == nil {
		f.private = map[string]bool{}
	}
	f.private[id] = ok
	delete(f.owed, id)
	return nil
}
func (f *fakeHooks) AlreadySetUp() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.setUp }
func (f *fakeHooks) ConnectAPIKey(id, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.keyErr != nil {
		return f.keyErr
	}
	if f.keys == nil {
		f.keys = map[string]string{}
	}
	f.keys[id] = key
	f.connected = true
	return nil
}
func (f *fakeHooks) StartDeviceCode(id string) (string, string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deviceErr != nil {
		return "", "", "", f.deviceErr
	}
	if f.device {
		f.connected = true // the owner finishes on the provider's site
	}
	if f.deviceLink != "" {
		return f.deviceLink, "WXYZ-1234", "Example", nil
	}
	return "https://example.invalid/device", "WXYZ-1234", "Example", nil
}
func (f *fakeHooks) Finish(n string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.finishCalls++
	if len(f.owed) > 0 {
		return errors.New("answer owed")
	}
	if f.refuseFinish != nil {
		if err := f.refuseFinish(); err != nil {
			return err
		}
	}
	f.finished = n
	f.finishes++
	f.setUp = true
	return f.finishErr
}

type fakeEngine struct {
	mu      sync.Mutex
	stopped bool
}

func (e *fakeEngine) Stop(context.Context) (control.StopReport, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopped = true
	return control.StopReport{}, nil
}
func (e *fakeEngine) Resume() error          { e.mu.Lock(); defer e.mu.Unlock(); e.stopped = false; return nil }
func (e *fakeEngine) Stopped() bool          { e.mu.Lock(); defer e.mu.Unlock(); return e.stopped }
func (e *fakeEngine) List() []control.Status { return nil }

type rig struct {
	t     *testing.T
	mu    sync.Mutex
	now   time.Time
	hooks *fakeHooks
	srv   *Server
	card  *card.Card
	eng   *fakeEngine
	ch    *owner.Channel
	// served is the channel behind the in-process socket (page).
	served *swapOwner
	// paused are the gate's paused grants behind the socket (page).
	paused fakePaused
	jar    http.CookieJar
	ip     string   // the phone's address on the box's Wi-Fi
	seen   []string // every page body served, for the ONB-1 scan
	// via, when set, replaces hooks as the server's Hooks.
	via Hooks
	// owned, when set, is the server's Owner Card step.
	owned OwnerCard
	// rot, when set, is the server's card rotation.
	rot RotationCard
}

func newRig(t *testing.T) *rig {
	t.Helper()
	c, err := card.Generate(rand.New(rand.NewSource(7)))
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, now: time.Date(2026, 10, 5, 9, 0, 0, 0, time.UTC), card: c, eng: &fakeEngine{},
		hooks: &fakeHooks{progress: Progress{Phase: "updating"}}}
	r.hooks.now = r.clock
	r.srv = r.open(&MemStore{})
	r.jar, _ = cookiejar.New(nil)
	r.ip = phoneIP
	return r
}

func (r *rig) open(st SetupStore) *Server {
	var h Hooks = r.hooks
	if r.via != nil {
		h = r.via
	}
	s, err := New(Config{Page: testPage(), Hooks: h, SetupSecret: r.card.SetupSecret, Store: st, Card: r.owned, Rotation: r.rot,
		Defaults: "spend cap $20 a day; payments need approval.", Now: r.clock, Rand: rand.New(rand.NewSource(9))})
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

func (r *rig) clock() time.Time        { r.mu.Lock(); defer r.mu.Unlock(); return r.now }
func (r *rig) advance(d time.Duration) { r.mu.Lock(); r.now = r.now.Add(d); r.mu.Unlock() }

// do sends one request as the phone on the box's Wi-Fi.
func (r *rig) do(method, path string, form url.Values, mod ...func(*http.Request)) *httptest.ResponseRecorder {
	r.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(method, "http://10.42.0.1"+path, body)
	req.RemoteAddr = r.ip
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	u := req.URL
	for _, c := range r.jar.Cookies(u) {
		req.AddCookie(c)
	}
	for _, m := range mod {
		m(req)
	}
	w := httptest.NewRecorder()
	r.srv.ServeHTTP(w, reaching(req))
	r.jar.SetCookies(u, w.Result().Cookies())
	r.mu.Lock()
	r.seen = append(r.seen, w.Body.String())
	r.mu.Unlock()
	return w
}

func (r *rig) get(path string) string {
	r.t.Helper()
	w := r.do("GET", path, nil)
	if w.Code != 200 {
		r.t.Fatalf("GET %s: %d %s", path, w.Code, w.Header().Get("Location"))
	}
	return w.Body.String()
}

func (r *rig) post(path string, form url.Values) *httptest.ResponseRecorder {
	r.t.Helper()
	return r.do("POST", path, form)
}

func (r *rig) setupErr() string {
	m := regexp.MustCompile(`class="err">([^<]*)<`).FindStringSubmatch(r.get("/setup"))
	if m == nil {
		return ""
	}
	return m[1]
}

// startChannel is what Hooks.Finish's caller does: start the owner channel
// with the enrolled seed and attach it.
func (r *rig) startChannel(m modem.Modem) {
	r.t.Helper()
	ch, err := owner.New(owner.Config{Owner: ownerNum, Modem: m, Engine: r.eng, Store: &owner.MemStore{},
		Secrets: owner.Secrets{TOTPSeed: r.hooks.seed, GridSeed: r.card.GridSeed}, Now: r.clock, Location: time.UTC})
	if err != nil {
		r.t.Fatal(err)
	}
	r.ch = ch
	r.srv.SetOwner(r.page(ch))
}

// code is the owner's code generator; each call moves to the next step.
func (r *rig) code() string {
	r.advance(30 * time.Second)
	return owner.TOTP(r.hooks.seed, r.clock())
}

// runSetup walks §8.1 steps 5 and 6 as the owner would.
func (r *rig) runSetup() {
	r.t.Helper()
	r.runSetupToAI()
	r.post("/setup/ai-device", url.Values{"provider": {"anthropic"}, "private": {"1"}})
	if p := r.get("/setup"); !strings.Contains(p, "WXYZ-1234") {
		r.t.Fatalf("device code not shown: %s", p)
	}
	r.post("/setup/ai-key", url.Values{"provider": {"anthropic"}, "key": {apiCanary}, "private": {"1"}})
	if r.hooks.keys["anthropic"] != apiCanary || r.hooks.finished != ownerNum || !r.hooks.private["anthropic"] {
		r.t.Fatalf("setup did not finish: keys=%v finished=%q", len(r.hooks.keys), r.hooks.finished)
	}
}

// runSetupToAI walks setup up to Connect AI, with the update finished.
func (r *rig) runSetupToAI() {
	t := r.t
	t.Helper()
	r.runSetupToHost()
	r.post("/setup/host", url.Values{})
	if r.hooks.trusted == nil || !*r.hooks.trusted {
		t.Fatal("PC not trusted by default")
	}
	// Connect AI waits for the first-boot update (ONB-4), nothing else.
	r.post("/setup/ai-key", url.Values{"provider": {"anthropic"}, "key": {apiCanary}})
	if !strings.Contains(r.setupErr(), "still updating") || r.hooks.keys != nil {
		t.Fatal("AI connected before the first-boot update finished")
	}
	r.hooks.mu.Lock()
	r.hooks.progress = Progress{Phase: "ready", Updated: true, Online: true}
	r.hooks.mu.Unlock()
	// CAP-9: the private-data question is asked, unticked on an API key
	// (D-115: ticked only on a plan sign-in, privatedefault_test.go).
	if p := setupForms(t, r.get("/setup"))["ai-key openai"]; !strings.Contains(p, `name="private" value="1">`) || strings.Contains(p, "checked") {
		t.Fatalf("no private-data question, or ticked by default: %s", p)
	}
}

// runSetupToHost walks setup up to its host step.
func (r *rig) runSetupToHost() {
	t := r.t
	t.Helper()
	if loc := r.do("GET", "/", nil).Header().Get("Location"); loc != "/setup" {
		t.Fatalf("root before setup: %q", loc)
	}
	// The number step is first: the box's uplink is its cable to the
	// enforcer, so setup has no network step (D-178).
	if page := r.get("/setup"); !strings.Contains(page, "1. Text your box") || strings.Contains(page, "Wi-Fi") {
		t.Fatalf("number step not first: %s", page)
	}
	r.hooks.progress.Online = true
	// Text my box: the sms: link carries the box's number and a pairing code.
	page := html.UnescapeString(r.get("/setup"))
	m := regexp.MustCompile(`href="sms:(\+[0-9]+)\?&body=PAIR%20([A-Z2-9]{8})"`).FindStringSubmatch(page)
	if m == nil || m[1] != boxNum {
		t.Fatalf("no sms: link: %s", page)
	}
	reply, ok := r.srv.OfferText(ownerNum, "PAIR "+m[2])
	if !ok || !strings.Contains(reply, "GEEKOM Air12, 8 GB") {
		t.Fatalf("pairing reply %q", reply)
	}
	if n, gsm := modem.Segments(reply); !gsm || n > 1 {
		t.Fatalf("pairing reply breaks CH-12: %q", reply)
	}
	// Approval codes: the otpauth link, then one entered code.
	page = html.UnescapeString(r.get("/setup"))
	m = regexp.MustCompile(`href="otpauth://totp/AgentOS:AgentOS\?secret=([A-Z2-7]+)&issuer=AgentOS`).FindStringSubmatch(page)
	if m == nil || !strings.Contains(page, "<svg") {
		t.Fatalf("no otpauth link or QR: %s", page)
	}
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(m[1])
	if err != nil {
		t.Fatal(err)
	}
	r.post("/setup/codes", url.Values{"code": {missCode(seed, r.clock())}})
	if !strings.Contains(r.setupErr(), "did not match") {
		t.Fatal("wrong enrollment code accepted")
	}
	r.post("/setup/codes", url.Values{"code": {owner.TOTP(seed, r.clock())}})
	if string(r.hooks.seed) != string(seed) {
		t.Fatal("the vault did not seal the seed the page showed")
	}
	if strings.Contains(r.get("/setup"), m[1]) {
		t.Fatal("seed shown again after enrollment")
	}
	// Recovery sheet.
	r.post("/setup/recovery", url.Values{})
	if r.setupErr() == "" {
		t.Fatal("recovery step passed without the acknowledgment")
	}
	r.post("/setup/recovery", url.Values{"stored": {"1"}})
	// This PC: trusted by default, with the defaults stated in one line.
	page = r.get("/setup")
	if !strings.Contains(page, "This is not my PC") || !strings.Contains(page, "Defaults: spend cap") {
		t.Fatalf("host step: %s", page)
	}
}

// REQ: ONB-3, ONB-6, ONB-4, CH-8

// ONB-3's minimum path: the network, the owner's number from their first
// text, code enrollment confirmed by one code, the recovery sheet, one AI
// provider. Nothing else is asked.
func TestSetupMinimumPath(t *testing.T) {
	r := newRig(t)
	r.runSetup()
	if !r.srv.setup.done() {
		t.Fatal("not done")
	}
	// Setup pages close once setup is done (CH-7).
	if loc := r.do("GET", "/setup", nil).Header().Get("Location"); loc != "/status" {
		t.Fatalf("setup still open: %q", loc)
	}
	n := r.hooks.enrolls
	r.post("/setup/codes", url.Values{"code": {"123456"}, "enrolled": {"1"}})
	if string(r.hooks.seed) == "" || r.hooks.pending != nil || n != r.hooks.enrolls {
		t.Fatal("enrollment reopened after setup")
	}
	// The API key never comes back in any page.
	for _, b := range r.seen {
		if strings.Contains(b, apiCanary) {
			t.Fatal("API key echoed in a page")
		}
	}
}

// Setup progress survives a restart; the code seed does not, since it lives
// only in the vault once enrolled.
func TestSetupResumesAfterRestart(t *testing.T) {
	r := newRig(t)
	st := &MemStore{}
	r.srv = r.open(st)
	r.get("/setup")
	r.hooks.progress.Online = true
	page := r.get("/setup")
	code := regexp.MustCompile(`PAIR%20([A-Z2-9]{8})`).FindStringSubmatch(page)[1]
	r.srv.OfferText(ownerNum, "pair "+strings.ToLower(code)+".")
	r.srv = r.open(st)
	if !strings.Contains(r.get("/setup"), "Add approval codes") {
		t.Fatal("restart lost setup progress")
	}
	if strings.Contains(string(mustJSON(t, st)), "seed") {
		t.Fatal("setup state holds a seed")
	}
}

func mustJSON(t *testing.T, st *MemStore) []byte {
	s, _ := st.Load()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ONB-6 typing fallbacks: the card's setup code by text, and entering the
// number on the page.
func TestPairingFallbacks(t *testing.T) {
	r := newRig(t)
	r.hooks.progress.Online = true
	if _, ok := r.srv.OfferText("+15550009999", "hello"); ok {
		t.Fatal("non-pairing text handled")
	}
	reply, ok := r.srv.OfferText(ownerNum, "PAIR "+strings.ToLower(r.card.SetupCode))
	if !ok || !strings.HasPrefix(reply, "agentOS is running on") {
		t.Fatalf("card setup code: %q", reply)
	}
	// Once paired, nobody else can pair.
	if _, ok := r.srv.OfferText("+15550009999", "PAIR "+r.card.SetupCode); ok {
		t.Fatal("second pairing handled")
	}

	r = newRig(t)
	r.hooks.progress.Online = true
	r.get("/setup")
	r.post("/setup/number", url.Values{"number": {"+1 555 000 0001"}})
	if len(r.hooks.sent) != 1 || r.hooks.sent[0].To != ownerNum {
		t.Fatalf("no code texted: %+v", r.hooks.sent)
	}
	code := regexp.MustCompile(`[0-9]{6}`).FindString(r.hooks.sent[0].Text)
	r.post("/setup/number-code", url.Values{"code": {code}})
	if r.srv.setup.st.Owner != ownerNum {
		t.Fatal("typed number not paired")
	}
	if last := r.hooks.sent[len(r.hooks.sent)-1]; !strings.HasPrefix(last.Text, "agentOS is running on") {
		t.Fatalf("no reply from the box's number: %q", last.Text)
	}
}

// Pairing guesses by text are bounded: after PairTriesPerHour wrong codes
// the box stays silent, even for the right code, until the hour passes. A
// wrong code itself gets no reply (P2-2w c4c s2, #1290).
func TestPairingGuessesAreBounded(t *testing.T) {
	r := newRig(t)
	for i := 0; i < PairTriesPerHour; i++ {
		if reply, ok := r.srv.OfferText("+15550009999", "PAIR AAAA-AAAA"); reply != "" || !ok {
			t.Fatalf("try %d: %q %v", i, reply, ok)
		}
	}
	if reply, ok := r.srv.OfferText(ownerNum, "PAIR "+r.card.SetupCode); reply != "" || !ok || r.srv.setup.st.Owner != "" {
		t.Fatalf("over the bound: %q", reply)
	}
	r.advance(time.Hour)
	if _, _ = r.srv.OfferText(ownerNum, "PAIR "+r.card.SetupCode); r.srv.setup.st.Owner != ownerNum {
		t.Fatal("not paired after the hour")
	}
}

// REQ: CH-7, CH-11, CH-18

// Wi-Fi membership is not authority: without sign-in only setup (until it
// is done), unlock and status answer; everything else goes to sign-in.
// Sign-in is remembered on that device for the CH-3 unlock period.
func TestSignInGatesEverythingButSetupUnlockAndStatus(t *testing.T) {
	r := newRig(t)
	r.runSetup()
	carrier := modem.NewCarrier()
	r.startChannel(carrier.Line(boxNum))
	r.srv.Mount("/review", "Review changes", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "diffs")
	}))
	for _, p := range []string{"/status", "/unlock"} {
		r.get(p)
	}
	for _, p := range []string{"/home", "/review/", "/review/x"} {
		w := r.do("GET", p, nil)
		if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/unlock?next=") {
			t.Fatalf("%s without sign-in: %d %s", p, w.Code, w.Header().Get("Location"))
		}
	}
	if w := r.post("/unlock", url.Values{"code": {"000000"}, "next": {"/review/"}}); !strings.Contains(w.Body.String(), html.EscapeString(wrongCodeText)) {
		t.Fatalf("wrong code: %s", w.Body.String())
	}
	w := r.post("/unlock", url.Values{"code": {r.code()}, "next": {"/review/"}})
	if w.Header().Get("Location") != "/review/" {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body.String())
	}
	ck := w.Result().Cookies()[0]
	if !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode || ck.MaxAge != int(owner.DefaultUnlockFor/time.Second) {
		t.Fatalf("cookie %+v", ck)
	}
	if got := r.get("/review/"); got != "diffs" {
		t.Fatalf("mounted page: %q", got)
	}
	if !strings.Contains(r.get("/home"), "Review changes") {
		t.Fatal("home does not list the mounted page")
	}
	// Signing in here also unlocks chat by text (CH-14).
	if !r.ch.SessionUnlocked(r.clock()) {
		t.Fatal("session not unlocked")
	}
	// The device is forgotten when the unlock period ends.
	r.advance(owner.DefaultUnlockFor)
	if w := r.do("GET", "/home", nil); w.Code != http.StatusSeeOther {
		t.Fatal("sign-in outlived the unlock period")
	}
	// Open redirects stay on the box.
	w = r.post("/unlock", url.Values{"code": {r.code()}, "next": {"//evil.example/"}})
	if w.Header().Get("Location") != "/home" {
		t.Fatalf("next not kept local: %s", w.Header().Get("Location"))
	}
}

// P1-5 carry-forward (O4): the local UI offers RESUME and a local unlock
// that clears challenge mode.
func TestLocalUnlockClearsChallengeModeAndResume(t *testing.T) {
	r := newRig(t)
	r.runSetup()
	carrier := modem.NewCarrier()
	phone := carrier.Line(ownerNum)
	r.startChannel(carrier.Line(boxNum))
	// Spoofed wrong codes put the channel into challenge mode.
	for i := 0; i < owner.WrongToChallenge; i++ {
		r.ch.Handle(context.Background(), ownerNum, strings.Repeat(string(rune('1'+i%9)), 6))
	}
	if !r.ch.LocalStatus().Challenged {
		t.Fatal("setup: not challenged")
	}
	if !strings.Contains(r.get("/status"), "Approvals by text are paused") {
		t.Fatal("status page does not say codes are locked")
	}
	// STOP needs no sign-in (CH-3: its worst case is a pause).
	r.post("/stop", url.Values{})
	if !r.eng.Stopped() {
		t.Fatal("STOP from the status page")
	}
	page := r.get("/status?m=stopped")
	if !strings.Contains(page, "RESUME") || !strings.Contains(page, `name="code"`) {
		t.Fatalf("no RESUME with a code field: %s", page)
	}
	// RESUME without sign-in needs a code; a wrong one resumes nothing.
	r.post("/resume", url.Values{"code": {"000000"}})
	if !r.eng.Stopped() {
		t.Fatal("resumed with a wrong code")
	}
	w := r.post("/resume", url.Values{"code": {r.code()}})
	if r.eng.Stopped() {
		t.Fatal("RESUME with a right code did not resume")
	}
	// The page shows the channel's own reply, which names held actions
	// and their UNDO IDs (CH-16).
	if !strings.Contains(w.Body.String(), "Resumed. Stopped actions may now run.") {
		t.Fatalf("RESUME page: %s", w.Body.String())
	}
	st := r.ch.LocalStatus()
	if st.Challenged || st.LowLocked || !st.Unlocked {
		t.Fatalf("challenge mode not cleared: %+v", st)
	}
	// A signed-in device resumes with one tap.
	r.post("/stop", url.Values{})
	r.post("/resume", url.Values{})
	if r.eng.Stopped() {
		t.Fatal("signed-in RESUME")
	}
	// Once the sign-in is old, agentosd asks for a code (Security S2 on
	// P2-2w a), and the page asks for it on the same page (UX).
	r.post("/stop", url.Values{})
	r.advance(localapi.FreshFor)
	w = r.post("/resume", url.Values{})
	if body := w.Body.String(); !r.eng.Stopped() || !strings.Contains(body, html.EscapeString(resumeCodeText)) || !strings.Contains(body, `name="code"`) {
		t.Fatalf("old sign-in resumed without a code, or no code field: %v %s", r.eng.Stopped(), body)
	}
	r.post("/resume", url.Values{"code": {"000000"}})
	if !r.eng.Stopped() {
		t.Fatal("resumed with a wrong code on an old sign-in")
	}
	r.post("/resume", url.Values{"code": {r.code()}})
	if r.eng.Stopped() {
		t.Fatal("a right code on an old sign-in did not resume")
	}
	_ = phone
}

// REQ: CH-9, CH-7

// The listener is bound to port 1's interface: binding to an interface
// that does not exist fails rather than falling back to every
// interface.
func TestListenerIsBoundToTheInterface(t *testing.T) {
	if _, err := listenOn(context.Background(), "agentosnope0", "127.0.0.1:0"); err == nil {
		t.Fatal("listening on a missing interface succeeded")
	}
	l, err := listenOn(context.Background(), "lo", "127.0.0.1:0")
	if err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skip("SO_BINDTODEVICE needs privilege on this kernel")
		}
		t.Fatal(err)
	}
	defer l.Close()
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	resp, err := http.Get("http://" + l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if _, err := Listen(context.Background(), Page{Iface: "lo"}, 0); err == nil {
		t.Fatal("Listen accepted loopback as port 1")
	}
}

// Captive-portal checks and DNS-rebinding requests (any other host name)
// are refused and never act (ONB-5, D-178); cross-site posts are refused.
func TestForeignHostsAndCrossSitePosts(t *testing.T) {
	r := newRig(t)
	for _, u := range []string{"http://captive.apple.com/hotspot-detect.html", "http://connectivitycheck.gstatic.com/generate_204", "http://evil.example/status"} {
		req := httptest.NewRequest("GET", u, nil)
		req.RemoteAddr = phoneIP
		w := httptest.NewRecorder()
		r.srv.ServeHTTP(w, reaching(req))
		if w.Code != http.StatusMisdirectedRequest || w.Header().Get("Location") != "" {
			t.Fatalf("%s: %d %s", u, w.Code, w.Header().Get("Location"))
		}
	}
	req := httptest.NewRequest("POST", "http://evil.example/stop", nil)
	req.RemoteAddr = phoneIP
	w := httptest.NewRecorder()
	r.srv.ServeHTTP(w, reaching(req))
	if w.Code != http.StatusMisdirectedRequest {
		t.Fatalf("foreign-host POST: %d", w.Code)
	}
	r.runSetup()
	r.startChannel(nil)
	for _, h := range []map[string]string{{"Origin": "http://evil.example"}, {"Sec-Fetch-Site": "cross-site"}} {
		w := r.do("POST", "/stop", url.Values{}, func(q *http.Request) {
			for k, v := range h {
				q.Header.Set(k, v)
			}
		})
		if w.Code != http.StatusForbidden || r.eng.Stopped() {
			t.Fatalf("cross-site %v: %d", h, w.Code)
		}
	}
	w = r.do("GET", "/status", nil)
	for _, h := range []string{"Content-Security-Policy", "X-Frame-Options", "Cache-Control"} {
		if w.Header().Get(h) == "" {
			t.Fatalf("missing %s", h)
		}
	}
}

// REQ: ONB-1, ONB-8

// ONB-1: every page setup and daily use serve is complete in itself: no
// script, and nothing fetched from outside the box.
func TestPagesNeedNothingOutsideTheBox(t *testing.T) {
	r := newRig(t)
	r.runSetup()
	r.startChannel(nil)
	r.post("/unlock", url.Values{"code": {r.code()}})
	for _, p := range []string{"/status", "/unlock", "/home"} {
		r.get(p)
	}
	ext := regexp.MustCompile(`(?i)(src|href|action)\s*=\s*["']?\s*(https?:)?//|url\(\s*["']?(https?:)?//|@import|<script`)
	for _, b := range r.seen {
		for _, m := range ext.FindAllString(b, -1) {
			// The provider's own device-code page is the one link out,
			// opened by the owner on their phone (§8.1 step 6).
			if !strings.Contains(b, `href="https://example.invalid/device"`) || !strings.HasPrefix(strings.ToLower(m), "href=") {
				t.Fatalf("page reaches outside the box: %q", m)
			}
		}
	}
}

func TestAllSetText(t *testing.T) {
	for _, conn := range [][]string{nil, {"email"}, {"email", "calendar", "files"}} {
		s := AllSetText(conn, true)
		if n, gsm := modem.Segments(s); !gsm || n > 3 {
			t.Fatalf("breaks CH-12: %d segments: %q", n, s)
		}
		if !strings.HasSuffix(s, "HELP for commands.\n"+CodeLine) || strings.Count(s, "\n") != 5 || strings.Count(s, CodeLine) != 1 {
			t.Fatalf("not three examples, HELP and the code line once: %q", s)
		}
		for _, c := range conn {
			if !strings.Contains(s, accountExamples[c]) {
				t.Fatalf("no example for %s: %q", c, s)
			}
		}
	}
}

// asOther runs f as a second phone on the box's Wi-Fi (another card
// holder), then switches back.
func (r *rig) asOther(f func()) {
	jar, ip := r.jar, r.ip
	r.jar, _ = cookiejar.New(nil)
	r.ip = "10.42.0.77:52000"
	defer func() { r.jar, r.ip = jar, ip }()
	f()
}

// REQ: ONB-6, CH-4, CRED-8, CH-7

// Once the owner's number is known, only the phone that paired continues
// setup: a second phone on the Wi-Fi can neither replace the number nor
// see the code-generator seed.
func TestOnlyThePairedPhoneContinuesSetup(t *testing.T) {
	r := newRig(t)
	r.hooks.progress.Online = true
	page := html.UnescapeString(r.get("/setup"))
	code := regexp.MustCompile(`PAIR%20([A-Z2-9]{8})`).FindStringSubmatch(page)[1]
	var otherCode string
	r.asOther(func() {
		p := html.UnescapeString(r.get("/setup"))
		otherCode = regexp.MustCompile(`PAIR%20([A-Z2-9]{8})`).FindStringSubmatch(p)[1]
	})
	if otherCode == code {
		t.Fatal("two phones share a pairing code")
	}
	r.srv.OfferText(ownerNum, "PAIR "+code)
	page = r.get("/setup")
	if !strings.Contains(page, "otpauth://") || !strings.Contains(page, "ending 0001") {
		t.Fatalf("paired phone does not continue: %s", page)
	}
	r.asOther(func() {
		p := r.get("/setup")
		if strings.Contains(p, "otpauth") || strings.Contains(p, "secret=") || !strings.Contains(p, "Setup is continuing on the phone") {
			t.Fatalf("second phone sees enrollment: %s", p)
		}
		r.post("/setup/number", url.Values{"number": {"+15550009999"}})
		r.post("/setup/number-code", url.Values{"code": {"123456"}})
		r.post("/setup/codes", url.Values{"code": {"123456"}})
		if !strings.Contains(r.setupErr(), "continuing on the phone") {
			t.Fatal("second phone's post not refused")
		}
	})
	if r.srv.setup.st.Owner != ownerNum || len(r.hooks.sent) != 0 || r.srv.setup.st.Codes {
		t.Fatalf("second phone changed setup: owner %q, texts %d", r.srv.setup.st.Owner, len(r.hooks.sent))
	}
	// The number fallback is refused once a number is paired, even from
	// the paired phone.
	r.post("/setup/number", url.Values{"number": {"+15550009999"}})
	if len(r.hooks.sent) != 0 || r.srv.setup.st.Owner != ownerNum {
		t.Fatal("number replaced after pairing")
	}
}

// Pairing by the card's setup code texts a page code; the phone that types
// it continues. Wrong page codes text a fresh one, within a bound.
func TestCardCodePairingIsClaimedWithThePageCode(t *testing.T) {
	r := newRig(t)
	r.hooks.progress.Online = true
	r.get("/setup")
	reply, _ := r.srv.OfferText(ownerNum, "PAIR "+r.card.SetupCode)
	pc := regexp.MustCompile(`Page code: ([0-9]{6})\.`).FindStringSubmatch(reply)
	if pc == nil {
		t.Fatalf("no page code: %q", reply)
	}
	if n, gsm := modem.Segments(reply); !gsm || n > 2 {
		t.Fatalf("reply breaks CH-12: %q", reply)
	}
	if !strings.Contains(r.get("/setup"), "page code") {
		t.Fatal("no claim step")
	}
	r.asOther(func() {
		r.get("/setup")
		for i := 0; i < numberCodeTries; i++ {
			r.post("/setup/claim", url.Values{"code": {"000000"}})
		}
	})
	if len(r.hooks.sent) != 1 || !strings.HasPrefix(r.hooks.sent[0].Text, "agentOS page code:") || r.hooks.sent[0].To != ownerNum {
		t.Fatalf("no fresh page code texted to the owner: %+v", r.hooks.sent)
	}
	r.post("/setup/claim", url.Values{"code": {pc[1]}})
	if r.srv.setup.st.Device != "" {
		t.Fatal("replaced page code still accepted")
	}
	fresh := regexp.MustCompile(`[0-9]{6}`).FindString(r.hooks.sent[0].Text)
	r.post("/setup/claim", url.Values{"code": {fresh}})
	if !strings.Contains(r.get("/setup"), "otpauth://") {
		t.Fatal("claiming phone does not continue")
	}
	r.asOther(func() {
		if !strings.Contains(r.get("/setup"), "Setup is continuing on the phone") {
			t.Fatal("other phone not shut out after the claim")
		}
	})
}

// §8.1 step 6: a device-code sign-in alone finishes setup, once the
// provider reports it connected, when the owner comes back to the page.
func TestDeviceCodeSignInAloneFinishesSetup(t *testing.T) {
	r := newRig(t)
	r.hooks.device = true
	r.runSetupToAI()
	r.post("/setup/ai-device", url.Values{"provider": {"anthropic"}, "private": {"1"}})
	if r.hooks.finished != ownerNum {
		t.Fatal("setup did not finish after a device-code sign-in")
	}
	for i := 0; i < 3; i++ {
		r.do("GET", "/setup", nil)
		r.post("/setup/ai-key", url.Values{"provider": {"anthropic"}, "key": {"x"}})
	}
	if r.hooks.finishes != 1 {
		t.Fatalf("Finish called %d times", r.hooks.finishes)
	}
	// Device-code completion seen only on a later page load.
	r = newRig(t)
	r.runSetupToAI()
	r.post("/setup/ai-device", url.Values{"provider": {"anthropic"}})
	if r.hooks.finished != "" || r.hooks.private["anthropic"] {
		t.Fatal("finished before the sign-in, or private allowed while unticked")
	}
	r.hooks.mu.Lock()
	r.hooks.connected = true
	r.hooks.mu.Unlock()
	if loc := r.do("GET", "/setup", nil).Header().Get("Location"); loc != "/status" || r.hooks.finished != ownerNum {
		t.Fatalf("page load did not finish setup: %q", loc)
	}
}

// A lost setup state file never reopens setup on a box that has an owner.
func TestLostSetupStateDoesNotReopenSetup(t *testing.T) {
	r := newRig(t)
	r.hooks.setUp = true
	r.srv = r.open(&MemStore{})
	if loc := r.do("GET", "/setup", nil).Header().Get("Location"); loc != "/status" {
		t.Fatalf("setup reopened: %q", loc)
	}
}

// A reboot mid-setup resumes setup even though a code seed is already in
// the vault, and so does a reboot after starting over: AlreadySetUp counts
// only a completed Finish (second re-review on #32).
func TestRebootMidSetupKeepsSetupOpen(t *testing.T) {
	r := newRig(t)
	st := &MemStore{}
	r.srv = r.open(st)
	r.runSetupToAI()
	r.srv = r.open(st)
	if r.srv.setup.done() || !strings.Contains(r.get("/setup"), `name="private"`) {
		t.Fatal("reboot after enrollment closed setup before Finish")
	}
	r.asOther(func() {
		r.get("/setup")
		r.post("/setup/restart", url.Values{"secret": {r.card.SetupSecret}})
	})
	if r.srv.setup.st.Owner != "" {
		t.Fatal("restart refused")
	}
	r.srv = r.open(st)
	if r.srv.setup.done() || r.srv.setup.st.Owner != "" || r.srv.setup.st.Codes {
		t.Fatal("reboot after starting over closed setup or lost the restart")
	}
}

// Pairing codes are evicted oldest first; the setup cookie outlives a
// browser restart; an enrollment checked against a seed that a restart
// replaced is not saved (second re-review on #32).
func TestSetupHousekeeping(t *testing.T) {
	r := newRig(t)
	r.hooks.progress.Online = true
	w := r.do("GET", "/setup", nil)
	var maxAge int
	for _, c := range w.Result().Cookies() {
		if c.Name == setupCookie {
			maxAge = c.MaxAge
		}
	}
	if maxAge != int(SetupCookieFor/time.Second) {
		t.Fatalf("setup cookie Max-Age %d", maxAge)
	}
	pairCode := func() string {
		return regexp.MustCompile(`PAIR%20([A-Z2-9]{8})`).FindStringSubmatch(html.UnescapeString(r.get("/setup")))[1]
	}
	var second string
	r.asOther(func() { second = pairCode() })
	// With this phone's code that is one past the bound: only the
	// oldest (this phone's) goes.
	for i := 0; i < maxPairDevices-1; i++ {
		r.asOther(func() { pairCode() })
	}
	if r.srv.OfferText(ownerNum, "PAIR "+second); r.srv.setup.st.Owner != ownerNum {
		t.Fatal("newer phones voided a pending pairing code")
	}

	r = newRig(t)
	r.hooks.progress.Online = true
	r.srv.OfferText(ownerNum, "PAIR "+pairCode())
	m := regexp.MustCompile(`secret=([A-Z2-7]+)&`).FindStringSubmatch(html.UnescapeString(r.get("/setup")))
	seed, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(m[1])
	r.hooks.onConfirm = func() {
		r.hooks.onConfirm = nil
		r.asOther(func() {
			r.get("/setup")
			r.post("/setup/restart", url.Values{"secret": {r.card.SetupSecret}})
		})
	}
	r.post("/setup/codes", url.Values{"code": {owner.TOTP(seed, r.clock())}})
	if r.srv.setup.st.Codes || r.srv.setup.st.Owner != "" {
		t.Fatal("enrollment saved after setup started over")
	}
}

// failDone is a setup store whose save of Done fails.
type failDone struct{ MemStore }

func (f *failDone) Save(s SetupState) error {
	if s.Done {
		return errors.New("disk full")
	}
	return f.MemStore.Save(s)
}

// If saving Done fails after Finish, a reboot still finds setup closed and
// Finish is not run again (third re-review on #32).
func TestFailedDoneSaveKeepsSetupClosed(t *testing.T) {
	r := newRig(t)
	st := &failDone{}
	r.srv = r.open(st)
	r.runSetup()
	if s, _ := st.Load(); s.Done {
		t.Fatal("store did not fail")
	}
	r.srv = r.open(st)
	if loc := r.do("GET", "/setup", nil).Header().Get("Location"); loc != "/status" || !r.srv.setup.done() {
		t.Fatalf("setup reopened after reboot: %q", loc)
	}
	r.asOther(func() {
		r.post("/setup/restart", url.Values{"secret": {r.card.SetupSecret}})
	})
	if r.srv.setup.st.Owner != ownerNum || r.hooks.finishes != 1 {
		t.Fatalf("setup restarted or Finish re-run (%d)", r.hooks.finishes)
	}
}

// A Finish that fails after the owner channel exists still closes setup,
// and no setup step changes the state once setup is done, even one that
// passed the handler's check first (fourth re-review on #32).
func TestSetupClosesAfterLateFinishErrorAndStaysClosed(t *testing.T) {
	r := newRig(t)
	r.hooks.finishErr = errors.New("owner channel started, then a later step failed")
	r.runSetup()
	if !r.srv.setup.done() {
		t.Fatal("setup open after Finish failed late")
	}
	req := httptest.NewRequest("POST", "/setup/restart", strings.NewReader("secret="+url.QueryEscape(r.card.SetupSecret)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := r.srv.setup.restart(req, "other"); err == nil || r.srv.setup.st.Owner != ownerNum {
		t.Fatalf("restart after done: %v", err)
	}
	r.srv.setup.mu.Lock()
	err := r.srv.setup.save(func(s *SetupState) { s.Codes = false })
	r.srv.setup.mu.Unlock()
	if err != errSetupDone || !r.srv.setup.st.Codes {
		t.Fatalf("step changed setup after done: %v", err)
	}

	// A restart while Finish runs is refused.
	r = newRig(t)
	r.runSetupToAI()
	r.srv.setup.mu.Lock()
	r.srv.setup.finishing = true
	r.srv.setup.mu.Unlock()
	if err := r.srv.setup.restart(req, "other"); err == nil || r.srv.setup.st.Owner != ownerNum {
		t.Fatalf("restart during Finish: %v", err)
	}
}

// The owner can always find the box page: its name is in every page's
// footer, and the contact card links it (WIFI-del-a3).
func TestBoxPageAddressIsShown(t *testing.T) {
	r := newRig(t)
	if !strings.Contains(r.get("/status"), "http://"+DefaultPageName+"/") {
		t.Fatal("no box page name in the footer")
	}
	// Until HTTPS is up the name may not resolve, so the card links the
	// address the phone reached.
	if !strings.Contains(r.get("/box.vcf"), "URL:http://10.42.0.1/") {
		t.Fatal("no reached address in the contact card")
	}
}

// A device is signed out when the session locks.
func TestLockSignsDevicesOut(t *testing.T) {
	r := newRig(t)
	r.runSetup()
	r.startChannel(nil)
	r.post("/unlock", url.Values{"code": {r.code()}})
	r.get("/home")
	if err := r.ch.RequireUnlock(); err != nil {
		t.Fatal(err)
	}
	// No code by text opens a session (CH-14), so none signs it back in.
	r.ch.Handle(context.Background(), ownerNum, r.code())
	if r.ch.SessionUnlocked(r.clock()) {
		t.Fatal("a texted code opened a session")
	}
	if w := r.do("GET", "/home", nil); w.Code != http.StatusSeeOther {
		t.Fatal("device still signed in after the session locked")
	}
}

func TestAllSetTextWithoutPrivateData(t *testing.T) {
	s := AllSetText([]string{"email"}, false)
	if strings.Contains(s, accountExamples["email"]) || strings.Count(s, "PUBLIC ") != 3 {
		t.Fatalf("private tasks suggested without a private-data provider: %q", s)
	}
	if n, gsm := modem.Segments(s); !gsm || n > 3 {
		t.Fatalf("breaks CH-12: %q", s)
	}
}

// The lost-device escape: another phone can start setup over only with the
// card's reset secret (the setup secret); the paired phone can without it.
func TestRestartSetupNeedsTheResetSecretElsewhere(t *testing.T) {
	r := newRig(t)
	r.hooks.progress.Online = true
	page := html.UnescapeString(r.get("/setup"))
	r.srv.OfferText(ownerNum, "PAIR "+regexp.MustCompile(`PAIR%20([A-Z2-9]{8})`).FindStringSubmatch(page)[1])
	r.asOther(func() {
		if !strings.Contains(r.get("/setup"), "Lost that phone?") {
			t.Fatal("no lost-device escape offered")
		}
		r.post("/setup/restart", url.Values{"secret": {"AAAA-BBBB"}})
		if r.srv.setup.st.Owner != ownerNum {
			t.Fatal("restart without the reset secret")
		}
		r.post("/setup/restart", url.Values{"secret": {strings.ToLower(r.card.SetupSecret)}})
		if r.srv.setup.st.Owner != "" {
			t.Fatal("reset secret did not restart setup")
		}
		p := html.UnescapeString(r.get("/setup"))
		code := regexp.MustCompile(`PAIR%20([A-Z2-9]{8})`).FindStringSubmatch(p)[1]
		r.srv.OfferText("+15550000002", "PAIR "+code)
		if !strings.Contains(r.get("/setup"), "otpauth://") {
			t.Fatal("new phone does not continue after restart")
		}
	})
	if strings.Contains(r.get("/setup"), "otpauth://") {
		t.Fatal("old phone still continues after restart")
	}
	// Wrong reset secrets are bounded.
	for i := 0; i < ResetTriesPerHour+1; i++ {
		r.post("/setup/restart", url.Values{"secret": {"WRONG"}})
	}
	r.post("/setup/restart", url.Values{"secret": {r.card.SetupSecret}})
	if r.srv.setup.st.Owner == "" {
		t.Fatal("reset secret accepted past the bound")
	}
}

func TestSetupHelpersRefuseWhatTheyCannotShow(t *testing.T) {
	// #5016: mask, smsLink, otpSecret, printable
	// and phaseText on the inputs each of their checks is there for.
	for n, want := range map[string]string{"": "", "123": "123", "1234": "1234", "+15550000001": "ending 0001"} {
		if got := mask(n); got != want {
			t.Errorf("mask(%q) = %q, want %q", n, got, want)
		}
	}
	if got := smsLink("not a number", "PAIR X"); got != "" {
		t.Errorf("smsLink to a non-number: %q", got)
	}
	secret := strings.Repeat("A", 16)
	if s, ok := otpSecret("otpauth://totp/agentOS?secret=" + secret); !ok || s != secret {
		t.Fatalf("a good link: %q %v", s, ok)
	}
	for _, link := range []string{
		"otpauth://hotp/agentOS?secret=" + secret,
		"javascript:alert(1)//otpauth://totp/?secret=" + secret,
		"otpauth://totp/agentOS?secret=" + secret + "&pad=" + strings.Repeat("x", 512),
		"otpauth://totp/%zz?secret=" + secret,
		"otpauth://totp/agentOS?secret=abc",
	} {
		if s, ok := otpSecret(link); ok || s != "" {
			t.Errorf("otpSecret(%q) = %q, %v", link, s, ok)
		}
	}
	for s, want := range map[string]bool{"sk-ok key~": true, "": true, "a\x00b": false, "tab\there": false, "café": false, "del\x7f": false} {
		if printable(s) != want {
			t.Errorf("printable(%q) != %v", s, want)
		}
	}
	for p, want := range map[string]string{"ready": "ready", "updating": "updating (setup can continue)", "": "starting", "other": "starting"} {
		if got := phaseText(p); got != want {
			t.Errorf("phaseText(%q) = %q, want %q", p, got, want)
		}
	}
}

func TestTheHomeSourceAndReachedHostFailClosed(t *testing.T) {
	// #5016: a box whose own addresses cannot be listed admits
	// no source, and a request with no reached address has no host.
	req := reaching(httptest.NewRequest("GET", "http://10.42.0.1/", nil))
	req.RemoteAddr = phoneIP
	if !homeSource(req) {
		t.Fatal("the phone is not a home source")
	}
	saved := ownAddrs
	ownAddrs = func() ([]netip.Addr, error) { return nil, errors.New("no addresses") }
	ok := homeSource(req)
	ownAddrs = saved
	if ok {
		t.Fatal("a source admitted while the box's own addresses are unknown")
	}
	if h := reachedHost(httptest.NewRequest("GET", "http://10.42.0.1/", nil)); h != "" {
		t.Fatalf("no reached address: %q", h)
	}
	if h := reachedHost(req); h != "10.42.0.1" {
		t.Fatalf("reached host %q", h)
	}
}

func TestSetupStepsRefuseOutOfOrderAndKeepOnlyFreshErrors(t *testing.T) {
	// #5016: a post from a phone with no setup
	// cookie, or over the 16 KiB form cap, does nothing; each step refuses
	// before the step it needs; a typed number's code is shown to that
	// phone; a later success clears an earlier error; and a void code
	// generator is taken on a post too.
	r := newRig(t)
	r.hooks.progress.Online = true
	if w := r.post("/setup/number", url.Values{"number": {"+1 555 000 0001"}}); len(w.Result().Cookies()) != 0 || len(r.hooks.sent) != 0 {
		t.Fatalf("a post with no setup cookie: cookies %v, texts %v", w.Result().Cookies(), r.hooks.sent)
	}
	r.get("/setup")
	r.post("/setup/number", url.Values{"number": {"+1 555 000 0001"}, "pad": {strings.Repeat("p", 17<<10)}})
	if len(r.hooks.sent) != 0 {
		t.Fatalf("a setup form over the 16 KiB cap was read: %v", r.hooks.sent)
	}
	r.post("/setup/codes", url.Values{"code": {"000000"}})
	if e := r.setupErr(); e != "Start this step again." {
		t.Fatalf("codes before pairing: %q", e)
	}
	r.post("/setup/recovery", url.Values{"stored": {"1"}})
	if e := r.setupErr(); e != "Add approval codes first." || r.srv.setup.st.Recovery {
		t.Fatalf("recovery before codes: %q", e)
	}
	r.post("/setup/host", url.Values{})
	if e := r.setupErr(); e != "Finish the earlier steps first." || r.hooks.trusted != nil {
		t.Fatalf("host before recovery: %q", e)
	}
	r.post("/setup/number", url.Values{"number": {"+1 555 000 0001"}})
	if p := html.UnescapeString(r.get("/setup")); !strings.Contains(p, "Code texted to "+ownerNum) {
		t.Fatalf("the typed number's code form: %s", p)
	}
	r.asOther(func() {
		if p := r.get("/setup"); strings.Contains(p, "Code texted to") {
			t.Fatalf("another phone sees the typed number's code form: %s", p)
		}
	})

	r = newRig(t)
	r.runSetupToHost()
	r.post("/setup/recovery", url.Values{})
	r.post("/setup/host", url.Values{})
	if r.hooks.trusted == nil {
		t.Fatal("host step did not run")
	}
	if e := r.setupErr(); e != "" {
		t.Fatalf("an error a later success replaced is still shown: %q", e)
	}

	r = newRig(t)
	r.runSetupToHost()
	r.srv.cfg.CodesVoid = &CodesVoid{}
	r.srv.cfg.CodesVoid.Set()
	r.post("/setup/host", url.Values{})
	if r.hooks.trusted != nil || r.srv.setup.st.Codes {
		t.Fatalf("a post passed a void code generator: trusted %v, codes %v", r.hooks.trusted, r.srv.setup.st.Codes)
	}
}

func TestSetupStopsWhenItCannotMakeACookieOrACode(t *testing.T) {
	// #5016: the setup page with too little
	// randomness for its cookie, then for its pairing code, says so and
	// shows no pairing code.
	for n, want := range map[int]string{32: "Setup could not start. Reload the page.", 64: "Setup could not start this step. Reload the page."} {
		s, err := New(Config{Page: testPage(), Hooks: &fakeHooks{progress: Progress{Online: true}}, Store: &MemStore{},
			Rand: strings.NewReader(strings.Repeat("r", n))})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("GET", "http://10.42.0.1/setup", nil)
		req.RemoteAddr = phoneIP
		w := httptest.NewRecorder()
		s.ServeHTTP(w, reaching(req))
		if w.Code != 500 || strings.TrimSpace(w.Body.String()) != want {
			t.Errorf("%d random bytes: %d %q", n, w.Code, w.Body.String())
		}
	}
}

func TestPairingVoidsOtherCodesAndKeepsAtMostEightPhones(t *testing.T) {
	// #5016: the oldest phone's pairing code goes once
	// maxPairDevices phones hold one; a pairing voids every other pending
	// code; a pairing the store cannot save is not claimed.
	r := newRig(t)
	r.hooks.progress.Online = true
	codeRe := regexp.MustCompile(`PAIR%20([A-Z2-9]{8})`)
	first := codeRe.FindStringSubmatch(r.get("/setup"))
	jar := r.jar
	for i := 0; i < maxPairDevices; i++ {
		r.jar, _ = cookiejar.New(nil)
		if codeRe.FindStringSubmatch(r.get("/setup")) == nil {
			t.Fatal("no pairing code")
		}
	}
	r.jar = jar
	if first == nil {
		t.Fatal("no pairing code")
	}
	if reply, ok := r.srv.OfferText(ownerNum, "PAIR "+first[1]); !ok || reply != "" || r.srv.setup.st.Owner != "" {
		t.Fatalf("the oldest phone's code still pairs: %q %v", reply, ok)
	}
	if n, m := len(r.srv.setup.pair), len(r.srv.setup.pairOrder); n != maxPairDevices || m != maxPairDevices {
		t.Fatalf("%d pairing codes held, %d in their order", n, m)
	}
	r.post("/setup/number", url.Values{"number": {"+1 555 000 0002"}})
	if reply, ok := r.srv.OfferText(ownerNum, "PAIR "+r.card.SetupCode); !ok || !strings.HasPrefix(reply, "agentOS is running on") {
		t.Fatalf("pairing: %q", reply)
	}
	if u := r.srv.setup; len(u.pair) != 0 || len(u.pairOrder) != 0 || u.numCode != "" || u.numTo != "" || u.numDevice != "" {
		t.Fatalf("codes left after pairing: %d %d %q %q %q", len(u.pair), len(u.pairOrder), u.numCode, u.numTo, u.numDevice)
	}

	r = newRig(t)
	r.hooks.progress.Online = true
	r.srv = r.open(FileStore{Path: t.TempDir() + "/gone/setup.json"})
	if reply, ok := r.srv.OfferText(ownerNum, "PAIR "+r.card.SetupCode); !ok || reply != "Could not save your number. Try again." {
		t.Fatalf("a pairing the store refused: %q %v", reply, ok)
	}
}

func TestTheAIStepRefreshesOnlyWhileTheUpdateRuns(t *testing.T) {
	// #5016: the AI step reloads itself until the first-boot
	// update is done.
	r := newRig(t)
	r.runSetupToHost()
	r.post("/setup/host", url.Values{})
	if p := r.get("/setup"); !strings.Contains(p, `<meta http-equiv="refresh" content="10">`) {
		t.Fatalf("no refresh while updating: %s", p)
	}
	r.hooks.mu.Lock()
	r.hooks.progress = Progress{Phase: "ready", Updated: true, Online: true}
	r.hooks.mu.Unlock()
	if p := r.get("/setup"); strings.Contains(p, `http-equiv="refresh"`) {
		t.Fatalf("a refresh after the update: %s", p)
	}
}

func TestTheNumberStepTextsAtMostThreeCodesAnHourAndNoneItCannotMake(t *testing.T) {
	// #5018: the typed-number step's hourly text bound counts each code
	// sent, frees itself after an hour, and a code it cannot make is
	// not texted.
	r := newRig(t)
	r.hooks.progress.Online = true
	r.get("/setup")
	num := url.Values{"number": {"+1 555 000 0001"}}
	for i := 0; i < NumberTextsPerHour; i++ {
		r.post("/setup/number", num)
	}
	if n := len(r.hooks.sent); n != NumberTextsPerHour {
		t.Fatalf("%d codes texted, want %d", n, NumberTextsPerHour)
	}
	r.post("/setup/number", num)
	if e, n := r.setupErr(), len(r.hooks.sent); !strings.HasPrefix(e, "Too many codes sent.") || n != NumberTextsPerHour {
		t.Fatalf("over the bound: %q, %d texts", e, n)
	}
	r.advance(time.Hour + time.Minute)
	r.post("/setup/number", num)
	if e, n := r.setupErr(), len(r.hooks.sent); e != "" || n != NumberTextsPerHour+1 {
		t.Fatalf("an hour later: %q, %d texts", e, n)
	}
	r.advance(time.Hour + time.Minute)
	r.srv.cfg.Rand = strings.NewReader("")
	r.post("/setup/number", num)
	if e, n := r.setupErr(), len(r.hooks.sent); e == "" || n != NumberTextsPerHour+1 {
		t.Fatalf("no randomness for the code: %q, %d texts", e, n)
	}
}

func TestRestartRefusesOnceDoneWaitsForPairingAndClearsEveryCode(t *testing.T) {
	// #5018: restart before pairing does nothing; once setup is done it
	// changes nothing, not even the wrong-secret count; wrong secrets
	// count for an hour only; and a restart drops every code and sign-in
	// the page held.
	post := func(secret string) *http.Request {
		req := httptest.NewRequest("POST", "/setup/restart", strings.NewReader("secret="+url.QueryEscape(secret)))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req
	}
	r := newRig(t)
	u := r.srv.setup
	gen := u.gen
	if err := u.restart(post(""), "other"); err != nil || u.gen != gen || len(u.resets) != 0 {
		t.Fatalf("a restart before pairing: %v, gen %d, resets %d", err, u.gen, len(u.resets))
	}

	r.runSetupToHost()
	for i := 0; i < ResetTriesPerHour; i++ {
		u.restart(post("wrong"), "other")
	}
	if err := u.restart(post("wrong"), "other"); err == nil || !strings.HasPrefix(err.Error(), "Too many tries.") {
		t.Fatalf("over the bound: %v", err)
	}
	r.advance(time.Hour + time.Minute)
	if err := u.restart(post("wrong"), "other"); err == nil || !strings.HasPrefix(err.Error(), "That reset secret did not match.") {
		t.Fatalf("an hour later: %v", err)
	}
	u.mu.Lock()
	u.pair["x"], u.pairOrder = "ABCDEFGH", append(u.pairOrder, "x")
	u.claimCode, u.numCode, u.numTo, u.numDevice = "claim", "123456", "+15550000002", "x"
	d := [3]string{"https://example.invalid/device", "WXYZ-1234", "Example"}
	u.device["anthropic"], u.parked["openai"], u.lapsed["codex"], u.answer["ai-key openai"] = d, d, d, true
	dev := u.st.Device
	u.mu.Unlock()
	if err := u.restart(post(""), dev); err != nil {
		t.Fatal(err)
	}
	if len(u.pair)+len(u.pairOrder)+len(u.device)+len(u.parked)+len(u.lapsed)+len(u.answer) != 0 ||
		u.claimCode+u.numCode+u.numTo+u.numDevice != "" || u.st.Owner != "" {
		t.Fatalf("left after a restart: pair %v %v, codes %q %q %q %q, device %v %v %v, answers %v",
			u.pair, u.pairOrder, u.claimCode, u.numCode, u.numTo, u.numDevice, u.device, u.parked, u.lapsed, u.answer)
	}

	r = newRig(t)
	u = r.srv.setup
	r.runSetupToHost()
	u.mu.Lock()
	u.st.Done = true
	u.mu.Unlock()
	if err := u.restart(post("wrong"), "other"); err != errSetupDone || len(u.resets) != 0 {
		t.Fatalf("a restart once done: %v, resets %d", err, len(u.resets))
	}
}

func TestClearingOneHeldAnswerKeepsTheOthers(t *testing.T) {
	// #5018: holdLocked copies every other provider's hold.
	r := newRig(t)
	u := r.srv.setup
	yes := true
	u.mu.Lock()
	u.holdLocked("anthropic", &yes)
	u.holdLocked("openai", &yes)
	u.holdLocked("openai", nil)
	held := u.st.Unsaved
	u.mu.Unlock()
	if len(held) != 1 || !held["anthropic"] {
		t.Fatalf("held after clearing one: %v", held)
	}
}

func TestABusySignInKeepsTheOwnersUntickedAnswer(t *testing.T) {
	// #5018: a sign-in the provider says still waits, and this page did
	// not start, keeps the owner's answer on the form.
	r := newRig(t)
	r.runSetupToAI()
	r.hooks.mu.Lock()
	r.hooks.deviceErr = ErrSignInBusy
	r.hooks.mu.Unlock()
	r.post("/setup/ai-device", url.Values{"provider": {"anthropic"}})
	page := r.get("/setup")
	if !strings.Contains(page, "still waiting") {
		t.Fatalf("no busy message: %s", page)
	}
	if f := setupForms(t, page)["ai-device anthropic"]; !strings.Contains(f, `name="private" value="1">`) || strings.Contains(f, "checked") {
		t.Fatalf("the owner's unticked box came back ticked:\n%s", f)
	}
}

func TestAFinishWhoseDoneSaveFailsClosesSetupAtOnce(t *testing.T) {
	// #5018: setup is closed in memory as soon as Finish ran, even when
	// the store refuses Done.
	r := newRig(t)
	r.srv = r.open(&failDone{})
	r.runSetup()
	if !r.srv.setup.done() || r.hooks.finishes != 1 {
		t.Fatalf("done %v after %d finishes", r.srv.setup.done(), r.hooks.finishes)
	}
}

func TestAFailedCardRerunSendsSetupBackToTheCardStepAtOnce(t *testing.T) {
	// #5018: the finish whose card rerun failed says the card was not
	// made and reopens the recovery step itself, before any page load
	// retries it.
	cr := newCardRig(t)
	cr.toCard()
	cr.get("/setup/card")
	w, g := cr.answers()
	cr.post("/setup/card", url.Values{"word": {w}, "group": {g}})
	cr.hooks.mu.Lock()
	cr.hooks.refuseFinish = func() error {
		if err := cr.step.Again(func() error { return errors.New("vault busy") }); err != nil {
			return err
		}
		return ErrCardAgain
	}
	cr.hooks.connected = true
	cr.hooks.progress = Progress{Phase: "ready", Updated: true, Online: true}
	cr.hooks.mu.Unlock()
	cr.post("/setup/recovery", url.Values{"stored": {"1"}})
	cr.post("/setup/host", url.Values{})
	u := cr.srv.setup
	u.mu.Lock()
	msg, recovery := u.err[u.st.Device], u.st.Recovery
	u.mu.Unlock()
	if msg != cardNotMade || recovery {
		t.Fatalf("after a failed rerun: %q, recovery %v", msg, recovery)
	}
}

func TestTheCardPageShowsTheCardOnceAndAWrongAnswersRetry(t *testing.T) {
	// #5018: a GET of the card page is the display's page alone, and
	// leaves a voided code generator for the confirm to take; a confirm
	// that does not match shows the display's retry page.
	cr := newCardRig(t)
	cr.toCard()
	cr.srv.cfg.CodesVoid = &CodesVoid{}
	cr.srv.cfg.CodesVoid.Set()
	page := cr.get("/setup/card")
	if n := strings.Count(page, "<!doctype html>"); n != 1 || !cr.cardText(page) {
		t.Fatalf("the card page holds %d pages, card shown %v", n, cr.cardText(page))
	}
	if !cr.srv.setup.st.Codes || cr.srv.setup.st.ReplaceCodes {
		t.Fatal("a GET of the card page took the voided code generator")
	}
	cr.srv.cfg.CodesVoid = nil
	rec := cr.do("POST", "/setup/card", url.Values{"word": {"wrong"}, "group": {"0000"}})
	if rec.Code != 422 || !strings.Contains(html.UnescapeString(rec.Body.String()), "That did not match your card.") {
		t.Fatalf("a wrong confirm: %d %q", rec.Code, rec.Body.String())
	}
}
