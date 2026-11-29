package localui

// REQ: REC-4, CH-21, STO-2

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ghbmrk/agentos/broker/card"
)

// revLowWaiting starts session A's rotation from the page and returns its
// display, its ID and its confirm form.
func revLowWaiting(t *testing.T, x *wireRig) (*card.Display, string, url.Values) {
	t.Helper()
	x.start(t, url.Values{"parts": {"recovery"}, "recovery": {"SYNTH-RK"}})
	return x.r.Display(), x.v.begun[0].ID, x.group()
}

// revLowKept checks that A's display is still the waiting one, served to
// A, that the vault saw no cancel of A's ID, and that A's confirm commits
// it under its own ID.
func revLowKept(t *testing.T, x *wireRig, d *card.Display, id string, form url.Values) {
	t.Helper()
	if x.r.Display() != d {
		t.Fatal("a refused start replaced the waiting card")
	}
	for _, c := range x.v.cancelIDs {
		if c == id {
			t.Fatalf("a refused start cancelled the waiting rotation %s", id)
		}
	}
	if p := x.get("/rotate/card"); !strings.Contains(p, form.Get("group")) {
		t.Fatal("the starter lost its waiting card")
	}
	if w := x.post("/rotate/card", form); w.Header().Get("Location") != "/rotate/done" {
		t.Fatalf("the starter's confirm: %d %s %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	if n := len(x.v.commitIDs); n != 1 || x.v.commitIDs[0] != id {
		t.Fatalf("commits %v, want %s", x.v.commitIDs, id)
	}
}

// #4402 finding 5: a second signed-in session whose start the vault
// process refuses (wrong code, wrong key) leaves the first session's
// unconfirmed card waiting and confirmable.
func TestRefusedStartKeepsWaitingCard(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusConflict, http.StatusBadRequest} {
		x := newWireRig(t)
		d, id, form := revLowWaiting(t, x)
		x.v.beginErr = &VaultError{status, "synthetic refusal"}
		x.asOther(func() {
			x.signIn()
			if w := x.post("/rotate/", url.Values{"parts": {"recovery"}, "code": {"000000"}}); w.Code != status {
				t.Fatalf("refused start: %d", w.Code)
			}
		})
		x.v.beginErr = nil
		if len(x.v.begun) != 2 {
			t.Fatalf("begins %d", len(x.v.begun))
		}
		revLowKept(t, x, d, id, form)
	}
}

// An ambiguous begin (no answer, or a vault failure) cancels its own ID as
// before, and keeps the waiting card: if the vault did replace it, its
// commit answers gone and the display says start again.
func TestAmbiguousStartKeepsWaitingCard(t *testing.T) {
	x := newWireRig(t)
	d, id, form := revLowWaiting(t, x)
	x.v.beginErr = &VaultError{http.StatusBadGateway, "internal error"}
	if err := x.r.Start(context.Background(), RotationBegin{Code: "000000", Parts: card.Parts{Setup: true}, Starter: "other"}); err == nil {
		t.Fatal("start succeeded")
	}
	x.v.beginErr = nil
	if b := x.v.begun[1].ID; len(x.v.cancelIDs) != 1 || x.v.cancelIDs[0] != b {
		t.Fatalf("cancels %v, want the ambiguous begin %s", x.v.cancelIDs, b)
	}
	revLowKept(t, x, d, id, form)
}

// A post from a session that is not signed in never reaches the vault and
// leaves the waiting card.
func TestUnsignedStartKeepsWaitingCard(t *testing.T) {
	x := newWireRig(t)
	d, id, form := revLowWaiting(t, x)
	x.asOther(func() {
		if w := x.post("/rotate/", url.Values{"parts": {"recovery"}, "recovery": {"SYNTH-RK"}}); w.Code == http.StatusSeeOther && w.Header().Get("Location") == "/rotate/card" {
			t.Fatal("an unsigned session started a rotation")
		}
	})
	if len(x.v.begun) != 1 {
		t.Fatalf("an unsigned start reached the vault: %d begins", len(x.v.begun))
	}
	revLowKept(t, x, d, id, form)
}

// An authorized start by a second session replaces the waiting card: A's
// display is discarded and its ID cancelled, and the new one is served to
// its own starter only.
func TestAuthorizedStartReplacesWaitingCard(t *testing.T) {
	x := newWireRig(t)
	d, id, form := revLowWaiting(t, x)
	var group string
	x.asOther(func() {
		x.signIn()
		x.start(t, url.Values{"parts": {"recovery"}, "recovery": {"SYNTH-RK"}})
		group = x.group().Get("group")
		if p := x.get("/rotate/card"); !strings.Contains(p, group) {
			t.Fatal("the new starter is not served its card")
		}
	})
	if x.r.Display() == d {
		t.Fatal("an authorized start kept the old card")
	}
	if len(x.v.cancelIDs) != 1 || x.v.cancelIDs[0] != id {
		t.Fatalf("cancels %v, want the replaced %s", x.v.cancelIDs, id)
	}
	if w := x.do("GET", "/rotate/card", nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/home" {
		t.Fatalf("the replaced starter reached the new card: %d %s", w.Code, w.Header().Get("Location"))
	}
	if err := d.ConfirmAnswers(card.Answers{Group: form.Get("group")}); err == nil {
		t.Fatal("the replaced card still confirms")
	}
	if len(x.v.commitIDs) != 0 {
		t.Fatalf("the replaced card committed %v", x.v.commitIDs)
	}
}

// blockedNamed is fakeHooks with FinishNamed: the first finish signals
// entered and waits for release, as a slow agentosd does, then each
// records the names it committed.
type blockedNamed struct {
	*fakeHooks
	mu               sync.Mutex
	names            []Names
	entered, release chan struct{}
}

func (b *blockedNamed) FinishNamed(owner string, names Names) error {
	b.mu.Lock()
	first := len(b.names) == 0 && b.entered != nil
	b.mu.Unlock()
	if first {
		close(b.entered)
		<-b.release
	}
	if err := b.Finish(owner); err != nil {
		return err
	}
	b.mu.Lock()
	b.names = append(b.names, names)
	b.mu.Unlock()
	return nil
}

// finishSteps posts the steps after the names screen, which end in a
// finish, without failing the test from another goroutine.
func (r *rig) finishSteps() {
	r.post("/setup/host", url.Values{})
	r.hooks.mu.Lock()
	r.hooks.progress = Progress{Phase: "ready", Updated: true, Online: true}
	r.hooks.mu.Unlock()
	r.post("/setup/ai-key", url.Values{"provider": {"anthropic"}, "key": {apiCanary}, "private": {"1"}})
}

// #4402 finding 14 (CH-21): a name saved from a second tab while setup
// finishes would be stored but never committed, so it is refused visibly
// and nothing is saved; the finish commits the names it read.
func TestNameRefusedWhileFinishing(t *testing.T) {
	r := newRig(t)
	h := &blockedNamed{fakeHooks: r.hooks, entered: make(chan struct{}), release: make(chan struct{})}
	r.via = h
	r.srv = r.open(&MemStore{})
	r.toNames()
	r.post("/setup/name", url.Values{"name": {"Zoë O'Neil"}, "owner_name": {"Mark Jones"}})
	done := make(chan struct{})
	go func() { defer close(done); r.finishSteps() }()
	<-h.entered
	r.post("/setup/name", url.Values{"name": {"Dave Smith"}, "owner_name": {"Mark Jones"}})
	if e := html.UnescapeString(r.setupErr()); !strings.Contains(e, "Setup is finishing") {
		t.Errorf("a name during the finish: error %q", e)
	}
	r.srv.setup.mu.Lock()
	name := r.srv.setup.st.Name
	r.srv.setup.mu.Unlock()
	if name != "Zoë O'Neil" {
		t.Errorf("a name during the finish was stored: %q", name)
	}
	close(h.release)
	<-done
	if len(h.names) != 1 || h.names[0] != (Names{Box: "Zoë O'Neil", Owner: "Mark Jones"}) {
		t.Fatalf("finished with %+v", h.names)
	}
	if !r.srv.setup.done() {
		t.Fatal("setup did not finish")
	}
	// After the finish the names are committed: a late post changes
	// nothing, even one that passed the done check before the finish ended.
	r.post("/setup/name", url.Values{"name": {"Dave Smith"}})
	late := httptest.NewRequest("POST", "/setup/name", strings.NewReader(url.Values{"name": {"Dave Smith"}}.Encode()))
	late.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.srv.setup.mu.Lock()
	device := r.srv.setup.st.Device
	r.srv.setup.mu.Unlock()
	if err := r.srv.setup.name(late, device); err != errSetupDone {
		t.Errorf("a name after the finish: %v", err)
	}
	r.srv.setup.mu.Lock()
	name = r.srv.setup.st.Name
	r.srv.setup.mu.Unlock()
	if name != "Zoë O'Neil" {
		t.Errorf("a name after the finish was stored: %q", name)
	}
}

// A finish that fails leaves setup open: a name saved then is the one the
// retried finish commits.
func TestNameAfterFailedFinishCommits(t *testing.T) {
	r := newRig(t)
	h := &blockedNamed{fakeHooks: r.hooks}
	r.via = h
	r.srv = r.open(&MemStore{})
	r.toNames()
	r.post("/setup/name", url.Values{"name": {"Zoë O'Neil"}})
	refuse := true
	r.hooks.refuseFinish = func() error {
		if refuse {
			return errSynthFinish
		}
		return nil
	}
	r.finishSteps()
	if r.srv.setup.done() || len(h.names) != 0 {
		t.Fatalf("a refused finish finished: %+v", h.names)
	}
	refuse = false
	// The name's post runs the finish again once it is saved.
	r.post("/setup/name", url.Values{"name": {"Dave Smith"}})
	if len(h.names) != 1 || h.names[0].Box != "Dave Smith" {
		t.Fatalf("the retried finish committed %+v", h.names)
	}
}

var errSynthFinish = &VaultError{http.StatusServiceUnavailable, "synthetic finish failure"}

// shrinkDriver runs shrinkJS (the file named by argv[2]) in a stub DOM for
// each case of #4402 finding 15, and exits non-zero on the first wrong
// outcome. A photo's bitmap resolves when the case says; a converted
// file carries the canvas width it was drawn at, so each case can tell
// whose conversion the form holds.
const shrinkDriver = `
const fs = require("fs"), vm = require("vm");
const script = fs.readFileSync(process.argv[2], "utf8");
const flush = async () => { for (let i = 0; i < 20; i++) await new Promise(r => setImmediate(r)); };
function rig() {
  const pend = new Map();
  const btn = { disabled: false };
  const f = { files: [], form: { querySelector: () => btn }, addEventListener(t, fn) { this.change = fn; } };
  const sb = {
    document: {
      getElementById: id => id === "photo" ? f : null,
      createElement: () => ({ width: 0, height: 0, getContext: () => ({ drawImage() {} }),
        toBlob(cb) { cb({ w: this.width }); } }),
    },
    createImageBitmap: file => new Promise((ok, no) => pend.set(file.name, { ok, no })),
    DataTransfer: class { constructor() { this.list = []; this.items = { add: x => this.list.push(x) }; } get files() { return this.list; } },
    File: class { constructor(parts, name) { this.blob = parts[0]; this.name = name; } },
  };
  sb.window = sb;
  vm.runInNewContext(script, sb);
  return {
    btn, f,
    pick(name) { f.files = name ? [{ name }] : []; f.change(); },
    decode(name, w, h) { pend.get(name).ok({ width: w, height: h, close() {} }); },
    fail(name) { pend.get(name).no(new Error("synthetic decode error")); },
  };
}
const fail = msg => { console.error(msg); process.exit(1); };
const holds = (r, w) => r.f.files.length === 1 && r.f.files[0].blob && r.f.files[0].blob.w === w;
(async () => {
  // Newer finishes first: the older completion neither replaces it nor matters.
  let r = rig();
  r.pick("p1"); r.pick("p2");
  r.decode("p2", 5000, 5000); await flush();
  if (!holds(r, 3464) || r.btn.disabled) fail("newer first: file or Next wrong after the newer run");
  r.decode("p1", 4000, 3500); await flush();
  if (!holds(r, 3464) || r.btn.disabled) fail("newer first: the older run replaced the newer photo");
  // Older finishes first: Next stays off and the file stays the newer pick.
  r = rig();
  r.pick("p1"); r.pick("p2");
  r.decode("p1", 4000, 3500); await flush();
  if (!r.btn.disabled) fail("older first: Next enabled while the newer photo converts");
  if (r.f.files.length !== 1 || r.f.files[0].name !== "p2") fail("older first: the older run replaced the newer pick");
  r.decode("p2", 5000, 5000); await flush();
  if (!holds(r, 3464) || r.btn.disabled) fail("older first: the newer run did not land");
  // Cleared while converting: Next on, nothing replaced.
  r = rig();
  r.pick("p1"); r.pick("");
  if (r.btn.disabled) fail("clear: Next still off");
  r.decode("p1", 4000, 3500); await flush();
  if (r.f.files.length !== 0 || r.btn.disabled) fail("clear: an older run replaced a cleared selection");
  // A decode error sends the photo unchanged.
  r = rig();
  r.pick("p1"); r.fail("p1"); await flush();
  if (r.f.files.length !== 1 || r.f.files[0].name !== "p1" || r.btn.disabled) fail("decode error: file or Next wrong");
  // A small photo is kept as picked.
  r = rig();
  r.pick("p1"); r.decode("p1", 3000, 3000); await flush();
  if (r.f.files.length !== 1 || r.f.files[0].name !== "p1" || r.btn.disabled) fail("small photo: file or Next wrong");
})().catch(e => fail(String(e)));
`

// #4402 finding 15 (STO-2): reselecting a photo before a large one's
// conversion ends neither lets the older completion replace the newer
// photo nor turns Next on early; clearing and decode errors keep the
// fallback. Run in Node, as pagejs_test.go runs the enrolment script;
// CI has Node, so there a missing node fails rather than skips.
func TestShrinkScriptGenerations(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is required in CI")
		}
		t.Skip("no node")
	}
	dir := t.TempDir()
	js, drv := filepath.Join(dir, "shrink.js"), filepath.Join(dir, "driver.js")
	if err := os.WriteFile(js, []byte(shrinkJS), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(drv, []byte(shrinkDriver), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, drv, js).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
