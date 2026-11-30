package localui

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/card"
	"github.com/ghbmrk/agentos/broker/firstboot"
	"github.com/ghbmrk/agentos/broker/localapi"
)

// REQ: CH-6, CH-7, CH-9, CLK-9

// MUT-kill-localui-8 (#6772): checks that kill the mutgate survivors in
// homekit.go, connect.go and keepersetup.go. The handlers are called
// directly on a bare Server (k9Server, k9Serve), so the lines these tests
// run are the handlers' own and render's, not a whole set-up box's. They
// run as subtests of TestKeeperSetupSpeaksTakeFactors, which runs no box
// either: a new top-level test changes localui's run list, and with
// forget.go's init mutgate then reads every localui test as changed.
func localui8Kills(t *testing.T) {
	t.Run("homekitTexts", k8HomeKitTexts)
	t.Run("homekitCode", k8HomeKitCode)
	t.Run("homekitPage", k8HomeKitPage)
	t.Run("connectValidate", k8ConnectValidate)
	t.Run("connectPage", k8ConnectPage)
	t.Run("beginTexts", k8BeginTexts)
	t.Run("keeperDeadline", k8KeeperDeadline)
	t.Run("handOff", k8HandOff)
	t.Run("keeperCancels", k8KeeperCancels)
}

// Each refusal has its own wording, and none is the fallback's.
func k8HomeKitTexts(t *testing.T) {
	other := homekitText(errors.New("socket closed"))
	want := map[string]string{
		localapi.ErrHomeKitApproval: "That approval code didn",
		localapi.ErrHomeKitCode:     "The thermostat refused that HomeKit code.",
		localapi.ErrHomeKitReset:    "The thermostat won",
		localapi.ErrHomeKitRefused:  "the name is in use",
		localapi.ErrHomeKitUnknown:  "No thermostat has that name.",
		localapi.ErrBadArgs:         "Fill in every field, then try again.",
		localapi.ErrLimited:         "Too many tries.",
		localapi.ErrUnauthorized:    "Your sign-in ended.",
	}
	for code, w := range want {
		if got := homekitText(Refused(code)); got == other || !strings.Contains(got, w) {
			t.Errorf("%s reads %q, want %q", code, got, w)
		}
	}
}

// A code that is not 8 digits is refused, never cut into XXX-XX-XXX.
func k8HomeKitCode(t *testing.T) {
	for _, bad := range []string{"abcdefgh", "1234-567", "123456789"} {
		if got, ok := homekitCode(bad); ok || got != "" {
			t.Errorf("homekitCode(%q) = %q, %v", bad, got, ok)
		}
	}
	if got, ok := homekitCode("111 22-333"); !ok || got != "111-22-333" {
		t.Errorf("homekitCode = %q, %v", got, ok)
	}
	list := localapi.HomeKitList{Listed: []localapi.HomeKitListed{{Device: "enf-dev-7", Unpaired: true}}}
	f := url.Values{"step": {"connect"}, "name": {"hall"}, "device": {"enf-dev-7"}, "homekit_code": {"abcdefgh"}}
	if c, ok := formHomeKitChange(f, list); ok || c.HomeKitCode != "" {
		t.Errorf("a bad HomeKit code read as %+v, %v", c, ok)
	}
}

// k8HomeKit is agentosd's HomeKit ops for the bare page: each list call
// answers the next of lists (the last repeats) with the matching error,
// and each change answers change; ctxs keeps every context it was given.
type k8HomeKit struct {
	mu      sync.Mutex
	lists   []localapi.HomeKitList
	errs    []error
	calls   int
	done    localapi.HomeKitDone
	change  error
	changes []localapi.HomeKitChange
	ctxs    []context.Context
}

func (f *k8HomeKit) HomeKit(ctx context.Context, _ string) (localapi.HomeKitList, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctxs = append(f.ctxs, ctx)
	i := min(f.calls, len(f.lists)-1)
	f.calls++
	var err error
	if i < len(f.errs) {
		err = f.errs[i]
	}
	return f.lists[i], err
}

func (f *k8HomeKit) HomeKitChange(ctx context.Context, c localapi.HomeKitChange) (localapi.HomeKitDone, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctxs = append(f.ctxs, ctx)
	f.changes = append(f.changes, c)
	return f.done, f.change
}

func k8List(names ...string) localapi.HomeKitList {
	l := localapi.HomeKitList{Listed: []localapi.HomeKitListed{{Device: "enf-dev-7", Addr: "192.168.1.51:51826", Unpaired: true}}}
	for _, n := range names {
		l.Devices = append(l.Devices, localapi.HomeKitDevice{Name: n, Type: "thermostat", Key: "a1b2c3d4", State: "open"})
	}
	return l
}

func k8HomeKitPage(t *testing.T) {
	serve := func(fh *k8HomeKit, method, path string, form url.Values) *k9Writer {
		return k9Serve(k9Server(Config{HomeKit: fh}).homekitPage, method, path, form)
	}
	one := func(t *testing.T, w *k9Writer, code int) string {
		t.Helper()
		// A page is rendered with no explicit status; an error is one
		// status and no page.
		heads, pages := 1, 0
		if code == http.StatusOK {
			heads, pages = 0, 1
		}
		if w.Code != code || w.heads != heads || w.pages() != pages {
			t.Fatalf("status %d (want %d), %d headers, %d pages: %s", w.Code, code, w.heads, w.pages(), w.Body)
		}
		return w.Body.String()
	}
	disconnect := url.Values{"step": {"disconnect"}, "name": {"hall"}, "confirm": {"1"}}

	t.Run("pathBelow", func(t *testing.T) {
		fh := &k8HomeKit{lists: []localapi.HomeKitList{k8List("hall")}}
		one(t, serve(fh, http.MethodGet, "/x", nil), http.StatusNotFound)
	})
	t.Run("getShowsListError", func(t *testing.T) {
		fh := &k8HomeKit{lists: []localapi.HomeKitList{k8List("hall")}, errs: []error{Refused(localapi.ErrUnauthorized)}}
		w := serve(fh, http.MethodGet, "/", nil)
		if b := one(t, w, http.StatusOK); !strings.Contains(b, "Your sign-in ended.") || w.Header().Get("Allow") != "" {
			t.Fatalf("GET: %s", b)
		}
		if err := fh.ctxs[0].Err(); err == nil {
			t.Fatal("the page's context outlives the request")
		}
	})
	t.Run("otherMethod", func(t *testing.T) {
		fh := &k8HomeKit{lists: []localapi.HomeKitList{k8List("hall")}}
		w := serve(fh, http.MethodPut, "/", disconnect)
		one(t, w, http.StatusMethodNotAllowed)
		if w.Header().Get("Allow") != "GET, POST" || len(fh.changes) != 0 {
			t.Fatalf("PUT: Allow %q, %d changes", w.Header().Get("Allow"), len(fh.changes))
		}
	})
	t.Run("bigBody", func(t *testing.T) {
		fh := &k8HomeKit{lists: []localapi.HomeKitList{k8List("hall")}}
		one(t, serve(fh, http.MethodPost, "/", k9Big(url.Values{"step": {"disconnect"}, "name": {"hall"}, "confirm": {"1"}})), http.StatusBadRequest)
		if len(fh.changes) != 0 {
			t.Fatal("a body past the bound reached the clerk")
		}
	})
	t.Run("badForm", func(t *testing.T) {
		fh := &k8HomeKit{lists: []localapi.HomeKitList{k8List("hall")}}
		b := one(t, serve(fh, http.MethodPost, "/", url.Values{"step": {"disconnect"}, "name": {"nobody"}}), http.StatusOK)
		if !strings.Contains(b, "Fill in every field") {
			t.Fatalf("bad form: %s", b)
		}
		b = one(t, serve(fh, http.MethodPost, "/", url.Values{"step": {"connect"}, "name": {"den"}, "device": {"enf-dev-7"}, "homekit_code": {"12"}}), http.StatusOK)
		if !strings.Contains(b, "A HomeKit code is 8 digits") {
			t.Fatalf("bad HomeKit code: %s", b)
		}
	})
	t.Run("changeRefused", func(t *testing.T) {
		fh := &k8HomeKit{lists: []localapi.HomeKitList{k8List("hall")}, change: Refused(localapi.ErrHomeKitUnknown)}
		b := one(t, serve(fh, http.MethodPost, "/", disconnect), http.StatusOK)
		if !strings.Contains(b, "No thermostat has that name.") || strings.Contains(b, "Done.") || fh.calls != 1 {
			t.Fatalf("refused change (%d lists): %s", fh.calls, b)
		}
	})
	t.Run("changeDone", func(t *testing.T) {
		// The first list failed but still named hall; after the change the
		// page shows the fresh list and no stale error.
		fh := &k8HomeKit{lists: []localapi.HomeKitList{k8List("hall"), k8List("attic")}, errs: []error{errors.New("slow")}}
		b := one(t, serve(fh, http.MethodPost, "/", disconnect), http.StatusOK)
		if !strings.Contains(b, "Done.") || !strings.Contains(b, "attic") || strings.Contains(b, `class="err"`) || len(fh.changes) != 1 {
			t.Fatalf("done: %s", b)
		}
	})
}

func k8ConnectValidate(t *testing.T) {
	ok := ConnectDeclaration{ID: "mail", Name: "Mail", AppName: "app", ConsentHost: "accounts.example.com",
		Uses: []ConnectUse{{ID: "watch", Name: "Watch", Gets: []string{"headers"}}, {ID: "sort", Name: "Sort", Gets: []string{"mail"}}}}
	if err := ok.validate(); err != nil {
		t.Fatal(err)
	}
	dup := ok
	dup.Uses = []ConnectUse{ok.Uses[0], ok.Uses[0]}
	bare := ok
	bare.Uses = []ConnectUse{ok.Uses[0], {ID: "sort", Name: "Sort"}}
	for name, d := range map[string]ConnectDeclaration{"duplicate use": dup, "use without gets": bare} {
		if d.validate() == nil {
			t.Errorf("%s validated", name)
		}
	}
}

// k8Accounts is the clerks' sign-in for the bare page; it keeps each
// context it was given.
type k8Accounts struct {
	fakeAccounts
	ctxs []context.Context
}

func (f *k8Accounts) Begin(ctx context.Context, session, account, use string, reg *AccountRegistration) (string, string) {
	f.ctxs = append(f.ctxs, ctx)
	return f.fakeAccounts.Begin(ctx, session, account, use, reg)
}

func (f *k8Accounts) Finish(ctx context.Context, session, account, use, pasted string) string {
	f.ctxs = append(f.ctxs, ctx)
	return f.fakeAccounts.Finish(ctx, session, account, use, pasted)
}

func k8ConnectPage(t *testing.T) {
	newFA := func() *k8Accounts {
		return &k8Accounts{fakeAccounts: fakeAccounts{consent: testConsent, finish: "signedin sort"}}
	}
	serve := func(fa *k8Accounts, method, path string, form url.Values) *k9Writer {
		return k9Serve(k9Server(Config{Accounts: fa, Connect: []ConnectDeclaration{GmailConnect}}).accountsPage, method, path, form)
	}
	one := func(t *testing.T, w *k9Writer, code int) string {
		t.Helper()
		// A page is rendered with no explicit status; an error is one
		// status and no page.
		heads, pages := 1, 0
		if code == http.StatusOK {
			heads, pages = 0, 1
		}
		if w.Code != code || w.heads != heads || w.pages() != pages {
			t.Fatalf("status %d (want %d), %d headers, %d pages: %s", w.Code, code, w.heads, w.pages(), w.Body)
		}
		return w.Body.String()
	}

	t.Run("list", func(t *testing.T) {
		if b := one(t, serve(newFA(), http.MethodGet, "/", nil), http.StatusOK); !strings.Contains(b, "/accounts/gmail") {
			t.Fatalf("list: %s", b)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		w := serve(newFA(), http.MethodGet, "/outlook", nil)
		if b := one(t, w, http.StatusNotFound); w.pages() != 0 {
			t.Fatalf("unknown account: %s", b)
		}
	})
	t.Run("get", func(t *testing.T) {
		w := serve(newFA(), http.MethodGet, "/gmail", nil)
		if b := one(t, w, http.StatusOK); !strings.Contains(b, "Connect Gmail") || w.Header().Get("Allow") != "" {
			t.Fatalf("GET: %s", b)
		}
	})
	t.Run("otherMethod", func(t *testing.T) {
		fa := newFA()
		w := serve(fa, http.MethodPut, "/gmail", registration())
		one(t, w, http.StatusMethodNotAllowed)
		if w.Header().Get("Allow") != "GET, POST" || len(fa.begun) != 0 {
			t.Fatalf("PUT: Allow %q, begun %v", w.Header().Get("Allow"), fa.begun)
		}
	})
	t.Run("bigBody", func(t *testing.T) {
		fa := newFA()
		one(t, serve(fa, http.MethodPost, "/gmail", k9Big(registration())), http.StatusBadRequest)
		if len(fa.begun) != 0 {
			t.Fatal("a body past the bound reached the clerk")
		}
	})
	t.Run("beginEndsItsContext", func(t *testing.T) {
		fa := newFA()
		if b := one(t, serve(fa, http.MethodPost, "/gmail", registration()), http.StatusOK); !strings.Contains(b, "accounts.google.com") {
			t.Fatalf("begin: %s", b)
		}
		if len(fa.ctxs) != 1 || fa.ctxs[0].Err() == nil {
			t.Fatal("the page's context outlives the request")
		}
	})
	t.Run("badEmail", func(t *testing.T) {
		fa := newFA()
		f := registration()
		f.Set("email", "owner at example")
		if b := one(t, serve(fa, http.MethodPost, "/gmail", f), http.StatusOK); !strings.Contains(b, "That email doesn") || len(fa.begun) != 0 {
			t.Fatalf("bad email: %s", b)
		}
	})
	t.Run("emptyPaste", func(t *testing.T) {
		b := one(t, serve(newFA(), http.MethodPost, "/gmail", url.Values{"step": {"paste"}, "use": {"sort"}}), http.StatusOK)
		if !strings.Contains(b, "Paste the whole address") || strings.Contains(b, `name="step" value="connect"`) {
			t.Fatalf("empty paste: %s", b)
		}
	})
	t.Run("emptyConnect", func(t *testing.T) {
		fa := newFA()
		b := one(t, serve(fa, http.MethodPost, "/gmail", url.Values{"step": {"connect"}, "use": {"sort"}}), http.StatusOK)
		if !strings.Contains(b, "the address your phone landed on") || strings.Contains(b, "is connected") || len(fa.pasted) != 0 {
			t.Fatalf("empty connect (%v): %s", fa.pasted, b)
		}
	})
	t.Run("unknownStep", func(t *testing.T) {
		w := serve(newFA(), http.MethodPost, "/gmail", url.Values{"step": {"other"}})
		if b := one(t, w, http.StatusBadRequest); w.pages() != 0 {
			t.Fatalf("unknown step: %s", b)
		}
	})
}

func k8BeginTexts(t *testing.T) {
	other := beginText("")
	for detail, w := range map[string]string{dRegistered: "has a character", dNoAccount: "your Google client yet"} {
		if got := beginText(detail); got == other || !strings.Contains(got, w) {
			t.Errorf("%s reads %q", detail, got)
		}
	}
}

// A keeper that takes the request and never answers ends with the
// hand-off's context, not never.
func k8KeeperDeadline(t *testing.T) {
	dir, err := os.MkdirTemp("", "k8") // a short path: sockets are limited to 108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "setup.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	held := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		io.ReadAll(c)
		held <- c
	}()
	t.Cleanup(func() {
		ln.Close()
		select {
		case c := <-held:
			c.Close()
		case <-time.After(time.Second):
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	c := &card.Card{VaultPassphrase: "canary pass phrase", RecoveryKey: "CANA-RY00-KEY0"}
	type answer struct {
		word string
		err  error
	}
	got := make(chan answer, 1)
	go func() {
		w, err := KeeperSetup{Socket: path, UID: os.Getuid()}.Hand(ctx, c, "fp")
		got <- answer{w, err}
	}()
	select {
	case a := <-got:
		if a.err == nil || a.word != "" {
			t.Fatalf("a silent keeper read as %q, %v", a.word, a.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the hand-off waits past its context for a silent keeper")
	}
}

// handOff's lines: no keeper, a request the card cannot make, and a lost
// answer each say their own line, whatever word came with the error.
func k8HandOff(t *testing.T) {
	c := &card.Card{VaultPassphrase: "canary pass phrase", RecoveryKey: "CANA-RY00-KEY0"}
	line := func(err error) string {
		if err == nil {
			return "<nil>"
		}
		return err.Error()
	}
	if got := line(handOff(nil, c, testAuthority())); got != keeperUnreachableLine {
		t.Errorf("no keeper: %q", got)
	}
	for _, tc := range []struct {
		word string
		err  error
		want string
	}{
		{KeeperOK, errKeeperRequest, keeperBadLine},
		{KeeperOK, errKeeperUnreachable, keeperUnreachableLine},
		{"", errKeeperRequest, keeperBadLine},
	} {
		k := &fakeKeeper{word: tc.word, err: tc.err}
		if got := line(handOff(k, c, testAuthority())); got != tc.want {
			t.Errorf("%q, %v: %q, want %q", tc.word, tc.err, got, tc.want)
		}
	}
	var l firstboot.Line
	if !errors.As(handOff(&fakeKeeper{err: errKeeperRequest}, c, testAuthority()), &l) {
		t.Error("a refused request is not a page line")
	}
}

// k8AfterCtx is a caller's context with a Done channel that never closes:
// context.WithTimeout registers its child through AfterFunc, and stopped
// says the child was taken off again.
type k8AfterCtx struct {
	context.Context
	done    chan struct{}
	stopped atomic.Bool
}

func (a *k8AfterCtx) Done() <-chan struct{} { return a.done }

func (a *k8AfterCtx) AfterFunc(func()) func() bool {
	return func() bool { a.stopped.Store(true); return true }
}

// Hand's timeout context is taken off the caller's context when Hand
// returns, not left registered until its minute runs out.
func k8KeeperCancels(t *testing.T) {
	p := &k8AfterCtx{Context: context.Background(), done: make(chan struct{})}
	if _, err := (KeeperSetup{Socket: t.TempDir() + "/none"}).Hand(p, &card.Card{VaultPassphrase: "a", RecoveryKey: "b"}, "fp"); err == nil {
		t.Fatal("dialled a missing socket")
	}
	if !p.stopped.Load() {
		t.Fatal("Hand left its timeout context registered on the caller's context")
	}
}
