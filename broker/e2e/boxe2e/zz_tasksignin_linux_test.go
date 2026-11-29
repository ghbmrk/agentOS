package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/e2e/boxe2e/codexstub"
)

// REQ: HW-10, CRED-5

// The guest-task and plan sign-in paths' own checks, one failure each:
// every page planSignIn reads after the post, its reloads, the guest
// plane's MCP client, and the diagnostics' token cuts (#6661). They run
// from TestGuestTaskSignsInToThePlan and TestGuestTaskRunsOnTheCodexPlan,
// not as tests of their own: a new test changes the package's run list,
// and with it every test's mutgate targets.

// signInChecks are planSignIn's checks after the post and its
// diagnostics' cuts.
func signInChecks(t *testing.T) {
	signInChecksEveryPage(t)
	workerDiagCutsTheStubsTokens(t)
	chunkedCutsBeforeSplitting(t)
	watchReadsUntilStop(t)
}

// providerTaskChecks are providerTask's steps before its runs and the
// guest plane's MCP client.
func providerTaskChecks(t *testing.T) {
	providerTaskStopsAtEachFailedStep(t)
	hasImageNeedsACommandLine(t)
	shortIsOneCutLine(t)
	mcpClientCalls(t)
}

// pageBox is a fakeBox whose GET /setup pages change by mode once the
// page has shown the sign-in link: "leakLink" adds the canary to that
// page, "unnamed" drops its provider line, "leakReload" adds the canary to
// every later reload, "stuck" answers every later reload with step 6 and
// never signs in, and "skip" sends every later reload to /status without
// the provider's code exchange.
type pageBox struct {
	*fakeBox
	mode  string
	shown bool
}

func (b *pageBox) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" || r.URL.Path != "/setup" {
		b.fakeBox.ServeHTTP(w, r)
		return
	}
	reload := b.shown
	switch {
	case reload && b.mode == "stuck":
		w.Write([]byte(`<h2>6. Connect AI</h2>`))
		return
	case reload && b.mode == "skip":
		http.Redirect(w, r, "/status", http.StatusSeeOther)
		return
	}
	rec := httptest.NewRecorder()
	b.fakeBox.ServeHTTP(rec, r)
	body := rec.Body.String()
	if strings.Contains(body, "This code is from OpenAI.") {
		b.shown = true
		switch b.mode {
		case "leakLink":
			body += codexstub.Canary
		case "unnamed":
			body = strings.ReplaceAll(body, "This code is from OpenAI.", "")
		}
	}
	if reload && b.mode == "leakReload" {
		body += codexstub.Canary
	}
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	w.Write([]byte(body))
}

// dropRT is b's transport that cannot reach the box once the page has
// shown the sign-in link.
type dropRT struct{ b *pageBox }

func (t dropRT) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.b.shown && r.URL.Path == "/setup" {
		return nil, errNoBox{}
	}
	return handlerRT{t.b}.RoundTrip(r)
}

// signInDriver is a driver on a pageBox in mode ("drop": dropRT's
// transport), on a clock that advances only as it waits.
func signInDriver(mode string) *driver {
	b := &pageBox{fakeBox: &fakeBox{stub: codexstub.New(), offer: true, host: "auth.openai.com"}, mode: mode}
	d := fakeDriver(b.fakeBox)
	d.phone.Transport = handlerRT{b}
	if mode == "drop" {
		d.phone.Transport = dropRT{b}
	}
	at := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return at }
	d.sleep = func(t time.Duration) { at = at.Add(t) }
	return d
}

// Every page the phone sees after the post is checked for a token and
// named by its request, the link page and each numbered reload; a link
// page that does not name OpenAI, a reload the box cannot answer, a setup
// that never finishes and one that finishes without the provider's code
// exchange each fail, and a driver with no stub signs in to nothing.
func signInChecksEveryPage(t *testing.T) {
	for mode, says := range map[string]string{
		"leakLink":   "a page showed a provider token: GET /setup after POST /setup/ai-device",
		"leakReload": "a page showed a provider token: GET /setup reload 1",
		"unnamed":    "the sign-in link does not name its provider",
		"stuck":      "sign-in did not finish setup: after 2m0s",
		"skip":       "sign-in skipped the provider",
		"drop":       "sign-in did not finish setup: after 2m0s: Get \"http://",
	} {
		err := signInDriver(mode).planSignIn()
		switch {
		case err == nil:
			t.Errorf("%s: passed", mode)
		case !strings.HasPrefix(err.Error(), says):
			t.Errorf("%s: %v, want %q", mode, err, says)
		case mode == "drop" && !strings.Contains(err.Error(), errNoBox{}.Error()):
			t.Errorf("drop: %v does not quote the transport's error", err)
		}
	}

	d := fakeDriver(&fakeBox{stub: codexstub.New(), offer: true, host: "auth.openai.com"})
	d.stub = nil
	if err := d.planSignIn(); err == nil || err.Error() != "no plan stub" {
		t.Fatalf("no stub: %v", err)
	}
}

// workerDiag cuts every token the stub issued whole, not only the canary
// each one carries.
func workerDiagCutsTheStubsTokens(t *testing.T) {
	f := &fakeBox{stub: codexstub.New(), offer: true, host: "auth.openai.com"}
	d := fakeDriver(f)
	if err := d.planSignIn(); err != nil {
		t.Fatal(err)
	}
	tok := f.stub.Tokens()[0]
	rest := strings.ReplaceAll(tok, codexstub.Canary, "")
	if len(rest) < 8 {
		t.Fatalf("access token %d bytes past its canary", len(rest))
	}
	d.agentosdLog = func() string { return "setup: " + tok + "\n" }
	d.runscLog = func() string { return "" }
	got := d.workerDiag("result", "")
	if !strings.Contains(got, "setup: [redacted];") || strings.Contains(got, rest) {
		t.Fatalf("workerDiag: %q", got)
	}
}

// chunked cuts each non-empty secret before it splits a line, so a secret
// across a split is cut whole.
func chunkedCutsBeforeSplitting(t *testing.T) {
	secret := "agentos-e2e-secret"
	line := strings.Repeat("x", logLineMax-5) + "[redacted]"
	want := line[:logLineMax] + "\n" + line[logLineMax:]
	if got := chunked(strings.Repeat("x", logLineMax-5)+secret, []string{"", secret}); got != want {
		t.Fatalf("chunked: %q, want %q", got, want)
	}
}

// A watch reads its source on each tick until stop, which returns the last
// text read and leaves the watch unlocked.
func watchReadsUntilStop(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return calls
	}
	read := func() string {
		mu.Lock()
		defer mu.Unlock()
		if calls++; calls < 3 {
			return ""
		}
		return "later"
	}
	w := (&driver{}).watchWorker(read, "")
	for end := time.Now().Add(5 * time.Second); count() < 3 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if got := w.stop(); got != "later" {
		t.Fatalf("stop: %q after %d reads, want later", got, count())
	}
	if !w.mu.TryLock() {
		t.Fatal("stop left the watch locked")
	}
}

// serveSock serves h on a fresh unix socket and returns its path.
func serveSock(t *testing.T, h http.Handler) string {
	dir, err := os.MkdirTemp("", "gp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return sock
}

// failingGuest answers method with a JSON-RPC error and every other call
// as g does.
type failingGuest struct {
	g      *fakeGuest
	method string
}

func (h failingGuest) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var in struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
	}
	json.Unmarshal(b, &in)
	if in.Method == h.method {
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": in.ID, "error": map[string]any{"code": -32603, "message": "internal error"}})
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	h.g.ServeHTTP(w, r)
}

// The guest task needs the plan stub, waits for the agent machine's own
// socket when the driver names none, quoting agentosd's agent-machine
// lines when it never appears, and fails on a refused initialize or
// tools/list rather than reading on.
func providerTaskStopsAtEachFailedStep(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (&driver{guestSock: file}).providerTask(); err == nil || err.Error() != "no plan stub" {
		t.Fatalf("no stub: %v", err)
	}

	old, was := sockWait, output
	t.Cleanup(func() { sockWait, output = old, was })
	sockWait = 50 * time.Millisecond
	output = func(string, ...string) string {
		return "agentosd: agent machine agent: start: no room\nagentosd: worker tools: none\nlocalsrv: unrelated\n"
	}
	at := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	d := &driver{stub: codexstub.New(), now: func() time.Time { return at }, sleep: func(t time.Duration) { at = at.Add(t) }}
	err := d.providerTask()
	switch {
	case err == nil:
		t.Fatal("no socket: passed")
	case !strings.Contains(err.Error(), "lstat "+agentSock+": "):
		t.Errorf("no socket: %v does not name %s", err, agentSock)
	case !strings.Contains(err.Error(), "agent machine agent: start: no room") || !strings.Contains(err.Error(), "worker tools: none") ||
		strings.Contains(err.Error(), "unrelated"):
		t.Errorf("no socket: %v does not quote only the agent-machine lines", err)
	}

	for method, says := range map[string]string{"initialize": "initialize: error -32603", "tools/list": "tools/list: error -32603"} {
		f := &fakeBox{stub: codexstub.New()}
		d := &driver{stub: f.stub, guestSock: serveSock(t, failingGuest{&fakeGuest{f: f, mode: "absent"}, method})}
		if err := d.providerTask(); err == nil || err.Error() != says+" internal error" {
			t.Errorf("%s refused: %v, want %q", method, err, says)
		}
	}
}

// hasImage reads the unit's command line when the driver has none, and
// returns the command line's error.
func hasImageNeedsACommandLine(t *testing.T) {
	if has, _ := (&driver{}).hasImage("codex"); has {
		t.Error("the unit's command line registers codex off the box")
	}
	bad := errors.New("synthetic: no command line")
	d := &driver{agentosdArgv: func() ([]string, error) { return nil, bad }}
	if has, err := d.hasImage("codex"); has || !errors.Is(err, bad) {
		t.Fatalf("hasImage: %v %v, want the command line's error", has, err)
	}
}

// short is one line, cut to logLineMax.
func shortIsOneCutLine(t *testing.T) {
	if got := short("a\n  b"); got != "a b" {
		t.Errorf("short: %q", got)
	}
	if got := short(strings.Repeat("y", 2*logLineMax)); len(got) != logLineMax {
		t.Errorf("short: %d bytes, want %d", len(got), logLineMax)
	}
}

// The MCP client numbers its calls, names a socket it cannot reach, fails
// on a status other than 200 whatever the body says, and closes an answer
// it read only part of.
func mcpClientCalls(t *testing.T) {
	var mu sync.Mutex
	var ids []int
	sock := serveSock(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ID int `json:"id"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		mu.Lock()
		ids = append(ids, in.ID)
		mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": in.ID, "result": map[string]any{}})
	}))
	c := &mcpClient{sock: sock}
	for range 2 {
		if _, err := c.call("ping", nil); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	if len(ids) != 2 || ids[0] != 1 || ids[1] != 2 {
		t.Errorf("ids %v, want [1 2]", ids)
	}
	mu.Unlock()

	if _, err := (&mcpClient{sock: filepath.Join(t.TempDir(), "none")}).call("initialize", nil); err == nil || !strings.HasPrefix(err.Error(), "initialize: ") {
		t.Errorf("no socket: %v", err)
	}

	sock = serveSock(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	if _, err := (&mcpClient{sock: sock}).call("ping", nil); err == nil || err.Error() != "ping: 500 <nil>" {
		t.Errorf("500: %v", err)
	}

	done := make(chan struct{})
	sock = serveSock(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		w.Write(bytes.Repeat([]byte(" "), 16<<20))
	}))
	if _, err := (&mcpClient{sock: sock}).call("ping", nil); err == nil || err.Error() != "ping: unreadable answer" {
		t.Errorf("long answer: %v", err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the client never closed an answer it read only part of")
	}
}
