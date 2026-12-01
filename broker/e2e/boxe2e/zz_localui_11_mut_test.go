//go:build linux

package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/claim"
	"github.com/ghbmrk/agentos/broker/e2e/boxe2e/codexstub"
)

// REQ: HW-10
//
// MUT-kill-localui-11 (#6775): the main_linux.go statements this
// package's tests reach and mutgate's deletion left alive, each pinned by
// a test that fails without it (PR #6789).

// setupTweak is the phone's transport to h with the setup page's answers
// changed: n counts the GET /setup requests after POST /setup/ai-device
// (0 is the page the post left, 1 the first reload). fail, if set, makes
// a request a transport error; serve, if set and true, answers it
// without h; edit changes h's answer.
type setupTweak struct {
	h      http.Handler
	posted bool
	n      int
	fail   func(r *http.Request, n int) bool
	serve  func(w http.ResponseWriter, r *http.Request, n int) bool
	edit   func(r *http.Request, n int, body []byte) []byte
}

func (s *setupTweak) RoundTrip(r *http.Request) (*http.Response, error) {
	n := -1
	switch {
	case r.Method == "POST" && r.URL.Path == "/setup/ai-device":
		s.posted = true
	case r.Method == "GET" && r.URL.Path == "/setup" && s.posted:
		n = s.n
		s.n++
	}
	if s.fail != nil && s.fail(r, n) {
		return nil, errors.New("synthetic transport failure")
	}
	w := httptest.NewRecorder()
	if s.serve == nil || !s.serve(w, r, n) {
		s.h.ServeHTTP(w, r)
	}
	res := w.Result()
	if s.edit != nil {
		b, _ := io.ReadAll(res.Body)
		res.Body = io.NopCloser(bytes.NewReader(s.edit(r, n, b)))
	}
	return res, nil
}

// tweakedDriver is fakeDriver on a box offering the sign-in, through t,
// on a fake clock that each pause moves on.
func tweakedDriver(t *setupTweak) (*driver, *fakeBox) {
	f := &fakeBox{stub: codexstub.New(), offer: true, host: "auth.openai.com"}
	t.h = f
	d := fakeDriver(f)
	d.phone.Transport = t
	d.signInOut = func() string { return "" }
	d.agentosdLog = func() string { return "" }
	d.runscLog = func() string { return "" }
	now := time.Unix(1_800_000_000, 0)
	d.now = func() time.Time { return now }
	d.sleep = func(p time.Duration) { now = now.Add(p) }
	return d, f
}

// TestLocalUI11PlanSignInNamesThePageThatShowedAToken: the page the post
// left and each reload are checked for a token, under their own names
// (main_linux.go 927, 959, 960).
func TestLocalUI11PlanSignInNamesThePageThatShowedAToken(t *testing.T) {
	for n, want := range map[int]string{
		0: "a page showed a provider token: GET /setup after POST /setup/ai-device",
		1: "a page showed a provider token: GET /setup reload 1",
	} {
		at := n
		d, _ := tweakedDriver(&setupTweak{edit: func(r *http.Request, n int, b []byte) []byte {
			if n == at {
				return append(b, codexstub.Canary+"leak"...)
			}
			return b
		}})
		if err := d.planSignIn(); err == nil || err.Error() != want {
			t.Errorf("a token on GET /setup %d after the post: %v, want %q", n, err, want)
		}
	}
}

// TestLocalUI11PlanSignInRefusesEachFailure: no stub, a sign-in link that
// does not name its provider, a reload that cannot reach the page, and a
// setup that finished without the provider's code exchange each fail
// with their own reason (main_linux.go 914, 947, 956, 966, 977).
func TestLocalUI11PlanSignInRefusesEachFailure(t *testing.T) {
	d, _ := tweakedDriver(&setupTweak{})
	d.stub = nil
	if err := d.planSignIn(); err == nil || err.Error() != "no plan stub" {
		t.Errorf("no stub: %v", err)
	}

	d, _ = tweakedDriver(&setupTweak{edit: func(r *http.Request, n int, b []byte) []byte {
		if n == 0 {
			return bytes.ReplaceAll(b, []byte("This code is from OpenAI"), []byte("Enter this code"))
		}
		return b
	}})
	if err := d.planSignIn(); err == nil || !strings.HasPrefix(err.Error(), "the sign-in link does not name its provider") {
		t.Errorf("a link naming no provider: %v", err)
	}

	d, _ = tweakedDriver(&setupTweak{fail: func(r *http.Request, n int) bool { return n >= 1 }})
	want := "sign-in did not finish setup: after 2m0s: Get \"" + box + "/setup\": synthetic transport failure"
	if err := d.planSignIn(); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("reloads that fail: %v, want it to start %q", err, want)
	}

	d, f := tweakedDriver(&setupTweak{serve: func(w http.ResponseWriter, r *http.Request, n int) bool {
		if n >= 1 {
			http.Redirect(w, r, "/status", http.StatusSeeOther)
			return true
		}
		return false
	}})
	if err := d.planSignIn(); err == nil || !strings.HasPrefix(err.Error(), "sign-in skipped the provider") {
		t.Errorf("a setup that finished without the code exchange: %v (stub %v)", err, f.stub.Hits())
	}
}

// TestLocalUI11ChunkedCutsSecretsBeforeSplitting: a secret that a split
// at logLineMax would cut in two is cut out first, so no part of it is
// left (main_linux.go 867-869).
func TestLocalUI11ChunkedCutsSecretsBeforeSplitting(t *testing.T) {
	secret := codexstub.Canary + "straddle"
	got := chunked(strings.Repeat("x", logLineMax-4)+secret+" end", []string{"", secret})
	if strings.Contains(got, "straddle") || strings.Contains(got, "e2e") || !strings.HasSuffix(got, "acted] end") {
		t.Fatalf("chunked kept part of the secret: %q", got)
	}
}

// TestLocalUI11WorkerDiagCutsTheStubsTokens: the provider's issued tokens
// are cut from a worker diag whole, not only their canary prefix
// (main_linux.go 697-698).
func TestLocalUI11WorkerDiagCutsTheStubsTokens(t *testing.T) {
	d, f := tweakedDriver(&setupTweak{})
	if err := d.planSignIn(); err != nil {
		t.Fatalf("sign-in: %v", err)
	}
	toks := f.stub.Tokens()
	if len(toks) == 0 {
		t.Fatal("the sign-in issued no token")
	}
	line := "setup: " + strings.Join(toks, " ")
	d.agentosdLog = func() string { return line }
	got := d.workerDiag("sign-in output", strings.Join(toks, " "))
	for _, tok := range toks {
		if rest := strings.TrimPrefix(tok, codexstub.Canary); strings.Contains(got, rest) {
			t.Errorf("the diag %q quotes part of the token %q", got, tok)
		}
	}
}

// TestLocalUI11WatchWorkerKeepsReading: the watch reads the output again
// on each tick until stop, so output that shows up after the first read
// is kept (main_linux.go 774).
func TestLocalUI11WatchWorkerKeepsReading(t *testing.T) {
	var reads atomic.Int32
	d := &driver{}
	w := d.watchWorker(func() string {
		if reads.Add(1) < 3 {
			return ""
		}
		return "late output"
	}, "unused")
	deadline := time.Now().Add(10 * time.Second)
	for reads.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := w.stop(); got != "late output" {
		t.Fatalf("the watch kept %q after %d reads, want the output of its third", got, reads.Load())
	}
}

// TestLocalUI11WorkerOutFileClosesWhatItOpens: reading a worker's output
// closes the layer roots and the file, and an upper that is not a
// directory is skipped (main_linux.go 813, 819, 828, 833).
func TestLocalUI11WorkerOutFileClosesWhatItOpens(t *testing.T) {
	dir := t.TempDir()
	upper := func(id string) string { return filepath.Join(dir, "machines", id, "disk", "upper") }
	for _, id := range []string{"pw-a", "pw-b"} {
		p := filepath.Join(upper(id), "var/lib/agentos-work", ".agentos-signin")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("out "+id), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(upper("pw-c")), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upper("pw-c"), []byte("not a layer"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if got := signInOutFile(dir); !strings.HasPrefix(got, "out pw-") {
			t.Fatalf("read %q, want a worker's output", got)
		}
	}
	if n := openFDs(t, dir); n != 0 {
		t.Errorf("reading the worker output left %d descriptors open under the machines directory, want 0", n)
	}
}

// TestLocalUI11PauseSleepsOnTheWallClock: with no fake clock, pause waits
// (main_linux.go 1154).
func TestLocalUI11PauseSleepsOnTheWallClock(t *testing.T) {
	start := time.Now()
	(&driver{}).pause(30 * time.Millisecond)
	if el := time.Since(start); el < 30*time.Millisecond {
		t.Fatalf("pause returned after %v, want at least 30ms", el)
	}
}

// TestLocalUI11ClaimDiagSaysWhereTheClaimIs: the diag names each claim
// file absent or present as it is (main_linux.go 374-375).
func TestLocalUI11ClaimDiagSaysWhereTheClaimIs(t *testing.T) {
	is := func(p string) string {
		if _, err := os.Lstat(p); err != nil {
			return "absent"
		}
		return "present"
	}
	want := "diag: sealed=" + is(claim.StatePath) + " moved=" + is(claimDst) + " "
	if got := claimDiag("ABCD-EFGH"); !strings.HasPrefix(got, want) {
		t.Fatalf("claimDiag = %q, want it to start %q", got, want)
	}
}

// TestLocalUI11CodesNeedsTheGeneratorLink: with no code generator link
// read, the codes step fails at once and posts nothing (main_linux.go 550).
func TestLocalUI11CodesNeedsTheGeneratorLink(t *testing.T) {
	var posts atomic.Int32
	d := &driver{phone: &http.Client{Transport: handlerRT{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		http.NotFound(w, r)
	})}}}
	if err := d.codes(); err == nil || err.Error() != "no code generator link was shown" || posts.Load() != 0 {
		t.Fatalf("codes with no seed: %v after %d requests", err, posts.Load())
	}
}

// cardEdit is the display disp with the answer to at changed by edit, and
// POST /setup/card refused, so a step past the checks fails fast.
type cardEdit struct {
	at   string
	edit func([]byte) []byte
	disp http.Handler
}

func (c cardEdit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" && r.URL.Path == "/setup/card" {
		http.Error(w, "confirm refused by the test", http.StatusInternalServerError)
		return
	}
	rr := httptest.NewRecorder()
	c.disp.ServeHTTP(rr, r)
	b := rr.Body.Bytes()
	if r.Method+" "+r.URL.RequestURI() == c.at {
		b = c.edit(b)
	}
	w.WriteHeader(rr.Code)
	w.Write(b)
}

// TestLocalUI11CardStopsAtEachCheck: the card step stops, with that
// check's reason, at a sheet with no secrets, a page with no prompt, a
// prompt past the card, a missing published certificate and a sheet that
// does not print it (main_linux.go 569, 577, 581, 587, 590).
func TestLocalUI11CardStopsAtEachCheck(t *testing.T) {
	asks := regexp.MustCompile(`Type word \d+ of your vault passphrase and group \d+`)
	keep := func(b []byte) []byte { return b }
	for _, c := range []struct {
		name, at string
		edit     func([]byte) []byte
		auth     func(t *testing.T, real []byte)
		want     string
	}{
		{"no secrets", "GET /setup/card?save=1", func(b []byte) []byte { return passRe.ReplaceAll(b, nil) }, usePublished,
			"the card sheet has no passphrase or recovery key"},
		{"no prompt", "GET /setup/card", func(b []byte) []byte { return promptRe.ReplaceAll(b, nil) }, usePublished,
			"the card page has no first-boot prompt"},
		{"a prompt past the card", "GET /setup/card", func(b []byte) []byte {
			return asks.ReplaceAll(b, []byte("Type word 99 of your vault passphrase and group 99"))
		}, usePublished, "the prompt asks word 99 and group 99 of "},
		{"no published certificate", "GET /setup/card", keep, func(t *testing.T, _ []byte) {
			old := publishedAuthority
			publishedAuthority = filepath.Join(t.TempDir(), "absent.der")
			t.Cleanup(func() { publishedAuthority = old })
		}, "no published page certificate before the confirm: "},
		{"another certificate", "GET /setup/card", keep, func(t *testing.T, _ []byte) { usePublished(t, cardAuthority(t)) },
			"the card does not print the published page certificate's fingerprint"},
	} {
		disp, auth, _ := realCard(t)
		c.auth(t, auth)
		d := &driver{phone: &http.Client{
			Transport:     handlerRT{cardEdit{c.at, c.edit, disp}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}}
		if err := d.card(); err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%s: %v, want it to start %q", c.name, err, c.want)
		}
	}
}
