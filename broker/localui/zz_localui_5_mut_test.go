package localui

import (
	"context"
	"encoding/base64"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/card"
	"github.com/ghbmrk/agentos/broker/localapi"
)

// REQ: REC-4, BAK-1, BAK-2, CH-7

// localui5Kills runs the checks that kill MUT-kill-localui-5's (#6769)
// mutgate survivors in rotwire.go and backups.go. Each drives the handler
// or method itself on a bare Server, so the lines it runs stay those two
// files' own.
func localui5Kills(t *testing.T) {
	t.Run("BackupRefusalsHaveTheirOwnWords", backupRefusalsHaveTheirOwnWords)
	t.Run("BackupPageRefusesOtherPathsAndMethods", backupPageRefusesOtherPathsAndMethods)
	t.Run("BackupPageReleasesItsContext", backupPageReleasesItsContext)
	t.Run("BackupPageShowsAListRefusal", backupPageShowsAListRefusal)
	t.Run("BackupPageBoundsItsBody", backupPageBoundsItsBody)
	t.Run("BackupTapStepShowsTheNotice", backupTapStepShowsTheNotice)
	t.Run("BackupAddRefusals", backupAddRefusals)
	t.Run("BackupRemoveRefusal", backupRemoveRefusal)
	t.Run("PartSetNamesEachPart", partSetNamesEachPart)
	t.Run("StartFailureDropsTheOldDisplay", startFailureDropsTheOldDisplay)
	t.Run("StartWithNoAnswerCancels", startWithNoAnswerCancels)
	t.Run("StartWithNoCardCancels", startWithNoCardCancels)
	t.Run("RotationCallsReleaseTheirContexts", rotationCallsReleaseTheirContexts)
	t.Run("ServeCardGetTakesNoPostLock", serveCardGetTakesNoPostLock)
	t.Run("ServeCardPostsOneAtATime", serveCardPostsOneAtATime)
	t.Run("ServeCardForgetsItsConfirmer", serveCardForgetsItsConfirmer)
	t.Run("ExpiredResultIsDropped", expiredResultIsDropped)
	t.Run("RotateStartRefusals", rotateStartRefusals)
	t.Run("RotateDoneWithAnUndrawableCode", rotateDoneWithAnUndrawableCode)
	t.Run("RotateEnrollAndShowRefusals", rotateEnrollAndShowRefusals)
}

// rot5Vault is RotationVault with a refusal per op, keeping every
// context it was called with.
type rot5Vault struct {
	mu                                      sync.Mutex
	ctxs                                    []context.Context
	begun, cancels                          int
	beginErr, commitErr, enrollErr, showErr error
	enrolled                                bool
	result                                  RotationResult
}

func (v *rot5Vault) keep(ctx context.Context) {
	v.mu.Lock()
	v.ctxs = append(v.ctxs, ctx)
	v.mu.Unlock()
}

func (v *rot5Vault) BeginRotation(ctx context.Context, b RotationBegin) (RotationStarted, error) {
	v.keep(ctx)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.begun++
	return RotationStarted{Parts: b.Parts}, v.beginErr
}

func (v *rot5Vault) CommitRotation(ctx context.Context, _ string, _ card.Card) (RotationResult, error) {
	v.keep(ctx)
	return v.result, v.commitErr
}

func (v *rot5Vault) CancelRotation(ctx context.Context, _ string) error {
	v.keep(ctx)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.cancels++
	return nil
}

func (v *rot5Vault) EnrollmentPending(ctx context.Context) (bool, error) {
	v.keep(ctx)
	return false, nil
}

func (v *rot5Vault) ConfirmEnrollment(ctx context.Context, _ string) (bool, error) {
	v.keep(ctx)
	return v.enrolled, v.enrollErr
}

func (v *rot5Vault) ShowEnrollment(ctx context.Context, _ string) (string, error) {
	v.keep(ctx)
	return "otpauth://totp/AgentOS?secret=CANARYSEEDAAAAAA", v.showErr
}

// allDone reports whether every context the vault was given has ended.
func (v *rot5Vault) allDone() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, c := range v.ctxs {
		if c.Err() == nil {
			return false
		}
	}
	return len(v.ctxs) > 0
}

// bare5Server is a Server with only its config, pages and form key.
func bare5Server(cfg Config) *Server {
	cfg.Page = testPage()
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Server{cfg: cfg, pages: pagesFor(cfg.Page.pageName()), formKey: []byte("localui-5 form key, tests only..")}
}

// session5 is a session token as the cookie carries it.
func session5(c byte) string { return strings.Repeat(string(c), 2*localapi.TokenBytes) }

// req5 is a request to path with form as its body (nil: none), signed in
// as session tok when it is not empty.
func req5(method, path, tok string, form url.Values) *http.Request {
	var q *http.Request
	if form == nil {
		q = httptest.NewRequest(method, "http://10.42.0.1"+path, nil)
	} else {
		q = httptest.NewRequest(method, "http://10.42.0.1"+path, strings.NewReader(form.Encode()))
		q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if tok != "" {
		q.AddCookie(&http.Cookie{Name: cookieName, Value: tok})
	}
	return q
}

// backups5 is Backups with a refusal per op, keeping every context.
type backups5 struct {
	choice                           localapi.BackupChoice
	listErr, beginErr, addErr, rmErr error
	ctxs                             []context.Context
	calls                            int
}

func (b *backups5) Backups(ctx context.Context, _ string) (localapi.BackupChoice, error) {
	b.ctxs = append(b.ctxs, ctx)
	return b.choice, b.listErr
}

func (b *backups5) BackupBegin(ctx context.Context, _ string, _ localapi.BackupPlace) (localapi.BackupBegun, error) {
	b.ctxs = append(b.ctxs, ctx)
	b.calls++
	return localapi.BackupBegun{N: 3, Challenge: []byte("0123456789abcdef0123456789abcdef")}, b.beginErr
}

func (b *backups5) BackupAdd(ctx context.Context, _ string, _ localapi.BackupPlace, _ int, _, _, _ []byte) error {
	b.ctxs = append(b.ctxs, ctx)
	b.calls++
	return b.addErr
}

func (b *backups5) BackupRemove(ctx context.Context, _, _ string) error {
	b.ctxs = append(b.ctxs, ctx)
	b.calls++
	return b.rmErr
}

func backupNotice5() string { return "Backups: only one place holds them; add a second." }

func backupServer5() (*Server, *backups5) {
	b := &backups5{choice: localapi.BackupChoice{Lines: []string{backupNotice5()},
		Places: []localapi.BackupPlace{{Name: "drive2", Kind: "dir", Locator: "/media/place5/agentos"}}}}
	return bare5Server(Config{Backups: b, PasskeyRPID: DefaultPageName}), b
}

func backupPost5(s *Server, method, path string, form url.Values) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.backupsPage(w, req5(method, path, "", form))
	return w
}

func backupRefusalsHaveTheirOwnWords(t *testing.T) {
	for code, want := range map[string]string{
		localapi.ErrBadArgs:      "Fill in a name and the full folder path, then start again.",
		localapi.ErrLimited:      "Too many tries. Wait a minute, then start again.",
		localapi.ErrUnauthorized: "Your sign-in ended. Sign in again, then start again.",
		localapi.ErrBackupSetup:  "Finish setup first.",
		"kernel: something else": "I couldn't reach the part of me that keeps your backups. Try again in a minute.",
	} {
		if got := backupText(Refused(code)); got != want {
			t.Errorf("%s: %q", code, got)
		}
	}
}

func backupPageRefusesOtherPathsAndMethods(t *testing.T) {
	s, b := backupServer5()
	if w := backupPost5(s, "GET", "/other", nil); w.Code != http.StatusNotFound || len(b.ctxs) != 0 {
		t.Fatalf("another path: %d, %d calls", w.Code, len(b.ctxs))
	}
	w := backupPost5(s, "PUT", "/", url.Values{"step": {"begin"}})
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, POST" || b.calls != 0 {
		t.Fatalf("PUT: %d %q", w.Code, w.Header().Get("Allow"))
	}
	w = backupPost5(s, "GET", "/", nil)
	if w.Code != http.StatusOK || w.Header().Get("Allow") != "" || strings.Count(w.Body.String(), "<h1>Backups</h1>") != 1 {
		t.Fatalf("GET: %d %q\n%s", w.Code, w.Header().Get("Allow"), w.Body.String())
	}
}

func backupPageReleasesItsContext(t *testing.T) {
	s, b := backupServer5()
	backupPost5(s, "GET", "/", nil)
	if len(b.ctxs) != 1 || b.ctxs[0].Err() == nil {
		t.Fatal("the page's call bound outlived the page")
	}
}

func backupPageShowsAListRefusal(t *testing.T) {
	s, b := backupServer5()
	b.listErr = Refused(localapi.ErrUnauthorized)
	if p := html.UnescapeString(backupPost5(s, "GET", "/", nil).Body.String()); !strings.Contains(p, backupText(b.listErr)) {
		t.Fatalf("a list refusal was not shown:\n%s", p)
	}
	// A step's own refusal stands over the list's.
	b.rmErr = Refused(localapi.ErrBackupStale)
	p := html.UnescapeString(backupPost5(s, "POST", "/", url.Values{"step": {"remove"}, "name": {"drive2"}, "confirm": {"1"}}).Body.String())
	if !strings.Contains(p, backupText(b.rmErr)) || strings.Contains(p, backupText(b.listErr)) {
		t.Fatalf("the step's refusal was not kept:\n%s", p)
	}
}

func backupPageBoundsItsBody(t *testing.T) {
	s, b := backupServer5()
	w := backupPost5(s, "POST", "/", url.Values{"step": {"begin"}, "pad": {strings.Repeat("a", 16<<10)}})
	if w.Code != http.StatusBadRequest || b.calls != 0 || strings.Count(w.Body.String(), "Bad request") != 1 {
		t.Fatalf("an oversized body: %d\n%s", w.Code, w.Body.String())
	}
}

// The tap step, from begin or from a wrong tap, shows the only-copy
// notice the list carries, and renders one page.
func backupTapStepShowsTheNotice(t *testing.T) {
	s, b := backupServer5()
	place := url.Values{"name": {"drive3"}, "locator": {"/media/drive3"}}
	f := url.Values{"step": {"begin"}}
	for k, v := range place {
		f[k] = v
	}
	p := html.UnescapeString(backupPost5(s, "POST", "/", f).Body.String())
	if !strings.Contains(p, `id="pk-tap"`) || !strings.Contains(p, backupNotice5()) {
		t.Fatalf("the tap step lacks the notice:\n%s", p)
	}
	enc := base64.StdEncoding.EncodeToString
	b.addErr = Refused(localapi.ErrBackupNotAnchor)
	f = url.Values{"step": {"add"}, "n": {"3"}, "ch": {enc([]byte("0123456789abcdef0123456789abcdef"))},
		"ad": {enc([]byte("ad"))}, "cd": {enc([]byte("cd"))}, "sig": {enc([]byte("sig"))}}
	for k, v := range place {
		f[k] = v
	}
	w := backupPost5(s, "POST", "/", f)
	p = html.UnescapeString(w.Body.String())
	if !strings.Contains(p, BackupTapAgainText) || !strings.Contains(p, backupNotice5()) || strings.Count(p, "<h1>Backups</h1>") != 1 {
		t.Fatalf("a wrong tap:\n%s", p)
	}
}

func backupAddRefusals(t *testing.T) {
	s, b := backupServer5()
	enc := base64.StdEncoding.EncodeToString
	tap := url.Values{"step": {"add"}, "name": {"drive3"}, "locator": {"/media/drive3"},
		"ad": {enc([]byte("ad"))}, "cd": {enc([]byte("cd"))}, "sig": {enc([]byte("sig"))}}
	// An N that is not a number is stale, and reaches nothing.
	tap.Set("n", "three")
	p := html.UnescapeString(backupPost5(s, "POST", "/", tap).Body.String())
	if b.calls != 0 || !strings.Contains(p, backupText(Refused(localapi.ErrBackupStale))) {
		t.Fatalf("a bad N:\n%s", p)
	}
	tap.Set("n", "3")
	b.addErr = Refused(localapi.ErrBackupNameTaken)
	p = html.UnescapeString(backupPost5(s, "POST", "/", tap).Body.String())
	if b.calls != 1 || !strings.Contains(p, backupText(b.addErr)) || strings.Contains(p, "Added.") {
		t.Fatalf("a refused add:\n%s", p)
	}
	// After a step the page lists the places afresh.
	b.addErr = nil
	p = html.UnescapeString(backupPost5(s, "POST", "/", tap).Body.String())
	if !strings.Contains(p, "Added.") || !strings.Contains(p, "/media/place5/agentos") {
		t.Fatalf("the added page lists no places:\n%s", p)
	}
}

func backupRemoveRefusal(t *testing.T) {
	s, b := backupServer5()
	b.rmErr = Refused(localapi.ErrBackupStale)
	p := html.UnescapeString(backupPost5(s, "POST", "/", url.Values{"step": {"remove"}, "name": {"drive2"}, "confirm": {"1"}}).Body.String())
	if b.calls != 1 || !strings.Contains(p, backupText(b.rmErr)) || strings.Contains(p, "Stopped.") {
		t.Fatalf("a refused remove:\n%s", p)
	}
}

func partSetNamesEachPart(t *testing.T) {
	for name, want := range map[string]card.Parts{"setup": {Setup: true}, "passphrase": {Passphrase: true},
		"grid": {Grid: true}, "recovery": {Recovery: true}} {
		var p card.Parts
		if !partSet(&p, name) || p != want {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

// rotation5 is a Rotation over v whose Generate keeps the card it made.
func rotation5(v *rot5Vault, made **card.Card) *Rotation {
	r := NewRotation(v)
	r.Authority = testAuthority
	r.Generate = func(rd io.Reader) (*card.Card, error) {
		c, err := card.Generate(rd)
		if err == nil && made != nil {
			cp := *c
			*made = &cp
		}
		return c, err
	}
	return r
}

func startRecovery5(t *testing.T, r *Rotation, tok string) {
	t.Helper()
	if err := r.Start(context.Background(), RotationBegin{Parts: card.Parts{Recovery: true}, Recovery: "SYNTH-RK",
		Starter: tokenKey(tok)}); err != nil {
		t.Fatal(err)
	}
}

func startFailureDropsTheOldDisplay(t *testing.T) {
	v := &rot5Vault{}
	r := rotation5(v, nil)
	startRecovery5(t, r, session5('a'))
	v.beginErr = &VaultError{http.StatusBadRequest, "refused"}
	if err := r.Start(context.Background(), RotationBegin{Parts: card.Parts{Recovery: true}}); err == nil {
		t.Fatal("a refused begin started")
	}
	if r.Display() != nil {
		t.Fatal("a failed start kept the old display")
	}
}

func startWithNoAnswerCancels(t *testing.T) {
	v := &rot5Vault{beginErr: errors.New("no answer")}
	r := rotation5(v, nil)
	if err := r.Start(context.Background(), RotationBegin{Parts: card.Parts{Recovery: true}}); err == nil || r.Display() != nil {
		t.Fatalf("a begin with no answer: %v", err)
	}
	if v.cancels != 1 {
		t.Fatalf("%d cancels", v.cancels)
	}
}

func startWithNoCardCancels(t *testing.T) {
	v := &rot5Vault{}
	r := rotation5(v, nil)
	r.Generate = func(io.Reader) (*card.Card, error) { return nil, errors.New("no entropy") }
	if err := r.Start(context.Background(), RotationBegin{Parts: card.Parts{Recovery: true}}); err == nil || r.Display() != nil {
		t.Fatalf("a start with no card: %v", err)
	}
	if v.cancels != 1 {
		t.Fatalf("%d cancels", v.cancels)
	}
}

func rotationCallsReleaseTheirContexts(t *testing.T) {
	v := &rot5Vault{commitErr: &VaultError{http.StatusBadRequest, "no"}, enrollErr: &VaultError{http.StatusForbidden, "no"}}
	r := rotation5(v, nil)
	_ = r.provision("id", &card.Card{})
	r.cancel("id")
	if !v.allDone() {
		t.Fatal("provision or cancel left its bound running")
	}
	s := bare5Server(Config{})
	for _, q := range []*http.Request{req5("GET", "/", "", nil), req5("POST", "/", "", url.Values{"parts": {"recovery"}})} {
		v = &rot5Vault{beginErr: &VaultError{http.StatusBadRequest, "no"}}
		s.rotateStart(httptest.NewRecorder(), q, rotation5(v, nil))
		if !v.allDone() {
			t.Fatalf("%s /rotate/ left its bound running", q.Method)
		}
	}
	v = &rot5Vault{enrollErr: &VaultError{http.StatusForbidden, "no"}, showErr: &VaultError{http.StatusForbidden, "no"}}
	r = rotation5(v, nil)
	s.rotateEnroll(httptest.NewRecorder(), req5("POST", "/enroll", "", url.Values{"code": {"1"}}), r)
	s.rotateShow(httptest.NewRecorder(), req5("POST", "/show", "", url.Values{"recovery": {"1"}}), r)
	if !v.allDone() {
		t.Fatal("enroll or show left its bound running")
	}
}

// returnsSoon5 runs f, failing t if it does not return within a few seconds.
func returnsSoon5(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s blocked", what)
	}
}

func serveCardGetTakesNoPostLock(t *testing.T) {
	r := rotation5(&rot5Vault{}, nil)
	tok := session5('a')
	startRecovery5(t, r, tok)
	signedIn := func(*http.Request) bool { return true }
	r.postMu.Lock()
	w := httptest.NewRecorder()
	returnsSoon5(t, "a GET while a post runs", func() { r.serveCard(r.Display(), signedIn, "/rotate/done", w, req5("GET", "/", tok, nil)) })
	r.postMu.Unlock()
	if w.Code != http.StatusOK || strings.Count(strings.ToLower(w.Body.String()), "<html") != 1 {
		t.Fatalf("GET: %d, %d pages", w.Code, strings.Count(strings.ToLower(w.Body.String()), "<html"))
	}
}

func serveCardPostsOneAtATime(t *testing.T) {
	r := rotation5(&rot5Vault{}, nil)
	tok := session5('a')
	startRecovery5(t, r, tok)
	signedIn := func(*http.Request) bool { return true }
	returnsSoon5(t, "two posts in turn", func() {
		for i := 0; i < 2; i++ {
			r.serveCard(r.Display(), signedIn, "/rotate/done", httptest.NewRecorder(), req5("POST", "/", tok, url.Values{"group": {"WRONG"}}))
		}
	})
}

// A confirm outside a post binds its result to no session, even one that
// posted before it.
func serveCardForgetsItsConfirmer(t *testing.T) {
	var made *card.Card
	v := &rot5Vault{result: RotationResult{Notes: []string{"replaced"}}}
	r := rotation5(v, &made)
	tok := session5('a')
	startRecovery5(t, r, tok)
	r.serveCard(r.Display(), func(*http.Request) bool { return true }, "/rotate/done", httptest.NewRecorder(),
		req5("POST", "/", tok, url.Values{"group": {"WRONG"}}))
	_, g := r.Display().Asks()
	if err := r.Display().ConfirmAnswers(card.Answers{Group: strings.Split(made.RecoveryKey, "-")[g-1]}); err != nil {
		t.Fatal(err)
	}
	if res := r.takeResult(req5("GET", "/done", tok, nil)); res != nil {
		t.Fatalf("a confirm outside any post went to the last poster: %v", res)
	}
}

func expiredResultIsDropped(t *testing.T) {
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	r := rotation5(&rot5Vault{}, nil)
	r.Now = func() time.Time { return now }
	tok := session5('a')
	r.res, r.resOwner, r.resUntil = &RotationResult{Enrollment: "otpauth://x"}, tokenKey(tok), now
	if res := r.takeResult(req5("GET", "/done", tok, nil)); res != nil || r.res != nil || r.resOwner != "" || !r.resUntil.IsZero() {
		t.Fatalf("an expired result was kept: %v %v", res, r.res)
	}
}

func rotateStartRefusals(t *testing.T) {
	s := bare5Server(Config{})
	v := &rot5Vault{}
	r := rotation5(v, nil)
	page := "<h1>Replace Owner Card parts</h1>"
	w := httptest.NewRecorder()
	s.rotateStart(w, req5("GET", "/", "", nil), r)
	if w.Code != http.StatusOK || strings.Count(w.Body.String(), page) != 1 {
		t.Fatalf("GET: %d\n%s", w.Code, w.Body.String())
	}
	for _, f := range []url.Values{{"parts": {"wifi"}}, {"code": {"123456"}}} {
		w = httptest.NewRecorder()
		s.rotateStart(w, req5("POST", "/", "", f), r)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Choose the card parts to replace.") || v.begun != 0 {
			t.Fatalf("%v: %d %d\n%s", f, w.Code, v.begun, w.Body.String())
		}
	}
	w = httptest.NewRecorder()
	s.rotateStart(w, req5("POST", "/", "", url.Values{"parts": {"recovery"}, "pad": {strings.Repeat("a", 16<<10)}}), r)
	if w.Code != http.StatusBadRequest || v.begun != 0 || strings.Count(w.Body.String(), "Bad request") != 1 ||
		strings.Contains(w.Body.String(), "Choose the card parts") {
		t.Fatalf("an oversized body: %d\n%s", w.Code, w.Body.String())
	}
	v.beginErr = &VaultError{http.StatusBadRequest, "that code did not work"}
	w = httptest.NewRecorder()
	s.rotateStart(w, req5("POST", "/", "", url.Values{"parts": {"recovery"}}), r)
	if b := html.UnescapeString(w.Body.String()); w.Code != http.StatusBadRequest || !strings.Contains(b, "I could not do that: that code did not work.") ||
		strings.Contains(b, "/rotate/card") || w.Header().Get("Location") != "" {
		t.Fatalf("a refused start: %d %q\n%s", w.Code, w.Header().Get("Location"), b)
	}
}

func rotateDoneWithAnUndrawableCode(t *testing.T) {
	s := bare5Server(Config{})
	r := rotation5(&rot5Vault{}, nil)
	tok := session5('a')
	r.res, r.resOwner, r.resUntil = &RotationResult{Enrollment: strings.Repeat("A", 8000)}, tokenKey(tok), time.Now().Add(time.Hour)
	w := httptest.NewRecorder()
	s.rotateDone(w, req5("GET", "/done", tok, nil), r)
	if !strings.Contains(w.Body.String(), "I could not draw the code generator. Show it again with your recovery key.") {
		t.Fatalf("an undrawable code:\n%s", w.Body.String())
	}
}

func rotateEnrollAndShowRefusals(t *testing.T) {
	s := bare5Server(Config{})
	v := &rot5Vault{enrollErr: &VaultError{http.StatusForbidden, "that key did not work"}}
	r := rotation5(v, nil)
	enroll := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.rotateEnroll(w, req5("POST", "/enroll", "", url.Values{"code": {"123456"}}), r)
		return w
	}
	if w := enroll(); w.Code != http.StatusForbidden || !strings.Contains(html.UnescapeString(w.Body.String()), "I could not do that: that key did not work.") {
		t.Fatalf("a refused enroll: %d\n%s", w.Code, w.Body.String())
	}
	v.enrollErr = nil
	if w := enroll(); w.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(w.Body.String(), "That code did not match. Check the new entry in your code generator and try again.") {
		t.Fatalf("a wrong code: %d\n%s", w.Code, w.Body.String())
	}
	v.enrolled = true
	if w := enroll(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "The new code generator is confirmed.") {
		t.Fatalf("a right code: %d\n%s", w.Code, w.Body.String())
	}
	v.showErr = &VaultError{http.StatusForbidden, "that key did not work"}
	w := httptest.NewRecorder()
	s.rotateShow(w, req5("POST", "/show", "", url.Values{"recovery": {"SYNTH-RK"}}), r)
	if b := html.UnescapeString(w.Body.String()); w.Code != http.StatusForbidden || !strings.Contains(b, "I could not do that: that key did not work.") ||
		strings.Contains(b, "<svg") {
		t.Fatalf("a refused show: %d\n%s", w.Code, b)
	}
}
