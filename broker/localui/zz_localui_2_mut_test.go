package localui

import (
	"context"
	"crypto/tls"
	"html"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ghbmrk/agentos/broker/localapi"
	"github.com/ghbmrk/agentos/broker/owner"
)

// REQ: CH-9

// localui2Kills runs, as subtests of TestRecoveryKeyWithCRLFOpensTheSlot
// (through survivorKills' caller), the checks that kill
// MUT-kill-localui-2's mutgate survivors (#6766) in server.go, paused.go
// and accounts.go. They are subtests for the reason recoveryEdges gives.
func localui2Kills(t *testing.T) {
	t.Run("HTTPSRefusalsAnswerAlone", httpsRefusalsAnswerAlone)
	t.Run("HTTPSOriginIsThePageName", httpsOriginIsThePageName)
	t.Run("HTTPSCookieIsHostScoped", httpsCookieIsHostScoped)
	t.Run("PostOnlyRefusesOtherMethods", postOnlyRefusesOtherMethods)
	t.Run("RootAnswersAlone", rootAnswersAlone)
	t.Run("NotReadyAnswersAlone", notReadyAnswersAlone)
	t.Run("RefusalTextKeepsTheOwnerText", refusalTextKeepsTheOwnerText)
	t.Run("StopWithoutOwnerOrAfterIt", stopWithoutOwnerOrAfterIt)
	t.Run("ResumeNamesEachAnswer", resumeNamesEachAnswer)
	t.Run("SignOutFailureKeepsTheSession", signOutFailureKeepsTheSession)
	t.Run("HomeShowsTheGridCell", homeShowsTheGridCell)
	t.Run("AdoptSIMNamesEachAnswer", adoptSIMNamesEachAnswer)
	t.Run("ContactIsAVCardAttachment", contactIsAVCardAttachment)
	t.Run("PausedAnswersAlone", pausedAnswersAlone)
	t.Run("AskResumeStaleOrUnreachable", askResumeStaleOrUnreachable)
	t.Run("AccountCallsReleaseTheirBounds", accountCallsReleaseTheirBounds)
}

// opOwner answers the ops in fns itself and passes every other op on;
// calls counts each op it was asked.
type opOwner struct {
	Owner
	fns   map[string]func(args, out any) error
	calls map[string]int
}

func (o *opOwner) Call(ctx context.Context, op string, args, out any) error {
	if o.calls == nil {
		o.calls = map[string]int{}
	}
	o.calls[op]++
	if f := o.fns[op]; f != nil {
		return f(args, out)
	}
	if o.Owner == nil {
		return errNoOwner
	}
	return o.Owner.Call(ctx, op, args, out)
}

// wrapOwner puts an opOwner over the rig's owner.
func wrapOwner(r *rig, fns map[string]func(args, out any) error) *opOwner {
	o := &opOwner{Owner: r.srv.getOwner(), fns: fns}
	r.srv.SetOwner(o)
	return o
}

// httpsReq is a request over HTTPS to host with SNI name.
func httpsReq(method, host, name string) *http.Request {
	req := httptest.NewRequest(method, "https://"+host+"/", nil)
	req.Host, req.TLS = host, &tls.ConnectionState{ServerName: name}
	return req
}

// Over HTTPS a misdirected name, and over plain HTTP on the page name a
// post or a GET, each answer with their refusal or redirect alone.
func httpsRefusalsAnswerAlone(t *testing.T) {
	r := newRig(t)
	r.srv.cfg.HTTPS = true
	name := r.srv.cfg.Page.pageName()
	as := func(host, sni string) func(*http.Request) {
		return func(req *http.Request) {
			req.Host = host
			if sni != "" {
				req.TLS = &tls.ConnectionState{ServerName: sni}
			}
		}
	}
	// An unknown path: past the refusal the mux would add its own 404.
	if w := r.do("GET", "/no-such-page", nil, as(name, "other.example")); w.Code != http.StatusMisdirectedRequest || w.Body.String() != "Misdirected request\n" {
		t.Fatalf("misdirected SNI: %d %q", w.Code, w.Body)
	}
	if w := r.do("POST", "/no-such-page", nil, as(name, "")); w.Code != http.StatusForbidden || w.Body.String() != "Forbidden\n" || w.Header().Get("Location") != "" {
		t.Fatalf("plain post: %d %q", w.Code, w.Body)
	}
	w := r.do("GET", "/setup", nil, as(name, ""))
	if w.Code != http.StatusFound || w.Header().Get("Location") != "https://"+name+"/setup" || strings.Contains(strings.ToLower(w.Body.String()), "<!doctype") {
		t.Fatalf("plain get: %d %q\n%s", w.Code, w.Header().Get("Location"), w.Body)
	}
}

// Over HTTPS the page's origin is https://<page name>.
func httpsOriginIsThePageName(t *testing.T) {
	s := newRig(t).srv
	name := s.cfg.Page.pageName()
	if o := s.origin(httpsReq("GET", name, name)); o != "https://"+name {
		t.Fatalf("origin over HTTPS: %q", o)
	}
	plain := httptest.NewRequest("GET", "http://"+name+"/", nil)
	if o := s.origin(plain); o != "http://"+name {
		t.Fatalf("origin over HTTP on the page name: %q", o)
	}
}

// Over HTTPS the cookie is a Secure __Host- one.
func httpsCookieIsHostScoped(t *testing.T) {
	w := httptest.NewRecorder()
	setCookie(w, httpsReq("GET", "x", "x"), &http.Cookie{Name: "s", Value: "v", Path: "/p", Domain: "d"})
	if c := w.Header().Get("Set-Cookie"); !strings.HasPrefix(c, hostPrefix+"s=v") || !strings.Contains(c, "Secure") || !strings.Contains(c, "HttpOnly") || !strings.Contains(c, "SameSite=Strict") || strings.Contains(c, "Domain") {
		t.Fatalf("HTTPS cookie: %q", c)
	}
}

// post refuses another method with its Allow header, and never runs f.
func postOnlyRefusesOtherMethods(t *testing.T) {
	ran := false
	w := httptest.NewRecorder()
	(&Server{}).post(func(http.ResponseWriter, *http.Request) { ran = true })(w, httptest.NewRequest("GET", "/x", nil))
	if ran || w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "POST" {
		t.Fatalf("GET to a post form: ran %v, %d, Allow %q", ran, w.Code, w.Header().Get("Allow"))
	}
}

// The root answers an unknown path with a bare 404, and a signed-in
// phone goes home.
func rootAnswersAlone(t *testing.T) {
	r := newRecoveryRig(t)
	if w := r.do("GET", "/no-such-page", nil); w.Code != http.StatusNotFound || w.Body.String() != "404 page not found\n" || w.Header().Get("Location") != "" {
		t.Fatalf("unknown path: %d %q %q", w.Code, w.Body, w.Header().Get("Location"))
	}
	r.signIn()
	if w := r.do("GET", "/", nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/home" {
		t.Fatalf("signed-in root: %d %q", w.Code, w.Header().Get("Location"))
	}
}

// Without setup hooks or an answering agentosd the root is the not-ready
// page alone, not followed by a redirect.
func notReadyAnswersAlone(t *testing.T) {
	s, err := New(Config{Page: testPage()})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "http://10.42.0.1/", nil)
	w := httptest.NewRecorder()
	s.root(w, req)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), "See Other") {
		t.Fatalf("not ready: %d %q\n%s", w.Code, w.Header().Get("Location"), w.Body)
	}
}

func refusalTextKeepsTheOwnerText(t *testing.T) {
	if got := refusalText(localapi.RefusedTooMany, "canary-left"); got != "canary-left" {
		t.Fatalf("too many with a text: %q", got)
	}
}

// Without an owner channel stop goes to the status page alone; with one,
// a stop names its outcome.
func stopWithoutOwnerOrAfterIt(t *testing.T) {
	w := httptest.NewRecorder()
	(&Server{}).stop(w, httptest.NewRequest("POST", "/stop", nil))
	if loc := w.Header().Get("Location"); w.Code != http.StatusSeeOther || loc != "/status" {
		t.Fatalf("stop with no owner: %d %q", w.Code, loc)
	}
	s := &Server{}
	s.SetOwner(&opOwner{fns: map[string]func(args, out any) error{localapi.OpStop: func(any, any) error { return nil }}})
	w = httptest.NewRecorder()
	s.stop(w, httptest.NewRequest("POST", "/stop", nil))
	if loc := w.Result().Header.Get("Location"); loc != "/status?m=stopped" {
		t.Fatalf("stop: %d %q", w.Code, loc)
	}
	w = httptest.NewRecorder()
	(&Server{}).resume(w, httptest.NewRequest("POST", "/resume", nil))
	if loc := w.Result().Header.Get("Location"); loc != "/status" || strings.Count(w.Body.String(), "See Other") > 1 {
		t.Fatalf("resume with no owner: %d %q", w.Code, loc)
	}
}

func answered(a localapi.Answered, err error) func(args, out any) error {
	return func(_, out any) error {
		*out.(*localapi.Answered) = a
		return err
	}
}

// Each resume answer has its own page; a sign-in by code does not spend
// the code again on the resume; a proof is never sent.
func resumeNamesEachAnswer(t *testing.T) {
	r := newRecoveryRig(t)
	var sent []localapi.Resume
	o := wrapOwner(r.rig, nil)
	setResume := func(a localapi.Answered, err error) {
		o.fns = map[string]func(args, out any) error{localapi.OpResume: func(args, out any) error {
			sent = append(sent, args.(localapi.Resume))
			return answered(a, err)(args, out)
		}}
	}
	setResume(localapi.Answered{Text: "canary-resumed"}, nil)
	code := r.code()
	if w := r.post("/resume", url.Values{"code": {code}}); len(sent) != 1 || sent[0].Code != "" {
		t.Fatalf("resume by sign-in: %d, sent %+v", w.Code, sent)
	}
	o.fns[localapi.OpSignIn] = func(any, any) error { return Refused(localapi.ErrLimited) }
	r.jar, _ = cookiejar.New(nil)
	if w := r.post("/resume", url.Values{"code": {"123456"}}); len(sent) != 1 || !strings.Contains(html.UnescapeString(w.Body.String()), limitedText) || w.Header().Get("Location") != "" {
		t.Fatalf("refused sign-in: %d %q, sent %d", w.Code, w.Header().Get("Location"), len(sent))
	}
	delete(o.fns, localapi.OpSignIn)
	r.signIn()
	n := len(sent)
	if w := r.post("/resume", url.Values{"code": {owner.UnlockProofPrefix + "x"}}); len(sent) != n || !strings.Contains(html.UnescapeString(w.Body.String()), wrongCodeText) {
		t.Fatalf("a proof as the code: sent %d", len(sent)-n)
	}
	for _, c := range []struct {
		a    localapi.Answered
		err  error
		want string
	}{
		{localapi.Answered{}, Refused(localapi.ErrLimited), limitedText},
		{localapi.Answered{Refusal: localapi.RefusedCodeNeeded}, nil, resumeCodeText},
		{localapi.Answered{Refusal: localapi.RefusedTooMany, Text: "canary-too-many"}, nil, "canary-too-many"},
		{localapi.Answered{Refusal: localapi.RefusedWrongCode}, nil, wrongCodeText},
		{localapi.Answered{Text: "canary-resumed"}, nil, "canary-resumed"},
	} {
		setResume(c.a, c.err)
		w := r.post("/resume", url.Values{"code": {"123456"}})
		b := html.UnescapeString(w.Body.String())
		if c.a.Refusal == "" && c.err == nil && strings.Contains(b, wrongCodeText) {
			t.Fatalf("a resume named a wrong code:\n%s", b)
		}
		if !strings.Contains(b, c.want) || strings.Count(strings.ToLower(b), "<!doctype") != 1 {
			t.Fatalf("%+v %v: %d\n%s", c.a, c.err, w.Code, b)
		}
	}
	setResume(localapi.Answered{}, context.DeadlineExceeded)
	if w := r.post("/resume", url.Values{"code": {"123456"}}); w.Header().Get("Location") != "/status?m=resumefailed" || strings.Contains(strings.ToLower(w.Body.String()), "<!doctype") {
		t.Fatalf("failed resume: %d %q", w.Code, w.Header().Get("Location"))
	}
}

// A sign-out agentosd fails keeps the cookie and shows the failure alone.
func signOutFailureKeepsTheSession(t *testing.T) {
	r := newRecoveryRig(t)
	r.signIn()
	wrapOwner(r.rig, map[string]func(args, out any) error{localapi.OpSignOut: func(any, any) error { return context.DeadlineExceeded }})
	w := r.post("/signout", url.Values{})
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "" || !r.hasSessionCookie() {
		t.Fatalf("failed sign-out: %d %q %q", w.Code, w.Header().Get("Set-Cookie"), w.Header().Get("Location"))
	}
}

// With a SIM to adopt, the home page names the grid cell the code may be.
func homeShowsTheGridCell(t *testing.T) {
	r := newRecoveryRig(t)
	r.signIn()
	wrapOwner(r.rig, map[string]func(args, out any) error{
		localapi.OpLine:     func(_, out any) error { out.(*localapi.Line).SIM = "8944000000000000001"; return nil },
		localapi.OpGridCell: func(_, out any) error { out.(*localapi.Text).Text = "Q7"; return nil },
	})
	if b := r.get("/home"); !strings.Contains(b, "grid cell <b>Q7</b>") {
		t.Fatalf("home with a SIM names no cell:\n%s", b)
	}
}

// Each SIM adoption answer has its own text; a proof is never sent.
func adoptSIMNamesEachAnswer(t *testing.T) {
	r := newRecoveryRig(t)
	r.signIn()
	o := wrapOwner(r.rig, nil)
	w := r.post("/line/sim", url.Values{"code": {owner.UnlockProofPrefix + "x"}})
	if o.calls[localapi.OpSIM] != 0 || !strings.Contains(html.UnescapeString(w.Body.String()), wrongCodeText) {
		t.Fatalf("a proof as the code reached agentosd or was not named wrong: %d\n%s", o.calls[localapi.OpSIM], w.Body)
	}
	for _, c := range []struct {
		a    localapi.Answered
		err  error
		want string
	}{
		{localapi.Answered{}, Refused(localapi.ErrLimited), limitedText},
		{localapi.Answered{}, Refused(localapi.ErrBadArgs), simStaleText},
		{localapi.Answered{}, context.DeadlineExceeded, simFailedText},
		{localapi.Answered{Text: "canary-adopted"}, nil, "canary-adopted"},
	} {
		o.fns = map[string]func(args, out any) error{localapi.OpSIM: answered(c.a, c.err)}
		b := html.UnescapeString(r.post("/line/sim", url.Values{"code": {"123456"}}).Body.String())
		if !strings.Contains(b, c.want) || (c.err == nil && strings.Contains(b, wrongCodeText)) {
			t.Fatalf("%+v %v:\n%s", c.a, c.err, b)
		}
	}
}

// The box's contact downloads as a vCard file.
func contactIsAVCardAttachment(t *testing.T) {
	r := newRecoveryRig(t)
	w := r.do("GET", "/box.vcf", nil)
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/vcard") || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment; filename=") || !strings.HasSuffix(w.Header().Get("Content-Disposition"), `.vcf"`) {
		t.Fatalf("contact: %d %q %q", w.Code, w.Header().Get("Content-Type"), w.Header().Get("Content-Disposition"))
	}
}

// The paused page answers an unknown path and a missing owner alone, and
// bounds its form.
func pausedAnswersAlone(t *testing.T) {
	r := newRecoveryRig(t)
	r.signIn()
	if w := r.do("GET", "/paused/x", nil); w.Code != http.StatusNotFound || w.Body.String() != "404 page not found\n" {
		t.Fatalf("unknown paused path: %d %q", w.Code, w.Body)
	}
	big := strings.NewReader("grant=" + strings.Repeat("a", 17<<10))
	if w := r.do("POST", "/paused/", url.Values{}, func(req *http.Request) { req.Body = noCloser{big}; req.ContentLength = -1 }); w.Code != http.StatusBadRequest || w.Body.String() != "Bad request\n" {
		t.Fatalf("oversized paused form: %d %q", w.Code, w.Body)
	}
	w := httptest.NewRecorder()
	(&Server{}).paused(w, httptest.NewRequest("GET", "/", nil))
	if loc := w.Result().Header.Get("Location"); w.Code != http.StatusSeeOther || loc != "/status" {
		t.Fatalf("paused with no owner: %d %q", w.Code, loc)
	}
}

type noCloser struct{ *strings.Reader }

func (noCloser) Close() error { return nil }

// A resume ask agentosd reads as stale says so; another failure says it
// could not be asked.
func askResumeStaleOrUnreachable(t *testing.T) {
	s := &Server{}
	sess := tokenKey("tok")
	f := map[string][]string{"grant": {"g"}, "pause": {"p"}, "tok": {s.resumeToken(sess, "g", "p")}}
	for _, c := range []struct {
		err  error
		want string
	}{{Refused(localapi.ErrBadArgs), stalePage}, {context.DeadlineExceeded, pausedUnreachable}} {
		s.SetOwner(&opOwner{fns: map[string]func(args, out any) error{localapi.OpAskResume: func(any, any) error { return c.err }}})
		if _, got := s.askResume(context.Background(), "tok", sess, f); got != c.want {
			t.Fatalf("%v: %q", c.err, got)
		}
	}
}

// boundOwner keeps the context of its last call.
type boundOwner struct{ ctx context.Context }

func (o *boundOwner) Call(ctx context.Context, op string, args, out any) error {
	o.ctx = ctx
	return nil
}

// Each account call releases its bound when it returns.
func accountCallsReleaseTheirBounds(t *testing.T) {
	o := &boundOwner{}
	a := AgentosdAccounts{Owner: o}
	for name, call := range map[string]func(){
		"begin":  func() { a.Begin(context.Background(), "s", "a", "u", nil) },
		"finish": func() { a.Finish(context.Background(), "s", "a", "u", "p") },
		"plan":   func() { a.Plan(context.Background(), "s") },
	} {
		o.ctx = nil
		call()
		if o.ctx == nil || o.ctx.Err() == nil {
			t.Fatalf("%s returned with its bound still running", name)
		}
	}
}
