package route

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

// REQ: CAP-9
//
// Row ROUTE-openai-error-passthrough (#6614): a provider's error body
// never reaches the guest verbatim, on the exhausted path or the direct
// 4xx path, for either provider (R7). The guest keeps the status, a type
// and a code from fixed sets; the provider's wording goes to the owner in
// the audit decision.

const (
	nonStream     = `{"model":"default","messages":[{"role":"user","content":"hi"}]}`
	creditWording = "Your credit balance is too low to access the Anthropic API."
	anthropicLow  = `{"type":"error","error":{"type":"invalid_request_error","message":"` + creditWording + `"}}`
	oaContextLong = `{"error":{"message":"This model's maximum context length is 8192 tokens. Your plan: tier-1 org-secret.","type":"invalid_request_error","param":"messages","code":"context_length_exceeded"}}`
)

type guestErr struct {
	Error struct {
		Message, Type string
		Code          any
	}
}

func readGuestErr(t *testing.T, b []byte) guestErr {
	t.Helper()
	var e guestErr
	if err := json.Unmarshal(b, &e); err != nil {
		t.Fatalf("guest body is not an error object: %s", b)
	}
	return e
}

// reasonClass is a decision reason's text before its first quote, which
// must be fixed text (ADP-10's coalescing key).
func reasonClass(r string) string { c, _, _ := strings.Cut(r, `"`); return c }

// The issue's repro: one OpenAI route answering 429 insufficient_quota on a
// non-stream call. The guest gets the 429 as a rate-limit error with no
// wording and no billing code; the owner's failover record has the wording.
func TestOpenAIQuotaErrorStaysWithOwner(t *testing.T) {
	r := newRig(t, rigOpts{rule: Rule{"default": {{Provider: "openai", Model: "gpt-fixture"}}}})
	r.up.set(hostOpenAI, serveFixture(429, "application/json", fixture(t, "openai_insufficient_quota.json")))
	w := r.do(t, "m1", nonStream)
	if w.Code != 429 || strings.Contains(w.Body.String(), "quota") || strings.Contains(w.Body.String(), "billing") {
		t.Fatalf("guest saw %d %s", w.Code, w.Body)
	}
	e := readGuestErr(t, w.Body.Bytes())
	if e.Error.Type != "rate_limit_error" || e.Error.Code != "" || e.Error.Message != "provider error (HTTP 429)" {
		t.Fatalf("guest error %+v", e)
	}
	var failover *Decision
	r.mu.Lock()
	for i := range r.decisions {
		if r.decisions[i].Outcome == Failover {
			failover = &r.decisions[i]
		}
	}
	r.mu.Unlock()
	if failover == nil || !strings.Contains(failover.Reason, "exceeded your current quota") {
		t.Fatalf("owner failover record %+v", failover)
	}
	if c := reasonClass(failover.Reason); c != "route exhausted or unavailable: " {
		t.Fatalf("class %q", c)
	}
}

// Anthropic answers an empty credit balance with a 400, which does not fail
// over: the direct path. The guest keeps the 400 and its type only.
func TestAnthropicBillingErrorStaysWithOwner(t *testing.T) {
	r := newRig(t, rigOpts{rule: Rule{"default": {{Provider: "anthropic", Model: "claude-fixture"}}}})
	r.up.set(hostAnthropic, serveFixture(400, "application/json", []byte(anthropicLow)))
	w := r.do(t, "m1", nonStream)
	if w.Code != 400 || strings.Contains(w.Body.String(), "credit") {
		t.Fatalf("guest saw %d %s", w.Code, w.Body)
	}
	e := readGuestErr(t, w.Body.Bytes())
	if e.Error.Type != "invalid_request_error" || e.Error.Code != "invalid_request_error" || e.Error.Message != "provider error (HTTP 400)" {
		t.Fatalf("guest error %+v", e)
	}
	d := r.lastDecision()
	if !strings.Contains(d.Reason, creditWording) || reasonClass(d.Reason) != "provider error: " {
		t.Fatalf("owner decision %+v", d)
	}
}

// Both providers on the exhausted path: the last failure's wording stays
// out of the guest's answer.
func TestExhaustedRoutesHideWording(t *testing.T) {
	r := newRig(t, rigOpts{})
	r.up.set(hostAnthropic, serveFixture(429, "application/json", fixture(t, "anthropic_rate_limit.json")))
	r.up.set(hostOpenAI, serveFixture(429, "application/json", fixture(t, "openai_insufficient_quota.json")))
	w := r.do(t, "m1", nonStream)
	b := w.Body.String()
	if w.Code != 429 || strings.Contains(b, "quota") || strings.Contains(b, "rate limit") || !strings.Contains(b, "provider error (HTTP 429)") {
		t.Fatalf("guest saw %d %s", w.Code, b)
	}
}

// OpenAI on the direct path: the code the guest's client branches on
// (compaction on context_length_exceeded) survives; the message does not.
func TestOpenAIRequestCodeSurvives(t *testing.T) {
	r := newRig(t, rigOpts{rule: Rule{"default": {{Provider: "openai", Model: "gpt-fixture"}}}})
	r.up.set(hostOpenAI, serveFixture(400, "application/json", []byte(oaContextLong)))
	w := r.do(t, "m1", nonStream)
	e := readGuestErr(t, w.Body.Bytes())
	if w.Code != 400 || e.Error.Type != "invalid_request_error" || e.Error.Code != "context_length_exceeded" || strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("guest saw %d %s", w.Code, w.Body)
	}
	if d := r.lastDecision(); !strings.Contains(d.Reason, "org-secret") {
		t.Fatalf("owner decision %+v", d)
	}
}

// L3 and Potency on #6956: a context overflow from either provider keeps a
// signal the guest's client matches to compact (code and message), with no
// provider wording.
func TestContextOverflowKeepsSignal(t *testing.T) {
	want := "provider error (HTTP 400): context_length_exceeded"
	cases := []struct {
		p    Provider
		body string
	}{
		{Anthropic(), `{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 210000 tokens > 200000 maximum"}}`},
		{OpenAI(), oaContextLong},
	}
	for _, c := range cases {
		out := c.p.Error(400, []byte(c.body))
		e := readGuestErr(t, out)
		if e.Error.Type != "invalid_request_error" || e.Error.Code != "context_length_exceeded" || e.Error.Message != want ||
			strings.Contains(string(out), "210000") || strings.Contains(string(out), "secret") {
			t.Fatalf("%s: %s", c.p.Name(), out)
		}
	}
	// Only the overflow wording on an invalid request maps to it.
	for _, b := range []string{
		`{"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low. prompt is too long"}}`,
		`{"type":"error","error":{"type":"api_error","message":"prompt is too long"}}`,
	} {
		if out := Anthropic().Error(400, []byte(b)); strings.Contains(string(out), "context_length") {
			t.Fatalf("%s: %s", b, out)
		}
	}
	// Through the router, on the direct path.
	r := newRig(t, rigOpts{rule: Rule{"default": {{Provider: "anthropic", Model: "claude-fixture"}}}})
	r.up.set(hostAnthropic, serveFixture(400, "application/json", []byte(cases[0].body)))
	if w := r.do(t, "m1", nonStream); w.Code != 400 || !strings.Contains(w.Body.String(), want) || strings.Contains(w.Body.String(), "210000") {
		t.Fatalf("guest saw %d %s", w.Code, w.Body)
	}
}

// openAI.Error keeps only types and codes from fixed sets.
func TestOpenAIErrorVocabulary(t *testing.T) {
	cases := []struct {
		status          int
		body            string
		wantTyp, wantCd string
	}{
		{429, `{"error":{"type":"insufficient_quota","code":"insufficient_quota","message":"m"}}`, "rate_limit_error", ""},
		{403, `{"error":{"type":"billing_hard_limit","code":"org-acme","message":"m"}}`, "permission_error", ""},
		{402, `{"error":{"type":"","code":7,"message":"m"}}`, "invalid_request_error", ""},
		{503, `{"error":{"type":"weird","code":null,"message":"m"}}`, "server_error", ""},
		{500, `{"error":{"type":"weird","message":"m"}}`, "server_error", ""},
		{499, `{"error":{"type":"weird","message":"m"}}`, "invalid_request_error", ""},
		{429, `{"error":{"type":"rate_limit_error","code":"rate_limit_exceeded","message":"m"}}`, "rate_limit_error", "rate_limit_exceeded"},
		{404, `{"error":{"type":"not_found_error","code":"model_not_found","message":"m"}}`, "not_found_error", ""},
		{401, `{"error":{"type":"authentication_error","code":"invalid_api_key","message":"m"}}`, "authentication_error", ""},
	}
	for _, c := range cases {
		out := OpenAI().Error(c.status, []byte(c.body))
		e := readGuestErr(t, out)
		if e.Error.Type != c.wantTyp || e.Error.Code != c.wantCd || strings.Contains(string(out), `"m"`) {
			t.Fatalf("%d %s: got %s", c.status, c.body, out)
		}
	}
	// A body that is not an error object gets the status's type and the
	// generic message, whatever it says.
	for _, b := range []string{"<html>bad gateway</html>", `{"error":null}`, `{"other":1}`, "egress denied: org-SECRET"} {
		out := OpenAI().Error(429, []byte(b))
		e := readGuestErr(t, out)
		if e.Error.Type != "rate_limit_error" || e.Error.Code != "" || e.Error.Message != "provider error (HTTP 429)" {
			t.Fatalf("%q: got %s", b, out)
		}
	}
}

// Security release on #6956: a provider's plain-text "egress denied:" body
// must not pass as the proxy's own denial, on either path.
func TestProviderCannotPoseAsDenial(t *testing.T) {
	posed := []byte("egress denied: Your credit balance is too low; org org-SECRET")
	for _, status := range []int{400, 429} {
		r := newRig(t, rigOpts{rule: Rule{"default": {{Provider: "openai", Model: "gpt-fixture"}}}})
		r.up.set(hostOpenAI, serveFixture(status, "text/plain", posed))
		w := r.do(t, "m1", nonStream)
		if w.Code != status || strings.Contains(w.Body.String(), "SECRET") || strings.Contains(w.Body.String(), "egress denied") {
			t.Fatalf("%d: guest saw %d %s", status, w.Code, w.Body)
		}
	}
	// The router's wrapper itself: only the proxy (p nil) keeps the wording.
	for _, c := range []struct {
		p    Provider
		keep bool
	}{{nil, true}, {nilError{OpenAI()}, false}} {
		w := httptest.NewRecorder()
		(&Router{}).writeError(w, 403, nil, c.p, posed)
		if got := strings.Contains(w.Body.String(), "SECRET"); got != c.keep {
			t.Fatalf("p=%v: %s", c.p, w.Body)
		}
	}
}

// nilError is a provider whose Error gives nothing usable.
type nilError struct{ Provider }

func (nilError) Error(int, []byte) []byte { return nil }

// Anthropic: an unknown type (billing_error) is not passed on as the code.
func TestAnthropicUnknownTypeDropsCode(t *testing.T) {
	out := Anthropic().Error(402, []byte(`{"type":"error","error":{"type":"billing_error","message":"card declined"}}`))
	e := readGuestErr(t, out)
	if e.Error.Type != "server_error" || e.Error.Code != "" || strings.Contains(string(out), "declined") {
		t.Fatalf("%s", out)
	}
}

// The owner's reason: type and message of an error object, else the body,
// clipped either way to valid UTF-8.
func TestProviderReason(t *testing.T) {
	if r := providerReason([]byte(anthropicLow)); r != "invalid_request_error: "+creditWording {
		t.Fatalf("%q", r)
	}
	if r := providerReason([]byte(`{"error":{"message":"only message"}}`)); r != "only message" {
		t.Fatalf("%q", r)
	}
	if r := providerReason([]byte(`{"error":{"type":"t"}}`)); r != "t: " {
		t.Fatalf("%q", r)
	}
	if r := providerReason([]byte(`{"error":{}}`)); r != `{"error":{}}` {
		t.Fatalf("%q", r)
	}
	if r := providerReason([]byte("  <html>bad gateway</html>\n")); r != "<html>bad gateway</html>" {
		t.Fatalf("%q", r)
	}
	if r := providerReason(nil); r != "" {
		t.Fatalf("%q", r)
	}
	if r := providerReason([]byte(strings.Repeat("é", 4096))); len(r) > maxLateReason || !utf8.ValidString(r) {
		t.Fatalf("unbounded reason (%d bytes)", len(r))
	}
}

// A served call with no provider error carries no reason.
func TestServedCallHasNoReason(t *testing.T) {
	r := newRig(t, rigOpts{rule: Rule{"default": {{Provider: "openai", Model: "gpt-fixture"}}}})
	r.up.set(hostOpenAI, serveFixture(200, "application/json", fixture(t, "openai_completion.json")))
	r.do(t, "m1", nonStream)
	if d := r.lastDecision(); d.Outcome != Served || d.Reason != "" {
		t.Fatalf("%+v", d)
	}
}
