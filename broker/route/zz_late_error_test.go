package route

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

// REQ: PLN-7
//
// Row ROUTE-anthropic-late-error (#6605): a provider error after the
// stream started reaches the guest only as the generic "provider stream
// error" for both providers (R7), and the owner still learns the
// provider's reason from the served call's audit decision (Potency note,
// #6605 comment of 11-23).

const billingEvent = "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"Your credit balance is too low to access the Anthropic API.\"}}\n\n"

func anthropicStarted(t *testing.T) string {
	t.Helper()
	full := fixture(t, "anthropic_stream.sse")
	return string(full[:bytes.Index(full, []byte("event: content_block_start"))])
}

func TestAnthropicLateBillingErrorIsGeneric(t *testing.T) {
	var out bytes.Buffer
	_, err := Anthropic().Stream(&out, func() {}, strings.NewReader(anthropicStarted(t)+billingEvent), "default", false)
	if err == nil || err == errNotStarted {
		t.Fatalf("late error: %v", err)
	}
	s := out.String()
	if strings.Contains(s, "credit") || strings.Contains(s, "[DONE]") ||
		!strings.Contains(s, string(apiError("provider stream error", "invalid_request_error", ""))) {
		t.Fatalf("guest must see only the generic error with the mapped type: %s", s)
	}
	if !strings.Contains(err.Error(), "credit balance is too low") || !strings.Contains(err.Error(), "invalid_request_error") {
		t.Fatalf("the reason must stay with the router: %v", err)
	}
}

// An unknown or missing type still ends with the generic server_error.
func TestAnthropicLateErrorUnknownType(t *testing.T) {
	for _, ev := range []string{
		"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"novel_error\",\"message\":\"m\"}}\n\n",
		"event: error\ndata: {\"type\":\"error\"}\n\n",
	} {
		var out bytes.Buffer
		if _, err := Anthropic().Stream(&out, func() {}, strings.NewReader(anthropicStarted(t)+ev), "default", false); err == nil {
			t.Fatal("no error")
		}
		if !strings.Contains(out.String(), string(apiError("provider stream error", "server_error", ""))) {
			t.Fatalf("%s", out.String())
		}
	}
}

// The reason names the provider's type before its message, and a bare
// message or a missing error still says what happened.
func TestLateErrorReasonText(t *testing.T) {
	for _, c := range []struct{ typ, msg, want string }{
		{"billing_error", "m", "billing_error: m"},
		{"", "m", "m"},
	} {
		if got := newLateError(c.typ, c.msg).(lateError).reason; got != c.want {
			t.Fatalf("%q %q: %q", c.typ, c.msg, got)
		}
	}
	var out bytes.Buffer
	_, err := Anthropic().Stream(&out, func() {}, strings.NewReader(anthropicStarted(t)+"event: error\ndata: {\"type\":\"error\"}\n\n"), "default", false)
	if err == nil || err.Error() != "provider stream ended with an error: error event without detail" {
		t.Fatalf("%v", err)
	}
	// An OpenAI error that is not an object is kept as sent.
	oa := fixture(t, "openai_stream.sse")
	src := string(oa[:bytes.Index(oa, []byte("\n\n"))+2]) + "data: {\"error\":\"quota gone\"}\n\n"
	out.Reset()
	_, err = OpenAI().Stream(&out, func() {}, strings.NewReader(src), "default", false)
	if err == nil || err.Error() != `provider stream ended with an error: "quota gone"` {
		t.Fatalf("%v", err)
	}
}

func TestLateErrorReasonReachesOwnerAudit(t *testing.T) {
	stream := `{"model":"default","stream":true,"messages":[{"role":"user","content":"hi"}]}`
	cases := []struct {
		provider, model, host, body, want string
	}{
		{"anthropic", "claude-fixture", hostAnthropic, "", "credit balance is too low"},
		{"openai", "gpt-fixture", hostOpenAI, "", "exceeded your current quota"},
	}
	cases[0].body = anthropicStarted(t) + billingEvent
	oa := fixture(t, "openai_stream.sse")
	cases[1].body = string(oa[:bytes.Index(oa, []byte("\n\n"))+2]) +
		"data: " + strings.TrimSpace(string(fixture(t, "openai_insufficient_quota.json"))) + "\n\n"
	for _, c := range cases {
		r := newRig(t, rigOpts{rule: Rule{"default": {{Provider: c.provider, Model: c.model}}}})
		r.up.set(c.host, serveFixture(200, "text/event-stream", []byte(c.body)))
		w := r.do(t, "m1", stream)
		if b := w.Body.String(); strings.Contains(b, c.want) || !strings.Contains(b, "provider stream error") {
			t.Fatalf("%s: guest saw %s", c.provider, b)
		}
		d := r.lastDecision()
		if d.Outcome != Served || !strings.Contains(d.Reason, c.want) {
			t.Fatalf("%s: owner decision %+v", c.provider, d)
		}
		// The wording sits inside a quote, so the reason's class is fixed
		// text (ADP-10's coalescing key).
		if cls, _, _ := strings.Cut(d.Reason, `"`); cls != "provider stream error after output started: " {
			t.Fatalf("%s: class %q", c.provider, cls)
		}
	}
}

// A served stream that ends normally carries no reason.
func TestServedStreamHasNoReason(t *testing.T) {
	r := newRig(t, rigOpts{rule: Rule{"default": {{Provider: "anthropic", Model: "claude-fixture"}}}})
	r.up.set(hostAnthropic, serveFixture(200, "text/event-stream", fixture(t, "anthropic_stream.sse")))
	r.do(t, "m1", `{"model":"default","stream":true,"messages":[{"role":"user","content":"hi"}]}`)
	if d := r.lastDecision(); d.Outcome != Served || d.Reason != "" {
		t.Fatalf("%+v", d)
	}
}

// The provider's wording is clipped, so a hostile or huge error cannot
// flood the owner's log.
func TestLateErrorReasonIsBounded(t *testing.T) {
	long := strings.Repeat("x", 4096)
	ev := "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"" + long + "\"}}\n\n"
	var out bytes.Buffer
	_, err := Anthropic().Stream(&out, func() {}, strings.NewReader(anthropicStarted(t)+ev), "default", false)
	var late lateError
	if !errors.As(err, &late) || len(late.reason) != maxLateReason {
		t.Fatalf("unbounded reason: %v", err)
	}
	// Clipping inside a multi-byte rune leaves valid UTF-8.
	if r := newLateError("t", strings.Repeat("é", maxLateReason)).(lateError).reason; !utf8.ValidString(r) || len(r) > maxLateReason {
		t.Fatalf("clipped reason %q", r[len(r)-4:])
	}
}
