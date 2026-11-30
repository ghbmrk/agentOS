package sipline_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"

	"github.com/ghbmrk/agentos/broker/modem/sipline"
	"github.com/ghbmrk/agentos/broker/modem/sipsim"
	"github.com/ghbmrk/agentos/broker/netguard"
	"github.com/ghbmrk/agentos/broker/smsapi"
)

// REQ: ADP-12, CRED-1, CH-1
//
// MUT-kill-6679-sipline (#6913): tests that pin sipline.go's own rules,
// each named for the rule; the survivors they kill are listed in the PR.

// Numbers, named senders and phone numbers are held to their exact
// bounds: 3 to 15 digits, every digit 0-9, printable ASCII names.
func TestSiplineNumbersAndNamesHoldTheirExactBounds(t *testing.T) {
	for in, want := range map[string]string{"+12": "+12", "+1 (999) 0": "+19990"} {
		if got, err := sipline.E164(in); err != nil || got != want {
			t.Errorf("E164(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, n := range []string{"123", "+199", "123456789012345"} {
		if _, err := sipline.NumberURI(domain, false, n); err != nil {
			t.Errorf("NumberURI(%q): %v", n, err)
		}
	}
	if _, err := sipline.NumberURI(domain, false, "1234567890123456"); !errors.Is(err, sipline.ErrNumber) {
		t.Errorf("16 digits: %v", err)
	}
	for s, want := range map[string]bool{"123": true, "+199": true, "123456789012345": true,
		"12": false, "1234567890123456": false, "12a": false} {
		if got := sipline.Phone(s); got != want {
			t.Errorf("Phone(%q) = %v", s, got)
		}
	}
	for in, want := range map[string]string{"a b\x7fc~": "abc~", "": "unknown", " \x7f": "unknown"} {
		if got := sipline.SenderName(in); got != want {
			t.Errorf("SenderName(%q) = %q, want %q", in, got, want)
		}
	}
}

// The provider's P-Asserted-Identity is read without its parameters, and
// a request with no sender at all is nobody's.
func TestSiplineSenderReadsTheAssertedNumberWithoutParameters(t *testing.T) {
	req := sip.NewRequest(sip.MESSAGE, sip.Uri{Scheme: "sip", User: user, Host: domain})
	req.AppendHeader(sip.NewHeader("P-Asserted-Identity", "<tel:+15550000777;verstat=TN-Validation-Passed>"))
	if from, ok := sipline.Sender(domain, req); from != shopNum || !ok {
		t.Fatalf("asserted sender %q %v", from, ok)
	}
	bare := sip.NewRequest(sip.MESSAGE, sip.Uri{Scheme: "sip", User: user, Host: domain})
	if from, ok := sipline.Sender(domain, bare); from != "" || ok {
		t.Fatalf("no sender: %q %v", from, ok)
	}
}

// A clip an hour old no longer counts against the line's hourly limit.
func TestSiplineClipsAnHourOldNoLongerCount(t *testing.T) {
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var clips []time.Time
	for range 20 {
		clips = append(clips, at.Add(-time.Hour))
	}
	if !sipline.AllowClip(clips, nil, "+15550000999", at) {
		t.Fatal("clips an hour old still count")
	}
	if sipline.AllowClip(append(clips[:0:0], clips...), nil, "+15550000999", at.Add(-time.Second)) {
		t.Fatal("20 clips within the hour allowed another")
	}
}

// A call the line cannot give an audio socket or a dialog is refused
// with that reason, and nothing is left half claimed.
func TestSiplineAClaimThatCannotCompleteFails(t *testing.T) {
	invite := func(contact bool) *sip.Request {
		r := sip.NewRequest(sip.INVITE, sip.Uri{Scheme: "sip", User: user, Host: domain})
		if contact {
			r.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "127.0.0.1"}})
		}
		return r
	}
	if err := sipline.Claim(nil, "not-an-address", invite(true)); err == nil || !strings.Contains(err.Error(), "no address for call audio") {
		t.Fatalf("no address: %v", err)
	}
	if err := sipline.Claim(net.IPv4(192, 0, 2, 1), "", invite(true)); err == nil {
		t.Fatal("an audio socket on an address the host lacks")
	}
	if err := sipline.Claim(net.IPv4(127, 0, 0, 1), "", invite(false)); !errors.Is(err, sipgo.ErrDialogInviteNoContact) {
		t.Fatalf("no contact: %v", err)
	}
}

// Open refuses a Server without a port, and verifies the provider under
// the name the TLS config gives, not the Server's host.
func TestSiplineOpenChecksTheServerAndTheNameItVerifies(t *testing.T) {
	p := provider(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg := config(p, vault(p))
	cfg.Server = "127.0.0.1"
	if _, err := sipline.Open(ctx, cfg); err == nil || !strings.Contains(err.Error(), "sipline: Server:") {
		t.Fatalf("no port: %v", err)
	}
	cfg = config(p, vault(p))
	cfg.TLS = &tls.Config{RootCAs: p.Roots, ServerName: "other.test"}
	if l, err := sipline.Open(ctx, cfg); err == nil {
		_ = l.Close()
		t.Fatal("opened against a certificate for another name")
	}
}

// ctxSigner signs for the vault and keeps each context it was given, so
// a test can check the line released it.
type ctxSigner struct {
	s    sipline.Signer
	err  error
	mu   sync.Mutex
	ctxs []context.Context
}

func (c *ctxSigner) Sign(ctx context.Context, ch sipline.Challenge) (string, error) {
	c.mu.Lock()
	c.ctxs = append(c.ctxs, ctx)
	err := c.err
	c.mu.Unlock()
	if err != nil {
		return "", err
	}
	if c.s == nil {
		return `Digest username="u"`, nil
	}
	return c.s.Sign(ctx, ch)
}

// live counts the contexts not yet done, of those given after the first
// from (Open's own context is the caller's).
func (c *ctxSigner) live(from int) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, ctx := range c.ctxs[from:] {
		if ctx.Err() == nil {
			n++
		}
	}
	return n
}

func (c *ctxSigner) asked() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.ctxs)
}

// The line renews at half the granted lifetime, follows each new grant,
// and stays registered while renewals succeed; every renewal's context
// is released.
func TestSiplineRenewalsFollowTheGrant(t *testing.T) {
	p := provider(t)
	p.Grant(1)
	s := &ctxSigner{s: vault(p)}
	cfg := config(p, s)
	l := open(t, p, cfg)
	start := time.Now()
	eventually(t, "two renewals", func() bool { return p.Authenticated("REGISTER") >= 3 })
	if d := time.Since(start); d > 1600*time.Millisecond {
		t.Fatalf("two renewals took %v at a 1s grant", d)
	}
	if !l.Registered() {
		t.Fatal("not registered after successful renewals")
	}
	if n := s.live(1); n > 1 {
		t.Fatalf("%d signing contexts still live", n)
	}
	// A longer grant is followed: no renewal for its first half.
	p.Grant(60)
	eventually(t, "a renewal granted 60s", func() bool { return p.Registered(user) == 60 })
	n := p.Authenticated("REGISTER")
	time.Sleep(1200 * time.Millisecond)
	if m := p.Authenticated("REGISTER"); m > n {
		t.Fatalf("%d renewals after a 60s grant", m-n)
	}
}

// A lifetime the provider grants as 0, or as minutes, is not read as a
// lifetime of nanoseconds: the line does not renew in a loop.
func TestSiplineGrantsAreReadInSeconds(t *testing.T) {
	for _, g := range []uint32{0, 60} {
		p := provider(t)
		p.Grant(g)
		open(t, p, config(p, vault(p)))
		time.Sleep(300 * time.Millisecond)
		if n := p.Authenticated("REGISTER"); n > 1 {
			t.Fatalf("grant %d: %d registrations in 300ms", g, n)
		}
	}
}

// A failed renewal marks the line unregistered, with no logger set, and
// a closed line stops renewing.
func TestSiplineAFailedRenewalUnregistersAndCloseStopsRenewing(t *testing.T) {
	p := provider(t)
	p.Grant(1)
	l := open(t, p, config(p, vault(p)))
	p.Refuse("REGISTER", 403)
	eventually(t, "the line unregistered", func() bool { return !l.Registered() })

	p2 := provider(t)
	p2.Grant(1)
	var buf lockedBuf
	cfg := config(p2, vault(p2))
	cfg.Log = slog.New(slog.NewTextHandler(&buf, nil))
	l2 := open(t, p2, cfg)
	_ = l2.Close()
	n := p2.Authenticated("REGISTER")
	time.Sleep(1500 * time.Millisecond)
	if s := buf.String(); strings.Contains(s, "renewal failed") || p2.Authenticated("REGISTER") != n {
		t.Fatalf("a closed line kept renewing:\n%s", s)
	}
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *lockedBuf) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lockedBuf) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// Close hangs up the line's call and releases its unregistering context;
// a text the vault will not sign fails rather than crashing.
func TestSiplineCloseHangsUpAndAnUnsignedTextFails(t *testing.T) {
	p := provider(t)
	s := &ctxSigner{s: vault(p)}
	l := open(t, p, config(p, s))
	opened := s.asked()
	go func() { _, _ = l.Dial(context.Background(), shopNum) }()
	var far *sipsim.Call
	select {
	case far = <-p.Calls():
	case <-time.After(3 * time.Second):
		t.Fatal("no call")
	}
	_ = far.Ring()
	_ = l.Close()
	select {
	case <-far.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("Close left the call ringing")
	}
	if n := s.live(opened); n != 0 {
		t.Fatalf("%d signing contexts live after Close", n)
	}

	p2 := provider(t)
	s2 := &ctxSigner{s: vault(p2)}
	l2 := open(t, p2, config(p2, s2))
	s2.mu.Lock()
	s2.err = errors.New("vault gone")
	s2.mu.Unlock()
	if err := l2.Send(shopNum, "hi"); err == nil {
		t.Fatal("a text the vault would not sign was sent")
	}
}

// ctxTexts is a texting account that honours its contexts and keeps them.
type ctxTexts struct {
	mu      sync.Mutex
	ctxs    []context.Context
	expired int
	in      []smsapi.Inbound
	err     error
}

func (c *ctxTexts) keep(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx.Err() != nil {
		c.expired++
	}
	c.ctxs = append(c.ctxs, ctx)
}

func (c *ctxTexts) Send(ctx context.Context, to, text string) error {
	c.keep(ctx)
	return nil
}

func (c *ctxTexts) Poll(ctx context.Context) ([]smsapi.Inbound, error) {
	c.keep(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	in := c.in
	c.in = nil
	return in, c.err
}

func (c *ctxTexts) state() (n, live, expired int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ctx := range c.ctxs[:max(len(c.ctxs)-1, 0)] { // all but a poll in flight
		if ctx.Err() == nil {
			live++
		}
	}
	return len(c.ctxs), live, c.expired
}

// The texting account gets live contexts that the line releases, a poll
// that failed delivers nothing, and nothing is logged when no text was
// dropped.
func TestSiplineTextingContextsAndPollErrors(t *testing.T) {
	restore := sipline.SetPollEvery(5 * time.Millisecond)
	defer restore()
	p := provider(t)
	tx := &ctxTexts{in: []smsapi.Inbound{{From: shopNum, Text: "partial"}}, err: errors.New("poll failed")}
	var buf lockedBuf
	cfg := config(p, vault(p))
	cfg.Texts = tx
	cfg.Log = slog.New(slog.NewTextHandler(&buf, nil))
	l := open(t, p, cfg)
	eventually(t, "polls", func() bool { n, _, _ := tx.state(); return n >= 3 })
	tx.mu.Lock()
	tx.in, tx.err = []smsapi.Inbound{{From: shopNum, Text: "hello"}}, nil
	tx.mu.Unlock()
	select {
	case m := <-l.Inbox():
		if m.Text != "hello" {
			t.Fatalf("a failed poll's text was delivered: %+v", m)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no text")
	}
	if err := l.Send(shopNum, "hi"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if n, live, expired := tx.state(); live != 0 || expired != 0 {
		t.Fatalf("of %d contexts, %d still live and %d expired on arrival", n, live, expired)
	}
	if s := buf.String(); strings.Contains(s, "dropped") {
		t.Fatalf("logged a drop of nothing:\n%s", s)
	}
}

// With no logger set, a full inbox drops polled texts without failing.
func TestSiplineAFullInboxWithNoLoggerDropsQuietly(t *testing.T) {
	restore := sipline.SetPollEvery(5 * time.Millisecond)
	defer restore()
	p := provider(t)
	var in []smsapi.Inbound
	for i := range 70 {
		in = append(in, smsapi.Inbound{From: shopNum, Text: fmt.Sprint(i)})
	}
	tx := &ctxTexts{in: in}
	cfg := config(p, vault(p))
	cfg.Texts = tx
	l := open(t, p, cfg)
	eventually(t, "polls", func() bool { n, _, _ := tx.state(); return n >= 3 })
	if len(l.Inbox()) != cap(l.Inbox()) {
		t.Fatalf("inbox %d of %d", len(l.Inbox()), cap(l.Inbox()))
	}
}

// With no FramePace set, the clip is still paced and played whole.
func TestSiplineTheClipPlaysAtTheDefaultPace(t *testing.T) {
	p := provider(t)
	cfg := withClip(p, 3)
	cfg.FramePace = 0
	open(t, p, cfg)
	c, err := p.RingLine(context.Background(), shopNum, user, sipsim.Ring{})
	if err != nil || c.Status != 200 {
		t.Fatalf("%v %v", c, err)
	}
	select {
	case <-c.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the line did not hang up after the clip")
	}
}

// A call the line declines leaves it free at once: declining is the end
// of the call, whether the line has no clip or the offer's audio address
// is refused; and a caller that never acknowledges frees the line as
// soon as it is hung up.
func TestSiplineADeclinedOrUnacknowledgedCallFreesTheLine(t *testing.T) {
	restore := sipline.SetInbound(100*time.Millisecond, 100*time.Millisecond, time.Now)
	defer restore()
	ctx := context.Background()
	free := func(t *testing.T, l *sipline.Line) {
		t.Helper()
		out, err := l.Dial(ctx, shopNum)
		if err != nil {
			t.Fatalf("the line is not free: %v", err)
		}
		_ = out.Hangup(ctx)
	}
	t.Run("no clip", func(t *testing.T) {
		p := provider(t)
		l := open(t, p, config(p, vault(p)))
		c, err := p.RingLine(ctx, "+15550000901", user, sipsim.Ring{})
		if err != nil || c.Status != 603 {
			t.Fatalf("%v %v", c, err)
		}
		free(t, l)
	})
	t.Run("refused audio address", func(t *testing.T) {
		p := provider(t)
		cfg := withClip(p, 3)
		cfg.Guard = sipline.ReachLoopback(netguard.New(netguard.Config{}))
		l := open(t, p, cfg)
		c, err := p.RingLine(ctx, "+15550000902", user, sipsim.Ring{Addr: "192.168.1.20"})
		if err != nil || c.Status != 603 {
			t.Fatalf("%v %v", c, err)
		}
		free(t, l)
	})
	t.Run("no ack", func(t *testing.T) {
		p := provider(t)
		l := open(t, p, withClip(p, 3))
		c, err := p.RingLine(ctx, "+15550000903", user, sipsim.Ring{NoAck: true})
		if err != nil || c.Status != 200 {
			t.Fatalf("%v %v", c, err)
		}
		time.Sleep(300 * time.Millisecond)
		free(t, l)
	})
}

// A negative Expiry registers nothing.
func TestSiplineANegativeExpiryRegistersNothing(t *testing.T) {
	r := startRegistrar(t, sip.StatusUnauthorized)
	cfg := r.config(&ctxSigner{})
	cfg.Expiry = -time.Second
	l, err := sipline.Open(context.Background(), cfg)
	if err == nil {
		_ = l.Close()
	}
	if first, regs := r.registers(); len(first)+len(regs) != 0 {
		t.Fatalf("%d REGISTERs for a negative Expiry", len(first)+len(regs))
	}
}

// A call to the line whose dialog sipgo ends (a CANCEL or a failed 2xx
// before the answer lands) ends with it: the line is free at once, not
// after the caller's waits (by default 4s for the ACK and 3s for audio,
// both longer than the 1.5s allowed here).
func TestSiplineACallWhoseDialogEndsFreesTheLine(t *testing.T) {
	p := provider(t)
	l := open(t, p, withClip(p, 3))
	ctx := context.Background()
	go func() { _, _ = p.RingLine(ctx, "+15550000906", user, sipsim.Ring{Silent: true}) }()
	eventually(t, "the call's dialog ended", func() bool { return sipline.EndCallDialog(l) })
	start := time.Now()
	for {
		out, err := l.Dial(ctx, shopNum)
		if err == nil {
			_ = out.Hangup(ctx)
			return
		}
		if time.Since(start) > 1500*time.Millisecond {
			t.Fatalf("the line is still busy: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
