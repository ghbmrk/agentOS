//go:build unix

package sipline_test

// REQ: ADP-12
//
// SIP-route-pin (#6932, Security R1 on #6931): every route the provider
// gives a call must name the provider, so the line never connects to
// another host for it (ASSUMPTIONS SL15). Also kills the TLS ServerName
// (sipline.go) and dialog-context (call.go) mutants #6931 found.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"

	"github.com/ghbmrk/agentos/broker/modem/sipline"
	"github.com/ghbmrk/agentos/broker/modem/sipsim"
)

// certFor is a self-signed server certificate for names and ips.
func certFor(t *testing.T, names []string, ips []net.IP) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "route"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: names, IPAddresses: ips,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

// otherHost is a TLS server on another loopback address that counts the
// connections it is offered.
func otherHost(t *testing.T) (addr string, dials *atomic.Int32) {
	t.Helper()
	cert, _ := certFor(t, nil, []net.IP{net.IPv4(127, 0, 0, 2)})
	ln, err := tls.Listen("tcp", "127.0.0.2:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Skip(err) // no 127.0.0.2 (macOS without a loopback alias)
	}
	t.Cleanup(func() { _ = ln.Close() })
	dials = new(atomic.Int32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			_ = c.Close()
		}
	}()
	return ln.Addr().String(), dials
}

// withRecordRoute adds rr to every message m of method (status 0 for the
// request itself) on its way to the line.
func withRecordRoute(method string, status int, rr ...string) func(sipMsg) (sipMsg, bool) {
	return func(m sipMsg) (sipMsg, bool) {
		if m.method() == method && m.status() == status {
			for _, r := range rr {
				m.lines = append(m.lines[:1], append([]string{"Record-Route: " + r}, m.lines[1:]...)...)
			}
		}
		return m, true
	}
}

// A provider's answer that routes the call through another host is
// refused: the line ACKs and hangs up with the provider itself, never
// connects to the routed host, and the call ends with ErrRoute. Each
// route shape is a separate case: one header per hop, several hops in one
// header, a strict route (no lr) and the provider's own host at another
// port.
func TestSiplineAnAnswerRoutedThroughAnotherHostIsRefused(t *testing.T) {
	other, dials := otherHost(t)
	for name, rr := range map[string][]string{
		"another host":         {"<sip:" + other + ";transport=tls;lr>"},
		"another host, strict": {"<sip:" + other + ";transport=tls>"},
		"second of two hops":   {"<sip:" + other + ";lr>", "<sip:PROVIDER;lr>"},
		"one header, two hops": {"<sip:PROVIDER;lr>, <sip:" + other + ";lr>"},
		"provider, other port": {"<sip:PORTLESS:1;lr>"},
	} {
		t.Run(name, func(t *testing.T) {
			p := provider(t)
			tp := startTap(t, p)
			host, _, _ := net.SplitHostPort(tp.addr)
			for i := range rr {
				rr[i] = strings.NewReplacer("PROVIDER", tp.addr, "PORTLESS", host).Replace(rr[i])
			}
			tp.down = withRecordRoute("INVITE", 200, rr...)
			l := open(t, p, tapConfig(p, tp))
			ended := make(chan *sipsim.Call, 1)
			go func() { far := nextCall(t, p); _ = far.Answer(sipline.PCMU); ended <- far }()
			c, err := l.Dial(context.Background(), shopNum)
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-c.Ended():
			case <-time.After(5 * time.Second):
				t.Fatal("a call routed through another host did not end")
			}
			if isClosed(c.Active()) {
				t.Fatal("a call routed through another host went active")
			}
			if err := callErr(c); !errors.Is(err, sipline.ErrRoute) {
				t.Fatalf("ended with %v, want ErrRoute", err)
			}
			if n := dials.Load(); n != 0 {
				t.Fatalf("the line connected to the routed host %d times", n)
			}
			if len(tp.requests("ACK")) == 0 || len(tp.requests("BYE")) == 0 {
				t.Fatalf("the provider got %d ACKs and %d BYEs", len(tp.requests("ACK")), len(tp.requests("BYE")))
			}
			select {
			case far := <-ended:
				select {
				case <-far.Done():
				case <-time.After(3 * time.Second):
					t.Fatal("the far end's call is still up")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the far end never answered")
			}
		})
	}
}

// A call to the line that routes its dialog through another host is
// declined before it is answered.
func TestSiplineACallToTheLineRoutedThroughAnotherHostIsDeclined(t *testing.T) {
	other, dials := otherHost(t)
	p := provider(t)
	tp := startTap(t, p)
	tp.down = withRecordRoute("INVITE", 0, "<sip:"+other+";transport=tls;lr>")
	cfg := tapConfig(p, tp)
	cfg.NoCallsClip = clip(2)
	open(t, p, cfg)
	c, err := p.RingLine(context.Background(), shopNum, user, sipsim.Ring{})
	if err != nil {
		t.Fatal(err)
	}
	if c.Status != 603 {
		t.Fatalf("status %d, want 603", c.Status)
	}
	time.Sleep(200 * time.Millisecond)
	if n := dials.Load(); n != 0 {
		t.Fatalf("the line connected to the routed host %d times", n)
	}
}

// A route that names the provider, by Server's host or by the address
// its message came from, is followed: the call connects.
func TestSiplineAnAnswerRoutedThroughTheProviderConnects(t *testing.T) {
	p := provider(t)
	tp := startTap(t, p)
	tp.down = withRecordRoute("INVITE", 200, "<sip:"+tp.addr+";transport=tls;lr>")
	l := open(t, p, tapConfig(p, tp))
	go func() { far := nextCall(t, p); _ = far.Answer(sipline.PCMU) }()
	c, err := l.Dial(context.Background(), shopNum)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.Active():
	case <-c.Ended():
		t.Fatalf("ended: %v", callErr(c))
	case <-time.After(5 * time.Second):
		t.Fatal("never active")
	}
	if err := c.Hangup(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// pinned's reading of each route shape, on a line whose Server is
// voip.test:5061 and a message from 192.0.2.7:5061.
func TestSiplineRouteEntriesMustNameTheProvider(t *testing.T) {
	route := func(src string, rr ...string) *sip.Response {
		raw := "SIP/2.0 200 OK\r\nVia: SIP/2.0/TLS 192.0.2.1;branch=z9hG4bKroute\r\n"
		for _, r := range rr {
			raw += "Record-Route: " + r + "\r\n"
		}
		m, err := sip.ParseMessage([]byte(raw + "CSeq: 1 INVITE\r\nCall-ID: route\r\nContent-Length: 0\r\n\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		res := m.(*sip.Response)
		res.SetSource(src)
		return res
	}
	const src = "192.0.2.7:5061"
	for _, c := range []struct {
		name   string
		server string
		res    *sip.Response
		ok     bool
	}{
		{"no route", "voip.test:5061", route(src), true},
		{"Server's host", "voip.test:5061", route(src, "<sip:voip.test:5061;lr>"), true},
		{"Server's host, any case", "voip.test:5061", route(src, "<sip:VoIP.Test:5061;lr>"), true},
		{"Server's host, default port", "voip.test:5061", route(src, "<sip:voip.test;lr>"), true},
		{"default port, Server elsewhere", "voip.test:5062", route(src, "<sip:voip.test;lr>"), false},
		{"Server's host, another port", "voip.test:5061", route(src, "<sip:voip.test:5062;lr>"), false},
		{"the message's address", "voip.test:5061", route(src, "<sip:192.0.2.7:5061;lr>"), true},
		{"the message's address, mapped", "voip.test:5061", route(src, "<sip:[::ffff:192.0.2.7]:5061;lr>"), true},
		{"the message's address, mapped source", "voip.test:5061", route("[::ffff:192.0.2.7]:5061", "<sip:192.0.2.7:5061;lr>"), true},
		{"the message's IPv6 address", "voip.test:5061", route("[2001:db8::7]:5061", "<sip:[2001:db8::7]:5061;lr>"), true},
		{"another address", "voip.test:5061", route(src, "<sip:192.0.2.8:5061;lr>"), false},
		{"another name", "voip.test:5061", route(src, "<sip:edge.voip.test:5061;lr>"), false},
		{"an address, no source", "voip.test:5061", route("", "<sip:192.0.2.7:5061;lr>"), false},
		{"provider then another", "voip.test:5061", route(src, "<sip:voip.test;lr>", "<sip:evil.test;lr>"), false},
		{"another then provider", "voip.test:5061", route(src, "<sip:evil.test;lr>", "<sip:voip.test;lr>"), false},
		{"one header, two hops", "voip.test:5061", route(src, "<sip:voip.test;lr>, <sip:evil.test;lr>"), false},
	} {
		err := sipline.Pinned(c.server, c.res)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, sipline.ErrRoute)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// A Record-Route the parser did not read is refused, not guessed at.
	res := route(src)
	res.AppendHeader(sip.NewHeader("Record-Route", "<sip:voip.test;lr>"))
	if err := sipline.Pinned("voip.test:5061", res); !errors.Is(err, sipline.ErrRoute) {
		t.Errorf("an unread Record-Route: %v", err)
	}
	if got := sipline.OwnerText(sipline.ErrRoute); !strings.Contains(got, "another server") {
		t.Errorf("owner text %q", got)
	}
}

// relay is a provider front end that relays bytes between the line and
// the provider, unlike sipTap: closing the line's side leaves the
// provider's open, and the line ending its sending side leaves the rest
// of the relay running.
type relay struct {
	addr     string
	dropAck  bool // drop the ACK of the first 2xx, so the provider resends it
	answered atomic.Bool

	mu    sync.Mutex
	lines []net.Conn
}

func startRelay(t *testing.T, p *sipsim.Provider, cert tls.Certificate, dropAck bool) *relay {
	t.Helper()
	conf := &tls.Config{Certificates: []tls.Certificate{cert}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", conf)
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{addr: ln.Addr().String(), dropAck: dropAck}
	lns := []net.Listener{ln}
	// localhost may resolve to ::1 first; serve it too where it exists.
	if ln6, err := tls.Listen("tcp", net.JoinHostPort("::1", strings.TrimPrefix(r.addr, "127.0.0.1:")), conf); err == nil {
		lns = append(lns, ln6)
	}
	var ups []net.Conn
	var upMu sync.Mutex
	t.Cleanup(func() {
		for _, l := range lns {
			_ = l.Close()
		}
		r.drop()
		upMu.Lock()
		for _, u := range ups {
			_ = u.Close()
		}
		upMu.Unlock()
	})
	for _, l := range lns {
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				u, err := tls.Dial("tcp", p.Addr, &tls.Config{RootCAs: p.Roots})
				if err != nil {
					_ = c.Close()
					continue
				}
				upMu.Lock()
				ups = append(ups, u)
				upMu.Unlock()
				r.mu.Lock()
				r.lines = append(r.lines, c)
				r.mu.Unlock()
				go r.down(u, c)
				go r.up(c, u)
			}
		}()
	}
	return r
}

func (r *relay) down(u, c net.Conn) {
	br := bufio.NewReader(u)
	for {
		m, err := readSIP(br)
		if err != nil {
			return
		}
		if m.method() == "INVITE" && m.status() == 200 {
			r.answered.Store(true)
		}
		if _, err := c.Write(m.bytes()); err != nil {
			return
		}
	}
}

func (r *relay) up(c, u net.Conn) {
	br := bufio.NewReader(c)
	dropped := false
	for {
		m, err := readSIP(br)
		if err != nil {
			return
		}
		if r.dropAck && !dropped && m.status() == 0 && m.method() == "ACK" && r.answered.Load() {
			dropped = true
			continue
		}
		if _, err := u.Write(m.bytes()); err != nil {
			return
		}
	}
}

// drop closes every connection from the line.
func (r *relay) drop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.lines {
		_ = c.Close()
	}
	r.lines = nil
}

// When the provider's connection is lost mid-call, the BYE goes over a new
// connection to the provider's address, and that connection is verified
// under the provider's name (Server's host), not the address it dials.
func TestSiplineAReconnectIsVerifiedAsTheProvider(t *testing.T) {
	p := provider(t)
	cert, roots := certFor(t, []string{"localhost"}, nil)
	r := startRelay(t, p, cert, false)
	cfg := config(p, vault(p))
	cfg.Server = "localhost:" + strings.TrimPrefix(r.addr, "127.0.0.1:")
	cfg.TLS = &tls.Config{RootCAs: roots}
	l := open(t, p, cfg)
	answered := make(chan *sipsim.Call, 1)
	go func() { far := nextCall(t, p); _ = far.Answer(sipline.PCMU); answered <- far }()
	c, err := l.Dial(context.Background(), shopNum)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.Active():
	case <-c.Ended():
		t.Fatalf("ended: %v", callErr(c))
	case <-time.After(5 * time.Second):
		t.Fatal("never active")
	}
	var far *sipsim.Call
	select {
	case far = <-answered:
	case <-time.After(3 * time.Second):
		t.Fatal("the far end never answered")
	}
	r.drop()
	eventually(t, "the line to see its connection closed", func() bool {
		return !sipline.Connected(l, r.addr) && !sipline.Connected(l, "[::1]:"+strings.TrimPrefix(r.addr, "127.0.0.1:"))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Hangup(ctx); err != nil {
		t.Fatalf("the BYE over a new connection: %v", err)
	}
	select {
	case <-far.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the far end's call is still up")
	}
}

// The provider resends its 2xx (its ACK was lost) after the line's
// connection can no longer send: the re-sent ACK fails, the dialog ends,
// and the call ends with it.
func TestSiplineAFailedAckResendEndsTheCall(t *testing.T) {
	p := provider(t)
	cert, roots := certFor(t, nil, []net.IP{net.IPv4(127, 0, 0, 1)})
	r := startRelay(t, p, cert, true)
	cfg := config(p, vault(p))
	cfg.Server, cfg.TLS = r.addr, &tls.Config{RootCAs: roots}
	l := open(t, p, cfg)
	go func() { far := nextCall(t, p); _ = far.Answer(sipline.PCMU) }()
	c, err := l.Dial(context.Background(), shopNum)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.Active():
	case <-c.Ended():
		t.Fatalf("ended before active: %v", callErr(c))
	case <-time.After(5 * time.Second):
		t.Fatal("never active")
	}
	if err := sipline.ShutWrite(r.addr); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.Ended():
	case <-time.After(6 * time.Second):
		t.Fatal("call still up after the dialog's ACK re-send failed")
	}
}
