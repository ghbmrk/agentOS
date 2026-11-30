//go:build unix

package sipline_test

// REQ: ADP-12
//
// SIP-route-pin (#6932, Security R1 on #6931): the line connects only to
// the provider, whatever route a message names (ASSUMPTIONS SL15). Also kills the TLS ServerName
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

	"github.com/ghbmrk/agentos/broker/modem/secondline"
	"github.com/ghbmrk/agentos/broker/modem/sipline"
	"github.com/ghbmrk/agentos/broker/modem/sipsim"
	"github.com/ghbmrk/agentos/broker/netguard"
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

// withRecordRoute puts the Record-Route headers rr, in order, on every
// message of method (status 0 for the request itself) on its way to the
// line.
func withRecordRoute(method string, status int, rr ...string) func(sipMsg) (sipMsg, bool) {
	return func(m sipMsg) (sipMsg, bool) {
		if m.method() == method && m.status() == status {
			hs := make([]string, 0, len(m.lines)+len(rr))
			hs = append(hs, m.lines[0])
			for _, r := range rr {
				hs = append(hs, "Record-Route: "+r)
			}
			m.lines = append(hs, m.lines[1:]...)
		}
		return m, true
	}
}

// routes fills PROVIDER (the tap's host:port), HOST (its host) and OTHER
// into a route set.
func routes(rr []string, tap, other string) []string {
	host, _, _ := net.SplitHostPort(tap)
	out := make([]string, len(rr))
	for i, r := range rr {
		out[i] = strings.NewReplacer("PROVIDER", tap, "HOST", host, "OTHER", other).Replace(r)
	}
	return out
}

// dialCall dials a call through tp, which the far end answers.
func dialCall(t *testing.T, p *sipsim.Provider, tp *sipTap) (secondline.Call, <-chan *sipsim.Call) {
	t.Helper()
	l := open(t, p, tapConfig(p, tp))
	answered := make(chan *sipsim.Call, 1)
	go func() { far := nextCall(t, p); _ = far.Answer(sipline.PCMU); answered <- far }()
	c, err := l.Dial(context.Background(), shopNum)
	if err != nil {
		t.Fatal(err)
	}
	return c, answered
}

// An answer whose route the line would follow to another host (sipgo
// dials only the last Record-Route entry of the answer, its top Route)
// ends the call: the connect is refused before any packet, the line ends
// the call with the provider itself, and the call ends with ErrRoute. Shapes: another host, loose or strict, alone or
// last of two hops, and the provider's host at another port.
func TestSiplineAnAnswerRoutedThroughAnotherHostIsRefused(t *testing.T) {
	other, dials := otherHost(t)
	for name, rr := range map[string][]string{
		"another host":         {"<sip:OTHER;transport=tls;lr>"},
		"another host, strict": {"<sip:OTHER;transport=tls>"},
		"last of two hops":     {"<sip:PROVIDER;lr>", "<sip:OTHER;lr>"},
		"one header, last hop": {"<sip:PROVIDER;lr>, <sip:OTHER;lr>"},
		"provider, other port": {"<sip:HOST:1;lr>"},
	} {
		t.Run(name, func(t *testing.T) {
			p := provider(t)
			tp := startTap(t, p)
			tp.down = withRecordRoute("INVITE", 200, routes(rr, tp.addr, other)...)
			c, answered := dialCall(t, p, tp)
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
			// It ended the call with the provider itself.
			if len(tp.requests("ACK")) == 0 || len(tp.requests("BYE")) == 0 {
				t.Fatalf("the provider got %d ACKs and %d BYEs", len(tp.requests("ACK")), len(tp.requests("BYE")))
			}
			select {
			case far := <-answered:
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

// Hops the line does not dial may be anything (a proxy's inner hop at
// 5060, a carrier's proxy): the call connects through the provider and
// nothing else is connected to.
func TestSiplineAnAnswerRoutedThroughTheProviderConnects(t *testing.T) {
	other, dials := otherHost(t)
	for name, rr := range map[string][]string{
		"the provider":                 {"<sip:PROVIDER;transport=tls;lr>"},
		"another host, then provider":  {"<sip:OTHER;lr>", "<sip:HOST:5060;lr>", "<sip:PROVIDER;lr>"},
		"one header, provider is last": {"<sip:OTHER;lr>, <sip:PROVIDER;lr>"},
	} {
		t.Run(name, func(t *testing.T) {
			p := provider(t)
			tp := startTap(t, p)
			tp.down = withRecordRoute("INVITE", 200, routes(rr, tp.addr, other)...)
			c, _ := dialCall(t, p, tp)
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
			if n := dials.Load(); n != 0 {
				t.Fatalf("the line connected to another host %d times", n)
			}
		})
	}
}

// toProvider's verdict on each connect address.
func TestSiplineOnlyTheProvidersAddressIsConnected(t *testing.T) {
	g := netguard.New(netguard.Config{}) // no learned resolver: names other than hosts-file ones fail
	for _, c := range []struct {
		server, addr string
		ok           bool
	}{
		{"127.0.0.1:5061", "127.0.0.1:5061", true},
		{"127.0.0.1:5061", "[::ffff:127.0.0.1]:5061", true},
		{"[::ffff:127.0.0.1]:5061", "127.0.0.1:5061", true},
		{"[2001:db8::7]:5061", "[2001:db8::7]:5061", true},
		{"127.0.0.1:5061", "127.0.0.2:5061", false},
		{"127.0.0.1:5061", "127.0.0.1:5060", false},
		{"127.0.0.1:5061", "not an address", false},
		{"localhost:5061", "127.0.0.1:5061", true},
		{"localhost:5061", "127.0.0.2:5061", false},
		{"voip.test:5061", "127.0.0.1:5061", false},
	} {
		err := sipline.ToProvider(g, c.server, c.addr)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, sipline.ErrRoute)) {
			t.Errorf("%s to %s: %v", c.server, c.addr, err)
		}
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
