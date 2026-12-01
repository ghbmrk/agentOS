package sipline_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
	"github.com/pion/rtp"

	"github.com/ghbmrk/agentos/broker/modem/sipline"
	"github.com/ghbmrk/agentos/broker/netguard"
)

// registrar is a provider the test scripts: how it challenges, what it
// grants, and it records every REGISTER and whether the line's
// connection closed. It checks no credentials.
type registrar struct {
	Addr  string
	Roots *x509.CertPool

	challenge int    // 401 or 407; -1 answers 401 with no challenge header
	final     int    // status for an answered REGISTER; 0 is 200
	grant     string // Expires granted; "" echoes the request's

	cli    *sipgo.Client
	mu     sync.Mutex
	regs   []*sip.Request // REGISTERs carrying an answer
	first  []*sip.Request // REGISTERs without one
	opts   int
	byes   int
	source string
}

func startRegistrar(t *testing.T, challenge int) *registrar {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "registrar"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	r := &registrar{Roots: x509.NewCertPool(), challenge: challenge}
	r.Roots.AddCert(leaf)
	ua, err := sipgo.NewUA(sipgo.WithUserAgentHostname(domain))
	if err != nil {
		t.Fatal(err)
	}
	srv, _ := sipgo.NewServer(ua)
	r.cli, _ = sipgo.NewClient(ua)
	srv.OnOptions(func(req *sip.Request, tx sip.ServerTransaction) {
		r.mu.Lock()
		r.opts++
		r.mu.Unlock()
		_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil))
	})
	srv.OnRegister(r.onRegister)
	srv.OnBye(func(req *sip.Request, tx sip.ServerTransaction) {
		r.mu.Lock()
		r.byes++
		r.mu.Unlock()
		_ = tx.Respond(sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil))
	})
	srv.OnAck(func(*sip.Request, sip.ServerTransaction) {})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tln := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	r.Addr = ln.Addr().String()
	go func() { _ = srv.ServeTLS(tln) }()
	t.Cleanup(func() { _ = tln.Close(); _ = ua.Close() })
	return r
}

func (r *registrar) onRegister(req *sip.Request, tx sip.ServerTransaction) {
	ch := "WWW-Authenticate"
	if r.challenge == sip.StatusProxyAuthRequired {
		ch = "Proxy-Authenticate"
	}
	r.mu.Lock()
	r.source = req.Source()
	if req.GetHeader("Authorization") == nil && req.GetHeader("Proxy-Authorization") == nil {
		r.first = append(r.first, req.Clone())
		r.mu.Unlock()
		code := r.challenge
		if code < 0 {
			code = sip.StatusUnauthorized
		}
		res := sip.NewResponseFromRequest(req, code, "Challenge", nil)
		if r.challenge > 0 {
			res.AppendHeader(sip.NewHeader(ch, `Digest realm="r", nonce="n"`))
		}
		_ = tx.Respond(res)
		return
	}
	r.regs = append(r.regs, req.Clone())
	final, grant := r.final, r.grant
	r.mu.Unlock()
	if final == 0 {
		final = sip.StatusOK
	}
	res := sip.NewResponseFromRequest(req, final, "Final", nil)
	if grant == "" {
		if h := req.GetHeader("Expires"); h != nil {
			grant = h.Value()
		}
	}
	res.AppendHeader(sip.NewHeader("Expires", grant))
	_ = tx.Respond(res)
}

// answered reports whether the line answers an OPTIONS on the connection
// it registered over.
func (r *registrar) answered() bool {
	r.mu.Lock()
	src := r.source
	r.mu.Unlock()
	opt := sip.NewRequest(sip.OPTIONS, sip.Uri{Scheme: "sip", User: user, Host: domain})
	opt.SetTransport("TLS")
	opt.SetDestination(src)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	res, err := r.cli.Do(ctx, opt)
	return err == nil && res.StatusCode == sip.StatusOK
}

func (r *registrar) registers() ([]*sip.Request, []*sip.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*sip.Request(nil), r.first...), append([]*sip.Request(nil), r.regs...)
}

func (r *registrar) config(s sipline.Signer) sipline.Config {
	return sipline.Config{Server: r.Addr, Domain: domain, User: user, Number: sipNum,
		TLS: &tls.Config{RootCAs: r.Roots}, Signer: s, FramePace: time.Millisecond, Guard: sipline.ReachLoopback(netguard.New(netguard.Config{}))}
}

// The REGISTER the line answers a challenge with is a new request in the
// same registration (RFC 3261 sections 8.1.3.5, 10.2): CSeq one higher,
// one Via, To the address of record, a TLS Contact for the connection and
// the lifetime asked in seconds. The line answers OPTIONS on the
// connection, probes only to register (not to unregister), reports itself
// registered only while it is, and Close releases the connection.
func TestSiplineTheRegistrationIsWellFormed(t *testing.T) {
	r := startRegistrar(t, sip.StatusUnauthorized)
	l, err := sipline.Open(context.Background(), r.config(&ctxSigner{}))
	if err != nil {
		t.Fatal(err)
	}
	if !l.Registered() {
		t.Fatal("not registered after Open")
	}
	first, regs := r.registers()
	if len(first) != 1 || len(regs) != 1 {
		t.Fatalf("%d challenged, %d answered", len(first), len(regs))
	}
	a, b := first[0], regs[0]
	if b.CSeq().SeqNo != a.CSeq().SeqNo+1 {
		t.Errorf("CSeq %d after %d", b.CSeq().SeqNo, a.CSeq().SeqNo)
	}
	if n := len(b.GetHeaders("Via")); n != 1 {
		t.Errorf("%d Via headers", n)
	}
	if to := b.To(); to == nil || to.Address.User != user {
		t.Errorf("To %v", to)
	}
	if c := b.Contact(); c == nil || c.Address.UriParams.GetOr("transport", "") != "tls" || c.Address.User != user {
		t.Errorf("Contact %v", c)
	}
	if h := b.GetHeader("Expires"); h == nil || h.Value() != "300" {
		t.Errorf("Expires %v", h)
	}
	// The line answers OPTIONS on its connection.
	if !r.answered() {
		t.Error("OPTIONS on the line's connection unanswered")
	}
	_ = l.Close()
	if l.Registered() {
		t.Error("registered after Close")
	}
	r.mu.Lock()
	opts := r.opts
	r.mu.Unlock()
	if opts != 1 {
		t.Errorf("%d OPTIONS probes for one registration", opts)
	}
	if r.answered() {
		t.Error("a closed line still answers on its connection")
	}
}

// A 407 is answered for the proxy; a challenge without its header, a
// signer that fails and a refused registration each fail Open, and a
// failed Open releases its connection.
func TestSiplineChallengesAndRefusalsAtOpen(t *testing.T) {
	r := startRegistrar(t, sip.StatusProxyAuthRequired)
	l, err := sipline.Open(context.Background(), r.config(&ctxSigner{}))
	if err != nil {
		t.Fatalf("407: %v", err)
	}
	_ = l.Close()
	if _, regs := r.registers(); len(regs) == 0 || regs[0].GetHeader("Proxy-Authorization") == nil {
		t.Fatal("the 407 was not answered with Proxy-Authorization")
	}

	r = startRegistrar(t, -1)
	if _, err := sipline.Open(context.Background(), r.config(&ctxSigner{})); err == nil || !strings.Contains(err.Error(), "without a challenge") {
		t.Fatalf("no challenge header: %v", err)
	}

	r = startRegistrar(t, sip.StatusUnauthorized)
	bad := errors.New("vault refused")
	if _, err := sipline.Open(context.Background(), r.config(&ctxSigner{err: bad})); !errors.Is(err, bad) {
		t.Fatalf("signer error: %v", err)
	}

	r = startRegistrar(t, sip.StatusUnauthorized)
	r.final = sip.StatusForbidden
	if _, err := sipline.Open(context.Background(), r.config(&ctxSigner{})); !errors.Is(err, sipline.ErrUnreachable) {
		t.Fatalf("refused: %v", err)
	}
	if r.answered() {
		t.Fatal("a failed Open still answers on its connection")
	}
}

// A provider granting longer than asked is held to the lifetime asked.
func TestSiplineALongerGrantThanAskedIsNotBelieved(t *testing.T) {
	r := startRegistrar(t, sip.StatusUnauthorized)
	r.grant = "3600"
	cfg := r.config(&ctxSigner{})
	cfg.Expiry = 2 * time.Second
	l, err := sipline.Open(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	eventually(t, "a renewal within the 2s asked", func() bool { _, regs := r.registers(); return len(regs) >= 2 })
}

// ring calls the line from shop, offering SRTP audio from a loopback
// socket, and returns the answered dialog. With speak, it sends the
// caller's authenticated audio to the answer's address until ctx ends.
func (r *registrar) ring(t *testing.T, ctx context.Context, speak bool) (*sipgo.DialogClientSession, *net.UDPConn) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	key := make([]byte, 30)
	_, _ = rand.Read(key)
	r.mu.Lock()
	src := r.source
	r.mu.Unlock()
	req := sip.NewRequest(sip.INVITE, sip.Uri{Scheme: "sip", User: user, Host: domain})
	req.SetTransport("TLS")
	req.SetDestination(src)
	from := &sip.FromHeader{Address: sip.Uri{Scheme: "sip", User: shopNum, Host: domain}, Params: sip.NewParams()}
	from.Params.Add("tag", sip.GenerateTagN(8))
	req.AppendHeader(from)
	contact := sip.ContactHeader{Address: sip.Uri{Scheme: "sip", User: shopNum, Host: domain}}
	req.AppendHeader(&contact)
	req.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	req.SetBody(fmt.Appendf(nil, "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/SAVP 0\r\na=crypto:1 %s inline:%s\r\n",
		conn.LocalAddr().(*net.UDPAddr).Port, sipline.Suite, base64.StdEncoding.EncodeToString(key)))
	ua := &sipgo.DialogUA{Client: r.cli, ContactHDR: contact}
	d, err := ua.WriteInvite(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.WaitAnswer(ctx, sipgo.AnswerOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := d.Ack(ctx); err != nil {
		t.Fatal(err)
	}
	if speak {
		ans := string(d.InviteResponse.Body())
		var port int
		if i := strings.Index(ans, "m=audio "); i >= 0 {
			_, _ = fmt.Sscan(ans[i+len("m=audio "):], &port)
		}
		tx, err := sipline.Context(key)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
			for seq := uint16(1); ctx.Err() == nil; seq++ {
				p := rtp.Packet{Header: rtp.Header{Version: 2, SequenceNumber: seq, Timestamp: uint32(seq) * 160, SSRC: 7}, Payload: make([]byte, 160)}
				raw, _ := p.Marshal()
				if sealed, err := tx.EncryptRTP(nil, raw, nil); err == nil {
					_, _ = conn.WriteToUDP(sealed, to)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
	}
	return d, conn
}

// A call the caller ends while the line waits for its audio, or while
// the clip plays, gets no BYE from the line: the caller's BYE ended it.
func TestSiplineACallTheCallerEndsGetsNoByeFromTheLine(t *testing.T) {
	restore := sipline.SetInbound(time.Second, 300*time.Millisecond, time.Now)
	defer restore()
	for _, speak := range []bool{false, true} {
		r := startRegistrar(t, sip.StatusUnauthorized)
		cfg := r.config(&ctxSigner{})
		cfg.NoCallsClip = make([]byte, 2000*320)
		cfg.FramePace = 5 * time.Millisecond
		l, err := sipline.Open(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		d, conn := r.ring(t, ctx, speak)
		if speak { // the clip is playing
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, _, err := conn.ReadFromUDP(make([]byte, 1500)); err != nil {
				t.Fatalf("no clip: %v", err)
			}
		}
		if err := d.Bye(ctx); err != nil {
			t.Fatal(err)
		}
		time.Sleep(600 * time.Millisecond)
		cancel()
		r.mu.Lock()
		byes := r.byes
		r.mu.Unlock()
		_ = l.Close()
		if byes != 0 {
			t.Fatalf("speak %v: the line sent %d BYEs after the caller's", speak, byes)
		}
	}
}
