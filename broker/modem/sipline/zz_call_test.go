package sipline_test

// Tests that pin call.go's outbound call: what Dial refuses, what the
// INVITE carries on the wire through a challenge, how Hangup and Say end,
// and the RTP the line sends (#6913). A tap between the line and the
// simulated provider records the SIP the line sends and can rewrite or
// drop messages, as a provider or network could.

// REQ: ADP-12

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
	"fmt"
	"io"
	"math/big"
	"net"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/rtp"

	"github.com/ghbmrk/agentos/broker/modem/secondline"
	"github.com/ghbmrk/agentos/broker/modem/sipline"
	"github.com/ghbmrk/agentos/broker/modem/sipsim"
)

// sipMsg is one SIP message as framed on a stream transport.
type sipMsg struct {
	lines []string // start line, then header lines
	body  []byte
}

func readSIP(r *bufio.Reader) (sipMsg, error) {
	var m sipMsg
	for {
		s, err := r.ReadString('\n')
		if err != nil {
			return m, err
		}
		s = strings.TrimRight(s, "\r\n")
		if s == "" {
			if len(m.lines) == 0 {
				continue // keep-alive
			}
			break
		}
		m.lines = append(m.lines, s)
	}
	n := 0
	if v := m.header("Content-Length"); len(v) > 0 {
		n, _ = strconv.Atoi(v[0])
	}
	m.body = make([]byte, n)
	_, err := io.ReadFull(r, m.body)
	return m, err
}

func headerName(line string) string {
	name, _, _ := strings.Cut(line, ":")
	return strings.ToLower(strings.TrimSpace(name))
}

// header is every value of the named header, in order.
func (m sipMsg) header(name string) []string {
	var out []string
	for _, h := range m.lines[1:] {
		if headerName(h) == strings.ToLower(name) {
			_, v, _ := strings.Cut(h, ":")
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out
}

func (m sipMsg) bytes() []byte {
	var b strings.Builder
	for i, h := range m.lines {
		if i > 0 && headerName(h) == "content-length" {
			continue
		}
		b.WriteString(h + "\r\n")
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n", len(m.body))
	return append([]byte(b.String()), m.body...)
}

// method is a request's method, or for a response its CSeq's.
func (m sipMsg) method() string {
	if !strings.HasPrefix(m.lines[0], "SIP/2.0 ") {
		return strings.Fields(m.lines[0])[0]
	}
	if c := m.header("CSeq"); len(c) > 0 {
		if f := strings.Fields(c[0]); len(f) == 2 {
			return f[1]
		}
	}
	return ""
}

// status is a response's status code, 0 for a request.
func (m sipMsg) status() int {
	if !strings.HasPrefix(m.lines[0], "SIP/2.0 ") {
		return 0
	}
	n, _ := strconv.Atoi(strings.Fields(m.lines[0])[1])
	return n
}

func (m sipMsg) cseq() int {
	n, _ := strconv.Atoi(strings.Fields(m.header("CSeq")[0])[0])
	return n
}

// sipTap terminates the line's TLS and relays each message to the
// provider. up and down may rewrite a message, or drop it by returning
// false; both are set before the line opens.
type sipTap struct {
	addr  string
	roots *x509.CertPool
	up    func(sipMsg) (sipMsg, bool)
	down  func(sipMsg) (sipMsg, bool)

	mu   sync.Mutex
	sent []sipMsg // what the line sent, before any rewrite
	got  []sipMsg // what reached the line
}

func startTap(t *testing.T, p *sipsim.Provider) *sipTap {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "tap"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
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
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	tp := &sipTap{addr: ln.Addr().String(), roots: roots}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u, err := tls.Dial("tcp", p.Addr, &tls.Config{RootCAs: p.Roots})
			if err != nil {
				_ = c.Close()
				continue
			}
			go tp.pump(c, u, true)
			go tp.pump(u, c, false)
		}
	}()
	return tp
}

func (tp *sipTap) pump(from, to net.Conn, up bool) {
	defer from.Close()
	defer to.Close()
	r := bufio.NewReader(from)
	for {
		m, err := readSIP(r)
		if err != nil {
			return
		}
		hook := tp.down
		if up {
			hook = tp.up
		}
		tp.mu.Lock()
		if up {
			tp.sent = append(tp.sent, sipMsg{lines: append([]string(nil), m.lines...), body: append([]byte(nil), m.body...)})
		}
		tp.mu.Unlock()
		if hook != nil {
			var ok bool
			if m, ok = hook(m); !ok {
				continue
			}
		}
		if !up {
			tp.mu.Lock()
			tp.got = append(tp.got, m)
			tp.mu.Unlock()
		}
		if _, err := to.Write(m.bytes()); err != nil {
			return
		}
	}
}

// requests is what the line sent with this method.
func (tp *sipTap) requests(method string) []sipMsg {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	var out []sipMsg
	for _, m := range tp.sent {
		if m.status() == 0 && m.method() == method {
			out = append(out, m)
		}
	}
	return out
}

func (tp *sipTap) delivered(method string, status int) bool {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	for _, m := range tp.got {
		if m.status() == status && m.method() == method {
			return true
		}
	}
	return false
}

func tapConfig(p *sipsim.Provider, tp *sipTap) sipline.Config {
	cfg := config(p, vault(p))
	cfg.Server, cfg.TLS = tp.addr, &tls.Config{RootCAs: tp.roots}
	return cfg
}

func within(t *testing.T, what string, d time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s took over %v", what, d)
	}
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func nextCall(t *testing.T, p *sipsim.Provider) *sipsim.Call {
	t.Helper()
	select {
	case far := <-p.Calls():
		return far
	case <-time.After(3 * time.Second):
		t.Fatal("no call reached the provider")
		return nil
	}
}

func callErr(c secondline.Call) error { return c.(interface{ Err() error }).Err() }

func TestZZCallDialRefusals(t *testing.T) {
	p := provider(t)
	l := open(t, p, config(p, vault(p)))
	if _, err := l.Dial(context.Background(), "12"); !errors.Is(err, sipline.ErrNumber) {
		t.Fatalf("a two-digit number: %v", err)
	}
	select {
	case <-p.Calls():
		t.Fatal("a call went out to a number that is not one")
	case <-time.After(50 * time.Millisecond):
	}

	cfg := config(p, vault(p))
	cfg.MediaIP = net.IPv4(192, 0, 2, 1) // TEST-NET-1: no interface here holds it
	l2 := open(t, p, cfg)
	if _, err := l2.Dial(context.Background(), shopNum); err == nil {
		t.Fatal("dialled with call audio on an address the host cannot bind")
	}

	_ = l.Close()
	if _, err := l.Dial(context.Background(), shopNum); !errors.Is(err, sipline.ErrClosed) {
		t.Fatalf("Dial on a closed line: %v", err)
	}
}

// A provider that challenges the INVITE as a proxy (407) is answered with
// Proxy-Authorization on a new transaction: next CSeq, new branch, one
// Via, the SDP still typed. Hanging up while it rings cancels the call
// and sends no BYE.
func TestZZCallProxyChallengeThenHangupWhileRinging(t *testing.T) {
	p := provider(t)
	tp := startTap(t, p)
	tp.down = func(m sipMsg) (sipMsg, bool) {
		if m.method() == "INVITE" && m.status() == 401 {
			m.lines[0] = "SIP/2.0 407 Proxy Authentication Required"
			for i, h := range m.lines {
				if headerName(h) == "www-authenticate" {
					m.lines[i] = "Proxy-Authenticate:" + strings.SplitN(h, ":", 2)[1]
				}
			}
		}
		return m, true
	}
	tp.up = func(m sipMsg) (sipMsg, bool) {
		for i, h := range m.lines {
			if headerName(h) == "proxy-authorization" {
				m.lines[i] = "Authorization:" + strings.SplitN(h, ":", 2)[1]
			}
		}
		return m, true
	}
	l := open(t, p, tapConfig(p, tp))
	c, err := l.Dial(context.Background(), shopNum)
	if err != nil {
		t.Fatal(err)
	}
	far := nextCall(t, p)

	inv := tp.requests("INVITE")
	if len(inv) != 2 {
		t.Fatalf("%d INVITEs", len(inv))
	}
	first, second := inv[0], inv[1]
	if len(second.header("Proxy-Authorization")) != 1 {
		t.Fatal("the second INVITE carries no Proxy-Authorization")
	}
	if second.cseq() != first.cseq()+1 {
		t.Fatalf("CSeq %d then %d", first.cseq(), second.cseq())
	}
	branch := regexp.MustCompile(`branch=([^;]+)`)
	v1, v2 := first.header("Via"), second.header("Via")
	if len(v2) != 1 {
		t.Fatalf("the second INVITE has %d Via headers: %q", len(v2), v2)
	}
	if b1, b2 := branch.FindStringSubmatch(v1[0]), branch.FindStringSubmatch(v2[0]); b1 == nil || b2 == nil || b1[1] == b2[1] {
		t.Fatalf("Via %q then %q", v1, v2)
	}
	for _, m := range inv {
		if ct := m.header("Content-Type"); len(ct) != 1 || ct[0] != "application/sdp" {
			t.Fatalf("INVITE Content-Type %q", ct)
		}
	}

	_ = far.Ring()
	eventually(t, "the 180", func() bool { return tp.delivered("INVITE", 180) })
	within(t, "Hangup while ringing", 3*time.Second, func() {
		if err := c.Hangup(context.Background()); err != nil {
			t.Error(err)
		}
		if !isClosed(c.Ended()) {
			t.Error("Hangup returned before the call ended")
		}
	})
	if err := callErr(c); !errors.Is(err, context.Canceled) {
		t.Fatalf("a call hung up while ringing ended with %v", err)
	}
	select {
	case <-far.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the far end still rings")
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(tp.requests("BYE")); n != 0 {
		t.Fatalf("%d BYEs after a cancelled call", n)
	}
}

// Hangup gives up on a CANCEL the provider never answers once its context
// ends, and the call is over.
func TestZZCallHangupGivesUpOnAnUnansweredCancel(t *testing.T) {
	p := provider(t)
	tp := startTap(t, p)
	tp.up = func(m sipMsg) (sipMsg, bool) { return m, m.method() != "CANCEL" }
	l := open(t, p, tapConfig(p, tp))
	c, err := l.Dial(context.Background(), shopNum)
	if err != nil {
		t.Fatal(err)
	}
	far := nextCall(t, p)
	_ = far.Ring()
	eventually(t, "the 180", func() bool { return tp.delivered("INVITE", 180) })
	within(t, "Hangup with an unanswered CANCEL", 2*time.Second, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		_ = c.Hangup(ctx)
	})
	if !isClosed(c.Ended()) {
		t.Fatal("the call did not end")
	}
}

// When the provider never answers the BYE, Hangup reports it and ends the
// call anyway; a second Hangup is a no-op, and the call leaves nothing
// waiting on its dialog.
func TestZZCallHangupWithAnUnansweredBye(t *testing.T) {
	p := provider(t)
	tp := startTap(t, p)
	var dropBye atomic.Bool
	tp.up = func(m sipMsg) (sipMsg, bool) { return m, !(dropBye.Load() && m.method() == "BYE") }
	l := open(t, p, tapConfig(p, tp))
	c, err := l.Dial(context.Background(), shopNum)
	if err != nil {
		t.Fatal(err)
	}
	far := nextCall(t, p)
	if err := far.Answer(sipline.PCMU); err != nil {
		t.Fatal(err)
	}
	<-c.Active()
	dropBye.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := c.Hangup(ctx); err == nil {
		t.Fatal("an unanswered BYE reported no error")
	}
	if !isClosed(c.Ended()) {
		t.Fatal("the call did not end")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel2()
	if err := c.Hangup(ctx2); err != nil {
		t.Fatalf("Hangup on an ended call: %v", err)
	}
	if n := len(tp.requests("BYE")); n != 1 {
		t.Fatalf("%d BYEs", n)
	}
	frame := fmt.Sprintf("sipline.(*call).run(%p", c)
	eventually(t, "the call's run to return", func() bool {
		buf := make([]byte, 1<<20)
		return !strings.Contains(string(buf[:runtime.Stack(buf, true)]), frame)
	})
}

// rtpSink receives the line's audio in place of the far end, decrypting it
// under the key the line offered in its latest INVITE.
type rtpSink struct {
	conn *net.UDPConn
	tp   *sipTap
	mu   sync.Mutex
	pkts []rtp.Packet
}

func (s *rtpSink) run() {
	var offer string
	var rx interface {
		DecryptRTP(dst, encrypted []byte, header *rtp.Header) ([]byte, error)
	}
	buf := make([]byte, 1500)
	for {
		n, err := s.conn.Read(buf)
		if err != nil {
			return
		}
		inv := s.tp.requests("INVITE")
		if len(inv) == 0 {
			continue
		}
		if body := string(inv[len(inv)-1].body); body != offer {
			key, err := sipline.OfferKey([]byte(body))
			if err != nil {
				continue
			}
			ctx, err := sipline.Context(key)
			if err != nil {
				continue
			}
			offer, rx = body, ctx
		}
		plain, err := rx.DecryptRTP(nil, buf[:n], nil)
		if err != nil {
			continue
		}
		var pkt rtp.Packet
		if pkt.Unmarshal(plain) != nil {
			continue
		}
		s.mu.Lock()
		s.pkts = append(s.pkts, pkt)
		s.mu.Unlock()
	}
}

func (s *rtpSink) take() []rtp.Packet {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.pkts
	s.pkts = nil
	return out
}

// settle waits for n packets and a little more, and returns what came.
func (s *rtpSink) settle(t *testing.T, n int) []rtp.Packet {
	t.Helper()
	eventually(t, fmt.Sprintf("%d RTP packets", n), func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.pkts) >= n
	})
	time.Sleep(30 * time.Millisecond)
	return s.take()
}

// The line's RTP: a random SSRC, first sequence number and timestamp per
// call; the marker bit on the call's first packet only; sequence numbers
// counting up by one and timestamps by a frame; the last frame padded with
// silence and no frame past the audio; frames paced.
func TestZZCallRTPOnTheWire(t *testing.T) {
	p := provider(t)
	tp := startTap(t, p)
	sinkConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sinkConn.Close() })
	sink := &rtpSink{conn: sinkConn, tp: tp}
	go sink.run()
	port := strconv.Itoa(sinkConn.LocalAddr().(*net.UDPAddr).Port)
	mline := regexp.MustCompile(`m=audio \d+ `)
	tp.down = func(m sipMsg) (sipMsg, bool) {
		if m.method() == "INVITE" && m.status() == 200 {
			m.body = mline.ReplaceAll(m.body, []byte("m=audio "+port+" "))
		}
		return m, true
	}
	cfg := tapConfig(p, tp)
	pace := 10 * time.Millisecond
	cfg.FramePace = pace
	l := open(t, p, cfg)

	pcm := make([]byte, 2*560) // three and a half frames
	for i := range pcm {
		pcm[i] = byte(i*13 + 5)
	}
	silence := sipline.ULaw([]byte{0, 0})[0]
	var ssrcs, seqs, tss []uint32
	for call := 0; call < 3; call++ {
		c, err := l.Dial(context.Background(), shopNum)
		if err != nil {
			t.Fatal(err)
		}
		far := nextCall(t, p)
		if err := far.Answer(sipline.PCMU); err != nil {
			t.Fatal(err)
		}
		<-c.Active()
		start := time.Now()
		if err := c.Say(context.Background(), pcm); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took < 3*pace {
			t.Fatalf("four frames sent in %v, paced %v apart", took, pace)
		}
		pkts := sink.settle(t, 4)
		if err := c.Say(context.Background(), pcm[:2*160]); err != nil {
			t.Fatal(err)
		}
		pkts = append(pkts, sink.settle(t, 1)...)
		if len(pkts) != 5 {
			t.Fatalf("call %d: %d packets for 3.5 frames then 1 frame", call, len(pkts))
		}
		h0 := pkts[0].Header
		for i, pk := range pkts {
			h := pk.Header
			if h.Marker != (i == 0) {
				t.Fatalf("packet %d marker %v", i, h.Marker)
			}
			if h.SSRC != h0.SSRC || h.SequenceNumber != h0.SequenceNumber+uint16(i) || h.Timestamp != h0.Timestamp+uint32(160*i) {
				t.Fatalf("packet %d: ssrc %d seq %d ts %d after ssrc %d seq %d ts %d", i, h.SSRC, h.SequenceNumber, h.Timestamp, h0.SSRC, h0.SequenceNumber, h0.Timestamp)
			}
			if len(pk.Payload) != 160 {
				t.Fatalf("packet %d payload %d bytes", i, len(pk.Payload))
			}
		}
		for j, b := range pkts[3].Payload[80:] {
			if b != silence {
				t.Fatalf("padding byte %d is %#x, not silence %#x", 80+j, b, silence)
			}
		}
		ssrcs, seqs, tss = append(ssrcs, h0.SSRC), append(seqs, uint32(h0.SequenceNumber)), append(tss, h0.Timestamp)
		if err := c.Hangup(context.Background()); err != nil {
			t.Fatal(err)
		}
		<-far.Done()
	}
	same := func(v []uint32) bool { return v[0] == v[1] && v[1] == v[2] }
	if same(ssrcs) || same(seqs) || same(tss) {
		t.Fatalf("three calls began with ssrc %v seq %v ts %v", ssrcs, seqs, tss)
	}
}

func TestZZCallSayHangupAndErrEdges(t *testing.T) {
	p := provider(t)
	l := open(t, p, config(p, vault(p)))

	// No-SRTP answer: hung up cleanly, so the reason is only the answer.
	c, err := l.Dial(context.Background(), shopNum)
	if err != nil {
		t.Fatal(err)
	}
	far := nextCall(t, p)
	if err := c.Say(context.Background(), make([]byte, 2*160)); err == nil {
		t.Fatal("Say before the answer")
	}
	if err := far.AnswerPlain(); err != nil {
		t.Fatal(err)
	}
	<-c.Ended()
	if err := callErr(c); !errors.Is(err, sipline.ErrNoSRTP) || strings.Contains(err.Error(), "hanging up") {
		t.Fatalf("ended with %v", err)
	}
	within(t, "Err twice", time.Second, func() { _, _ = callErr(c), callErr(c) })
	if len(far.Heard()) != 0 {
		t.Fatal("audio before the answer")
	}

	// The far end hangs up: the call's audio socket is released and Say
	// reports the closed socket.
	c, err = l.Dial(context.Background(), shopNum)
	if err != nil {
		t.Fatal(err)
	}
	far = nextCall(t, p)
	m := regexp.MustCompile(`m=audio (\d+) `).FindSubmatch(far.Offer)
	if m == nil {
		t.Fatalf("offer %s", far.Offer)
	}
	if err := far.Answer(sipline.PCMU); err != nil {
		t.Fatal(err)
	}
	<-c.Active()
	if err := far.Hangup(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-c.Ended()
	port, _ := strconv.Atoi(string(m[1]))
	rebind, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatalf("the ended call still holds its audio port: %v", err)
	}
	_ = rebind.Close()
	if err := c.Say(context.Background(), make([]byte, 2*160)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Say on an ended call: %v", err)
	}
	if err := c.Hangup(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// Say stops at once when the call ends or its context does, without
// waiting for the next frame.
func TestZZCallSayStopsMidAudio(t *testing.T) {
	p := provider(t)
	cfg := config(p, vault(p))
	cfg.FramePace = 2 * time.Second
	l := open(t, p, cfg)
	pcm := make([]byte, 3*2*160)

	answered := func() (secondline.Call, *sipsim.Call) {
		c, err := l.Dial(context.Background(), shopNum)
		if err != nil {
			t.Fatal(err)
		}
		far := nextCall(t, p)
		if err := far.Answer(sipline.PCMU); err != nil {
			t.Fatal(err)
		}
		<-c.Active()
		return c, far
	}

	c, far := answered()
	said := make(chan error, 1)
	go func() { said <- c.Say(context.Background(), pcm) }()
	eventually(t, "the first frame", func() bool { return len(far.Heard()) >= 160 })
	if err := far.Hangup(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-c.Ended()
	select {
	case err := <-said:
		if err == nil {
			t.Fatal("Say on a call that ended mid-audio returned nil")
		}
	case <-time.After(time.Second):
		t.Fatal("Say waited for the next frame after the call ended")
	}

	c, far = answered()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { said <- c.Say(ctx, pcm) }()
	eventually(t, "the first frame", func() bool { return len(far.Heard()) >= 160 })
	cancel()
	select {
	case err := <-said:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Say with its context cancelled: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Say waited for the next frame after its context ended")
	}
	_ = c.Hangup(context.Background())
}
