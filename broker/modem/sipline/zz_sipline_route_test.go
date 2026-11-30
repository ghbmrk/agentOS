package sipline_test

// REQ: ADP-12
//
// From the Security verdict on #6931 (comment 7286281251): kill the
// TLS ServerName (sipline.go) and dialog-context (call.go) mutants a
// provider's Record-Route reaches.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/modem/sipline"
)

// A Record-Route naming another TLS host: the line's in-dialog requests
// must verify that host against the provider's name, not its own.
func TestSiplineARecordRouteHostIsVerifiedAsTheProvider(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "other"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 2)}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	leaf, _ := x509.ParseCertificate(der)
	ln, err := tls.Listen("tcp", "127.0.0.2:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var dials, handshakes atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			go func() {
				defer c.Close()
				if c.(*tls.Conn).Handshake() == nil {
					handshakes.Add(1)
					buf := make([]byte, 4096)
					n, _ := c.Read(buf)
					t.Logf("other host got: %q", buf[:n])
				}
			}()
		}
	}()
	p := provider(t)
	tp := startTap(t, p)
	rr := "Record-Route: <sip:" + ln.Addr().String() + ";transport=tls;lr>"
	tp.down = func(m sipMsg) (sipMsg, bool) {
		if m.method() == "INVITE" && m.status() == 200 {
			m.lines = append(m.lines[:1], append([]string{rr}, m.lines[1:]...)...)
		}
		return m, true
	}
	cfg := tapConfig(p, tp)
	cfg.TLS.RootCAs.AddCert(leaf)
	l := open(t, p, cfg)
	go func() {
		far := nextCall(t, p)
		_ = far.Answer(sipline.PCMU)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, err := l.Dial(ctx, shopNum)
	t.Logf("dial err: %v", err)
	if err == nil {
		select {
		case <-c.Active():
		case <-time.After(3 * time.Second):
		}
		_ = c.Hangup(context.Background())
	}
	time.Sleep(time.Second)
	t.Logf("dials to other host: %d, completed handshakes: %d", dials.Load(), handshakes.Load())
	if handshakes.Load() != 0 {
		t.Fatalf("an in-dialog request completed TLS with a host verified under its own name")
	}
}

// A provider routes the ACK (Record-Route) to a host that takes the first
// ACK and then goes away; the 2xx retransmission's ACK then fails and the
// dialog's context ends. The call must end with it.
func TestSiplineAFailedAckResendEndsTheCall(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "y"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	leaf, _ := x509.ParseCertificate(der)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	var acks atomic.Int32
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = ln.Close()
		buf := make([]byte, 4096)
		if n, _ := c.Read(buf); n > 0 {
			acks.Add(1)
		}
		_ = c.Close()
	}()
	p := provider(t)
	tp := startTap(t, p)
	rr := "Record-Route: <sip:" + ln.Addr().String() + ";transport=tls;lr>"
	tp.down = func(m sipMsg) (sipMsg, bool) {
		if m.method() == "INVITE" && m.status() == 200 {
			m.lines = append(m.lines[:1], append([]string{rr}, m.lines[1:]...)...)
		}
		return m, true
	}
	cfg := tapConfig(p, tp)
	cfg.TLS.RootCAs.AddCert(leaf)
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
	t.Logf("first ACK reached the routed host: %d", acks.Load())
	select {
	case <-c.Ended():
		t.Logf("call ended: %v", callErr(c))
	case <-time.After(6 * time.Second):
		t.Fatal("call still up after the dialog's ACK re-send failed")
	}
}
