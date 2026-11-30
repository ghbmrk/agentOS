package imapsmtp

// Mutant kills for #6917 (TEST-imapsmtp-dial-refused-flake): the changed
// refused-dial test reaches these statements of New, ended, session and
// Submit, so they became mutation targets with no test that failed when
// they were deleted. Each check here fails on one or more such mutants
// (named by line at 2732e7d8). They are plain functions called directly by
// existing tests: a new test or subtest changes the package's run list, and
// its tests run goroutines, so mutgate would read every test as changed.

// REQ: CRED-8, DEV-2

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/clerk/inbox/imapconn"
	"github.com/ghbmrk/agentos/broker/netguard"
)

// killConfig is a Config New accepts: implicit-TLS IMAP and STARTTLS
// submission to a public host.
func killConfig() Config {
	return Config{Conn: imapconn.Pipe(),
		IMAP: "mail.example:993", SMTP: "mail.example:587", IMAPSec: TLS, SMTPSec: StartTLS,
		Credential: func(context.Context) (Login, error) { return Login{}, nil },
		From:       "owner@example.test",
	}
}

// checkNewConfig: New takes a complete Config with STARTTLS submission
// (imapsmtp.go:160, `x.sec != StartTLS` negated), fills in its default
// timeout, fetch bound and dial policy (170, 173, 175), and refuses a missing field (149), an unknown connection security
// on either side (155, 159, 160), plain to a public host (162) and STARTTLS
// for IMAP (166).
func checkNewConfig(t *testing.T) {
	s, err := New(killConfig())
	if err != nil {
		t.Fatalf("New refused a complete Config with STARTTLS submission: %v", err)
	}
	if s.cfg.Guard == nil || s.cfg.Timeout != 60*time.Second || s.cfg.MaxFetch != 256<<10 {
		t.Fatalf("New's defaults: policy %v, timeout %v, fetch bound %d", s.cfg.Guard, s.cfg.Timeout, s.cfg.MaxFetch)
	}
	for name, edit := range map[string]func(*Config){
		"no IMAP":         func(c *Config) { c.IMAP = "" },
		"no SMTP":         func(c *Config) { c.SMTP = "" },
		"no Credential":   func(c *Config) { c.Credential = nil },
		"no From":         func(c *Config) { c.From = "" },
		"unknown IMAPSec": func(c *Config) { c.IMAPSec = Security(99) },
		"unknown SMTPSec": func(c *Config) { c.SMTPSec = Security(99) },
		"plain SMTP":      func(c *Config) { c.SMTPSec = Plain },
		"plain IMAP":      func(c *Config) { c.IMAPSec = Plain },
		"STARTTLS IMAP":   func(c *Config) { c.IMAPSec = StartTLS },
	} {
		c := killConfig()
		edit(&c)
		_, err := New(c)
		switch {
		case err == nil:
			t.Errorf("%s: New took it", name)
		case strings.HasPrefix(name, "plain") && !errors.Is(err, ErrInsecure):
			t.Errorf("%s: %v, want ErrInsecure", name, err)
		case strings.HasPrefix(name, "unknown") && !strings.Contains(err.Error(), "unknown connection security"):
			t.Errorf("%s: %v, want an unknown connection security", name, err)
		}
	}
}

// checkEndedRefused: a refused command ends a session as ErrConnRefused
// itself, ahead of the read budget and the timeout that cut-offs report
// (imapsmtp.go:336).
func checkEndedRefused(t *testing.T) {
	if err := ended(fmt.Errorf("relay: %w", ErrConnRefused), true, true, context.Background()); err != ErrConnRefused {
		t.Fatalf("ended = %v, want ErrConnRefused itself", err)
	}
}

// refusedGuard resolves every host to a public address and refuses every
// connect, recording the context each connect was given.
func refusedGuard(got *atomic.Pointer[context.Context], dialed *atomic.Int32) *netguard.Policy {
	return netguard.New(netguard.Config{
		Resolver: answers{"8.8.8.8"},
		Connect: func(ctx context.Context, _, _ string) (net.Conn, error) {
			dialed.Add(1)
			got.Store(&ctx)
			return nil, errors.New("synthetic: refused")
		},
	})
}

// endedWithinASecond says whether ctx ended within a second.
func endedWithinASecond(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(time.Second):
		return false
	}
}

// checkFailedDialCleanup: when the dial fails, a session has closed the
// connection process's control socket (relay.go:133) and ended the context
// it started the process with (128), and a submission has ended the context
// it dialed with (imapsmtp.go:706); a session whose process did not start
// says so and never dials (130).
func checkFailedDialCleanup(t *testing.T) {
	var dialed atomic.Int32
	var dialCtx atomic.Pointer[context.Context]
	var connCtx context.Context
	peer := make(chan *net.UnixConn, 1)
	c := killConfig()
	c.Timeout = time.Hour
	c.Guard = refusedGuard(&dialCtx, &dialed)
	c.Conn = func(ctx context.Context) (*net.UnixConn, error) {
		connCtx = ctx
		mine, theirs, err := imapconn.Socketpair()
		if err != nil {
			return nil, err
		}
		peer <- theirs
		return mine, nil
	}
	s, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Folders(context.Background()); err == nil {
		t.Fatal("a session whose dial failed succeeded")
	}
	theirs := <-peer
	defer theirs.Close()
	theirs.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := theirs.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Errorf("the control socket was left open after the dial failed: %v", err)
	}
	if !endedWithinASecond(connCtx) {
		t.Error("the session's dial context outlived the session")
	}
	if err := s.Submit(context.Background(), []string{"a@example.test"}, []byte("x")); err == nil {
		t.Fatal("a submission whose dial failed succeeded")
	}
	if p := dialCtx.Load(); p == nil || !endedWithinASecond(*p) {
		t.Error("the submission's dial context outlived the submission")
	}

	dialed.Store(0)
	c.Conn = func(context.Context) (*net.UnixConn, error) { return nil, errors.New("synthetic: no process") }
	if s, err = New(c); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Folders(context.Background()); err == nil || !strings.Contains(err.Error(), "could not start the connection process") {
		t.Errorf("a session with no connection process: %v", err)
	}
	if n := dialed.Load(); n != 0 {
		t.Errorf("a session with no connection process dialed %d times", n)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
