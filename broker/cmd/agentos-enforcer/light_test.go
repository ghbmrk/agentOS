package main

// REQ: KRN-12

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/enforcer/alert"
	"github.com/ghbmrk/agentos/broker/enforcer/radio"
	"github.com/ghbmrk/agentos/broker/enforcer/wire"
)

type fakeBulb struct {
	sent []radio.Request
	err  error
	ctxs []context.Context
}

func (b *fakeBulb) Send(ctx context.Context, r radio.Request) ([]byte, error) {
	dl, ok := ctx.Deadline()
	if !ok {
		return nil, errors.New("bulb command with no time limit")
	}
	if left := time.Until(dl); left > bulbTimeout || left < bulbTimeout-time.Second || bulbTimeout != 5*time.Second {
		return nil, fmt.Errorf("bulb command limit %v, want 5 s", left)
	}
	b.ctxs = append(b.ctxs, ctx)
	b.sent = append(b.sent, r)
	return nil, b.err
}

// TestBulbMapsColourByName: each colour reaches the bulb as the op its
// name maps to, alert.Red as on and alert.Off as off, and the log names
// the colour; a colour with no name is refused and sends nothing. It
// names the colours only, so it holds whatever alert.Red's number is, and
// fails a driver that maps by number (#4305 item 2).
func TestBulbMapsColourByName(t *testing.T) {
	var buf bytes.Buffer
	b := &fakeBulb{}
	l := newLight(log.New(&buf, "", 0), b, "lamp")
	for _, c := range []struct {
		colour alert.Colour
		op     radio.Op
		word   string
	}{{alert.Red, radio.OpOn, "light: red"}, {alert.Off, radio.OpOff, "light: off"}, {alert.Red, radio.OpOn, "light: red"}} {
		buf.Reset()
		n := len(b.sent)
		if err := l.Show(c.colour); err != nil {
			t.Fatal(err)
		}
		if len(b.sent) != n+1 || b.sent[n].Op != c.op || b.sent[n].Device != "lamp" || b.sent[n].Level != 0 || b.sent[n].Data != nil {
			t.Fatalf("%s sent %+v", c.word, b.sent[n:])
		}
		if strings.TrimSpace(buf.String()) != c.word {
			t.Fatalf("logged %q, want %q", buf.String(), c.word)
		}
	}
	// Each command's context is released when Show returns.
	for _, ctx := range b.ctxs {
		if ctx.Err() != context.Canceled {
			t.Fatal("a bulb command's context outlived its Show")
		}
	}
	// A repeat is sent again (the minute's Refresh resets a bulb that
	// missed one) but logged once.
	buf.Reset()
	l.Show(alert.Red)
	if buf.Len() != 0 || len(b.sent) != 4 {
		t.Fatalf("repeat: logged %q, %d sent", buf.String(), len(b.sent))
	}
	for _, c := range []alert.Colour{alert.Red + 1, 255} {
		if err := l.Show(c); err == nil || len(b.sent) != 4 {
			t.Fatalf("colour %d with no name reached the bulb", c)
		}
	}
	b.err = radio.ErrNoStack
	// A failure is logged by Show itself, once, and answered nil, so a
	// caller that logs Show's error does not log it again.
	buf.Reset()
	for range 2 {
		if err := l.Show(alert.Off); err != nil {
			t.Fatalf("a bulb failure answered %v: Show logs it", err)
		}
	}
	if got := buf.String(); strings.Count(got, "light: bulb lamp: "+radio.ErrNoStack.Error()+"\n") != 1 || strings.Count(got, "bulb") != 1 {
		t.Fatalf("a bulb failure logged %q, want it once", got)
	}
	b.err = nil
	l.Show(alert.Off)
	b.err = radio.ErrNoStack
	buf.Reset()
	l.Show(alert.Off)
	if !strings.Contains(buf.String(), "bulb lamp") {
		t.Fatalf("a failure after the bulb answered not logged: %q", buf.String())
	}
	if err := l.Show(alert.Red + 1); err == nil || strings.HasPrefix(err.Error(), "light:") {
		t.Fatalf("an unnamed colour answered %v (the caller adds \"light: \")", err)
	}
	// No bulb configured: the log alone.
	buf.Reset()
	if err := newLight(log.New(&buf, "", 0), b, "").Show(alert.Red); err != nil || len(b.sent) != 8 || buf.String() != "light: red\n" {
		t.Fatalf("no bulb: %v, %d sent, %q", err, len(b.sent), buf.String())
	}
}

// TestBulbFailureLoggedThroughAlerts: a refused bulb is logged once even
// when its first failure comes through a call that drops the error
// (alert.New's first show), as before Matter declares the bulb's ops
// (ENF-l-27; UX fix-list on #6955 at 28543cb).
func TestBulbFailureLoggedThroughAlerts(t *testing.T) {
	var buf bytes.Buffer
	l := newLight(log.New(&buf, "", 0), &fakeBulb{err: radio.ErrNoStack}, "lamp")
	a, err := alert.New(alert.Config{Send: func(wire.Alert) error { return nil }, Light: l,
		Journal: fileJournal{filepath.Join(t.TempDir(), "alerts.jsonl")}, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := a.Refresh(); err != nil {
			buf.WriteString("light: " + err.Error() + "\n") // as the daemon's Tick logs it
		}
	}
	if n := strings.Count(buf.String(), "bulb lamp"); n != 1 {
		t.Fatalf("the refused bulb was logged %d times, want once:\n%s", n, buf.String())
	}
}
