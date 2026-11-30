package main

// REQ: KRN-12

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"testing"

	"github.com/ghbmrk/agentos/broker/enforcer/alert"
	"github.com/ghbmrk/agentos/broker/enforcer/radio"
)

type fakeBulb struct {
	sent []radio.Request
	err  error
}

func (b *fakeBulb) Send(ctx context.Context, r radio.Request) ([]byte, error) {
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("bulb command with no time limit")
	}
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
	err := l.Show(alert.Off)
	if !errors.Is(err, radio.ErrNoStack) || strings.HasPrefix(err.Error(), "light:") {
		t.Fatalf("a bulb that failed answered %v (the caller adds \"light: \")", err)
	}
	// The same failure each minute is reported once, until the bulb answers.
	if err := l.Show(alert.Off); err != nil {
		t.Fatalf("a repeated bulb failure reported again: %v", err)
	}
	b.err = nil
	if err := l.Show(alert.Off); err != nil {
		t.Fatal(err)
	}
	b.err = radio.ErrNoStack
	if err := l.Show(alert.Off); !errors.Is(err, radio.ErrNoStack) {
		t.Fatalf("a failure after the bulb answered not reported: %v", err)
	}
	// No bulb configured: the log alone.
	buf.Reset()
	if err := newLight(log.New(&buf, "", 0), b, "").Show(alert.Red); err != nil || len(b.sent) != 8 || buf.String() != "light: red\n" {
		t.Fatalf("no bulb: %v, %d sent, %q", err, len(b.sent), buf.String())
	}
}
