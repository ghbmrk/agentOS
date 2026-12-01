package main

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/ghbmrk/agentos/broker/enforcer/alert"
	"github.com/ghbmrk/agentos/broker/enforcer/radio"
)

// The light (#4305, KRN-12 Response): each change of colour goes to the
// enforcer's log, and, with a bulb configured, every Show drives the bulb
// through the radio host. The alerts re-show the light on every change and
// each minute (Refresh), so a bulb that missed a command is set again
// within the minute.

// bulbOps maps each colour, by its name, to the bulb's op: off, or on in
// its one colour, red (the enforcer's bulb is set red at pairing). A
// colour not named here is refused, never sent, so a renumbered or new
// alert.Colour cannot reach the bulb as another (#4305 item 2).
var bulbOps = map[alert.Colour]radio.Op{
	alert.Off: radio.OpOff,
	alert.Red: radio.OpOn,
}

// colourNames is how the log names each colour.
var colourNames = map[alert.Colour]string{alert.Off: "off", alert.Red: "red"}

// bulbTimeout bounds one bulb command: the alerts call Show under their
// own lock, so a bulb that never answers must not hold them.
const bulbTimeout = 5 * time.Second

// sender is the radio host's Send (radio.Host).
type sender interface {
	Send(ctx context.Context, r radio.Request) ([]byte, error)
}

// light is the log, and the bulb when one is configured.
type light struct {
	l      *log.Logger
	st     *lightState
	host   sender // nil: no bulb
	device string
}

type lightState struct {
	mu     sync.Mutex
	shown  bool
	last   alert.Colour
	failed string // the bulb's last failure, until it answers
}

func newLight(l *log.Logger, host sender, bulb string) light {
	if bulb == "" {
		host = nil
	}
	return light{l: l, st: &lightState{}, host: host, device: bulb}
}

func (l light) Show(c alert.Colour) error {
	op, ok := bulbOps[c]
	if !ok {
		return fmt.Errorf("no colour %d", c) // the caller adds "light: "
	}
	l.st.mu.Lock()
	if !l.st.shown || l.st.last != c {
		l.st.shown, l.st.last = true, c
		l.l.Printf("light: %s", colourNames[c])
	}
	l.st.mu.Unlock()
	if l.host == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), bulbTimeout)
	defer cancel()
	_, err := l.host.Send(ctx, radio.Request{Op: op, Device: l.device})
	l.st.mu.Lock()
	defer l.st.mu.Unlock()
	if err == nil {
		l.st.failed = ""
		return nil
	}
	// Logged here, once: most callers (the alerts' Raise, Core, New)
	// drop the error, so it is never left to them. The same failure
	// again, as each minute's Refresh meets until Matter declares the
	// bulb's ops, is not logged again until the bulb answers or fails
	// otherwise; Show then answers nil, so no caller logs it either.
	why := fmt.Sprintf("bulb %s: %v", l.device, err)
	if why != l.st.failed {
		l.st.failed = why
		l.l.Printf("light: %s", why)
	}
	return nil
}

// newLogLight is the light with no bulb: each change of colour to the log.
func newLogLight(l *log.Logger) light { return newLight(l, nil, "") }
