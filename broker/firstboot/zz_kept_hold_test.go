package firstboot

// REQ: HW-1, REC-4
// REV-LOW-card-b c4 (#6856): once a confirm latched on kept, no rerun
// draws a replacement card or resets the vault, before or after a restart.

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/ghbmrk/agentos/broker/card"
	"github.com/ghbmrk/agentos/broker/change"
)

func TestKeptLatchHoldsTheRerun(t *testing.T) {
	st := &change.MemStore{}
	var shown *card.Card
	draws := 0
	cfg := card.DisplayConfig{Authority: testAuthority(t),
		Generate: func(r io.Reader) (*card.Card, error) {
			draws++
			c, err := card.Generate(r)
			if err == nil {
				cp := *c
				shown = &cp
			}
			return c, err
		},
		Provision: func(*card.Card) error { return fmt.Errorf("keeper: %w", ErrKept) }}
	s, err := NewCardStep(st, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := confirmShown(s.Display(), shown); err != nil || s.Hold() != nil {
		t.Fatalf("kept: %v, hold %v", err, s.Hold())
	}
	if n := TakeNote(s); n != string(ErrKept) || strings.Contains(n, "restart") {
		t.Fatalf("kept note %q", n)
	}
	b, err := st.Load()
	if err != nil || !strings.Contains(string(b), `"kept":true`) || !strings.Contains(string(b), `"card_confirmed":true`) {
		t.Fatalf("the kept latch: %s %v", b, err)
	}
	resets := 0
	reset := func() error { resets++; return nil }
	check := func(s *CardStep) {
		t.Helper()
		before, d := draws, s.Display()
		if err := s.Again(reset); !errors.Is(err, ErrKeptHold) {
			t.Fatalf("a rerun after kept: %v", err)
		}
		var l Line
		if err := s.Again(reset); !errors.As(err, &l) {
			t.Fatalf("the kept hold is not a page line: %v", err)
		}
		if resets != 0 || draws != before || s.Display() != d || s.Hold() != nil {
			t.Fatalf("a kept rerun: resets %d, draws %d->%d, display changed %v, hold %v", resets, before, draws, s.Display() != d, s.Hold())
		}
		if retried, _ := RetryRerun(s); retried {
			t.Fatal("a kept step has a rerun to retry")
		}
	}
	check(s)
	// A restart: the same latch, a new step.
	if err := ResetUnlatched(st, reset); err != nil || resets != 0 {
		t.Fatalf("a restart reset a kept vault: %v, %d", err, resets)
	}
	s2, err := NewCardStep(st, cfg)
	if err != nil {
		t.Fatal(err)
	}
	check(s2)
}

// A confirm that latched ok keeps the rerun (#1330): only kept holds it.
func TestOkLatchStillReruns(t *testing.T) {
	st := &change.MemStore{}
	var shown *card.Card
	s, err := NewCardStep(st, card.DisplayConfig{Authority: testAuthority(t),
		Generate: func(r io.Reader) (*card.Card, error) {
			c, err := card.Generate(r)
			if err == nil {
				cp := *c
				shown = &cp
			}
			return c, err
		},
		Provision: func(*card.Card) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := confirmShown(s.Display(), shown); err != nil {
		t.Fatal(err)
	}
	if b, _ := st.Load(); strings.Contains(string(b), "kept") {
		t.Fatalf("an ok latch says kept: %s", b)
	}
	resets := 0
	if err := s.Again(func() error { resets++; return nil }); err != nil || resets != 1 || s.Display() == nil {
		t.Fatalf("an ok rerun: %v, resets %d", err, resets)
	}
}
