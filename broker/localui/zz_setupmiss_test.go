package localui

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/owner"
)

// LOCALUI-setup-wrong-code-flake (#6915): the setup helpers' wrong
// enrollment code is one checked against every step ConfirmCode accepts,
// not the constant 000000, which a random seed makes right about three
// times in a million runs.

// missCode is a six-digit code equal to none of the codes for the steps
// at now-30 s, now and now+30 s.
func missCode(seed []byte, now time.Time) string {
	n, err := strconv.Atoi(owner.TOTP(seed, now))
	if err != nil {
		panic(err)
	}
	for {
		n = (n + 1) % 1_000_000
		c := fmt.Sprintf("%06d", n)
		ok := true
		for _, d := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
			if c == owner.TOTP(seed, now.Add(d)) {
				ok = false
			}
		}
		if ok {
			return c
		}
	}
}

// With the seed and clock forced so that 000000 is the code ConfirmCode
// accepts when the helper submits its wrong code, setup still refuses the
// wrong code and then enrolls.
func TestSetupWrongCodeIsWrongWhenZerosAreRight(t *testing.T) {
	r := newRig(t)
	// "forced-seed-" and a big-endian counter, found offline so that
	// TOTP(seed, 2026-10-05 09:00:00 UTC) is 000000.
	seed := append([]byte("forced-seed-"), 0, 0, 0, 0, 0, 0x07, 0xdb, 0x1e)
	r.hooks.forcedSeed = seed
	confirms := 0
	r.hooks.onConfirm = func() {
		confirms++
		if confirms == 1 && owner.TOTP(seed, r.clock()) != "000000" {
			t.Errorf("at the wrong-code post 000000 is not the valid code (%s)", owner.TOTP(seed, r.clock()))
		}
	}
	r.runSetupToHost()
	if confirms != 2 || string(r.hooks.seed) != string(seed) {
		t.Fatalf("setup did not enroll the forced seed: %d confirms", confirms)
	}
}

// missCode never returns a code any accepted step makes valid.
func TestMissCodeMatchesNoAcceptedStep(t *testing.T) {
	seed := append([]byte("forced-seed-"), 0, 0, 0, 0, 0, 0x07, 0xdb, 0x1e)
	at := time.Date(2026, 10, 5, 9, 0, 0, 0, time.UTC)
	for _, now := range []time.Time{at, at.Add(30 * time.Second), at.Add(-30 * time.Second)} {
		c := missCode(seed, now)
		if len(c) != 6 {
			t.Fatalf("not six digits: %q", c)
		}
		for _, d := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
			if c == owner.TOTP(seed, now.Add(d)) {
				t.Fatalf("missCode(%v) = %s, valid at %v", now, c, d)
			}
		}
	}
	if c := missCode(seed, at); c != "000001" {
		t.Fatalf("missCode at the forced step = %s, want 000001", c)
	}
}
