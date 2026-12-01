package owner

import (
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ghbmrk/agentos/broker/modem"
)

// REQ: CH-7, CH-15, CH-18
// MUT-kill-5974-owner-5 (#6742): the local.go statements mutgate's
// deletion left alive at #6746's faf4a483, once the owner stack's tests
// reached them, each pinned by a test that fails without it.

// signInStore fails every save that records a local sign-in, so the code
// check's own save goes through and the sign-in's does not.
type signInStore struct{ MemStore }

func (s *signInStore) Save(st State) error {
	if len(st.LocalSignIns) > 0 {
		return errors.New("disk full")
	}
	return s.MemStore.Save(st)
}

// A sign-in whose record cannot be saved is texted at once, and the
// sign-in still stands.
func TestMutLocalSignInUnsavedIsTextedNow(t *testing.T) {
	r := newRig(t, &signInStore{})
	if _, _, err := r.ch.LocalSignIn(r.totp()); err != nil {
		t.Fatalf("sign-in: %v", err)
	}
	if got := r.inbox(); !strings.Contains(got, "A phone signed in on my Wi-Fi at") {
		t.Fatalf("text %q", got)
	}
}

// downLine is a modem whose sends all fail, so a sign-in text is never
// sent and its records stay.
type downLine struct{ gatedLine }

func (downLine) Send(string, string) error { return modem.ErrDown }

// A sign-in past maxSignIns drops the oldest record.
func TestMutLocalSignInsAreBounded(t *testing.T) {
	r := newRig(t, nil)
	r.edit = func(c *Config) { c.Modem = downLine{} }
	r.ch = r.open()
	r.ch.mu.Lock()
	old := r.clock().Add(-time.Hour)
	r.ch.codes.st.LocalSignIns = make([]time.Time, maxSignIns)
	for i := range r.ch.codes.st.LocalSignIns {
		r.ch.codes.st.LocalSignIns[i] = old
	}
	r.ch.mu.Unlock()
	if _, _, err := r.ch.LocalSignIn(r.totp()); err != nil {
		t.Fatalf("sign-in: %v", err)
	}
	r.ch.mu.Lock()
	defer r.ch.mu.Unlock()
	if n := len(r.ch.codes.st.LocalSignIns); n != maxSignIns {
		t.Fatalf("%d sign-ins kept, bound %d", n, maxSignIns)
	}
}

// A sign-in spends the live challenge-mode token.
func TestMutLocalSignInSpendsTheChallenge(t *testing.T) {
	r := newRig(t, nil)
	r.ch.mu.Lock()
	r.ch.codes.currentChallenge(r.clock())
	r.ch.mu.Unlock()
	if _, _, err := r.ch.LocalSignIn(r.totp()); err != nil {
		t.Fatalf("sign-in: %v", err)
	}
	r.ch.mu.Lock()
	defer r.ch.mu.Unlock()
	if r.ch.codes.unlockCh != "" {
		t.Fatalf("token %q outlived the sign-in", r.ch.codes.unlockCh)
	}
}

// downVerifier is a vault process that cannot check a code.
type downVerifier struct{}

func (downVerifier) VerifyTOTP(string, int64, bool, ...CheckerAct) (int64, bool, error) {
	return 0, false, errors.New("vault process down")
}

// A code the vault process could not check returns its error, not
// ErrWrongCode.
func TestMutLocalSignInReturnsTheCheckError(t *testing.T) {
	r := newRig(t, nil)
	r.verifier = downVerifier{}
	r.ch = r.open()
	_, _, err := r.ch.LocalSignIn("123456")
	if err == nil || errors.Is(err, ErrWrongCode) {
		t.Fatalf("sign-in with the vault process down: %v", err)
	}
}

// More sign-ins evicted since the text was formed than it listed leave
// the records as they are.
func TestMutSendSignInsAfterManyEvictions(t *testing.T) {
	r := newRig(t, nil)
	now := r.clock()
	r.ch.mu.Lock()
	r.ch.codes.st.LocalSignIns = []time.Time{now}
	r.ch.local.evicted = 3
	r.ch.mu.Unlock()
	r.ch.sendSignIns("A phone signed in on my Wi-Fi at 12:00.", 1, 0, now)
	r.ch.mu.Lock()
	defer r.ch.mu.Unlock()
	if n := len(r.ch.codes.st.LocalSignIns); n != 1 {
		t.Fatalf("%d sign-ins left after the text, want 1", n)
	}
}

// clockList names at most max times and counts the rest.
func TestMutClockListCountsTheRest(t *testing.T) {
	r := newRig(t, nil)
	at := r.clock()
	ts := []time.Time{at, at.Add(time.Minute), at.Add(2 * time.Minute)}
	if got, want := r.ch.clockList(ts, 2), "12:00, 12:01, and 1 more"; got != want {
		t.Fatalf("clockList = %q, want %q", got, want)
	}
}

// alert with no modem is a no-op, not an error.
func TestMutAlertWithNoModem(t *testing.T) {
	ch := pacerNoModem(newRig(t, nil))
	if err := ch.alert("A phone signed in on my Wi-Fi at 12:00."); err != nil {
		t.Fatalf("alert: %v", err)
	}
}

// With inline sends (tests), textAfterReply returns only once its texts
// are sent.
func TestMutTextAfterReplyInline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, nil)
		g := gatedLine{in: make(chan modem.SMS), gate: make(chan struct{})}
		r.edit = func(c *Config) { c.Modem = g }
		r.ch = r.open()
		ret := make(chan struct{})
		go func() {
			r.ch.textAfterReply([]string{"Wrong code on my Wi-Fi page."}, "", 0, 0, r.clock())
			close(ret)
		}()
		synctest.Wait()
		select {
		case <-ret:
			t.Fatal("textAfterReply returned before its text was sent")
		default:
		}
		close(g.gate)
		<-ret
		r.ch.WaitSends()
	})
}
