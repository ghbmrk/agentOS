package owner

import "testing"

// REQ: CH-21, OWN-4
// MUT-kill-5974-owner (#6670), part 3: the voicecheck.go and converse.go
// statements that zz_pacer_mut_test.go's tests reach and mutgate's
// deletion left alive (#6740's run at 1f80ef44), each pinned by a test
// that fails without it. Each calls the function that holds the line, so
// it reaches no further code than that function runs.

// TestMutVoiceShapedRawOnly: the patterns' \b edges are ASCII, so a
// letter that folds to ASCII ("é" to "e") ends a word as written but not
// in the folds: the reply grammar, and each half of the footer, that only
// the text as written shows are still held (voicecheck.go:133-138).
func TestMutVoiceShapedRawOnly(t *testing.T) {
	for _, s := range []string{"STOP K7é", "reply yesé or no", "reply yes or noé"} {
		if !VoiceShaped(s) {
			t.Errorf("VoiceShaped(%q) = false, want true", s)
		}
	}
}

// TestMutVoiceShapedFoldFooter: a footer half that only a fold reads (a
// Cyrillic letter for its Latin look-alike) still counts toward the
// footer (voicecheck.go:145-146).
func TestMutVoiceShapedFoldFooter(t *testing.T) {
	for _, s := range []string{"Reply YЕS or NO", "Reply YES or NО"} {
		if !VoiceShaped(s) {
			t.Errorf("VoiceShaped(%q) = false, want true", s)
		}
	}
}

// TestMutOpensLikeRequestLines: each line opens on its own, as written
// and in its folds (voicecheck.go:160-171): a request opening on a later
// line, one after a symbol that only a fold reads as a letter ("ⓐ" to
// "a"), and one whose letter only a fold reads as Latin (Greek Rho).
func TestMutOpensLikeRequestLines(t *testing.T) {
	for _, s := range []string{"Hello\nR7: book it", "Hello R7: book it", "ⓐR7: book it", "Ρ7: book it"} {
		if !opensLikeRequest(s) {
			t.Errorf("%q does not open like a request", s)
		}
	}
	if opensLikeRequest("Hello R7: book it") {
		t.Error("a request id inside a line opens it")
	}
}

// TestMutStopAckClears: stopping the acknowledgement due stops its timer
// and leaves none due, so the owner's next message arms its own
// (converse.go:62; armAckLocked returns early while one is due).
func TestMutStopAckClears(t *testing.T) {
	c := &Channel{}
	stopped := false
	c.ackStop = func() bool { stopped = true; return true }
	c.stopAckLocked()
	if !stopped || c.ackStop != nil {
		t.Fatalf("stopped %v, ackStop nil %v; want both true", stopped, c.ackStop == nil)
	}
}
