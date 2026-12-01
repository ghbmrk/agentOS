package alert

// REQ: NET-3, NET-2

import (
	"strings"
	"testing"
)

// TestAPStalledTexts (NET-3, NET-2 Texts and calls; #6017, #4569 "a
// stall that reaches nobody"): a stalled access point is a text, never
// the light (D-254: a stall is not a known attack), whose fixed words say
// what it means for the owner (a removed device may still join), send
// them to the page for the check, and name the restart step and its
// effect. Its number follows RecoveryCancelled's, so journalled kinds keep
// their meaning. Catches a stall that only an owner who opens home sees.
func TestAPStalledTexts(t *testing.T) {
	if APStalled != RecoveryCancelled+1 {
		t.Fatalf("APStalled is %d, want %d: journalled kinds would change meaning", APStalled, RecoveryCancelled+1)
	}
	if d, ok := APStalled.Delivery(); !ok || d != Text {
		t.Fatalf("delivery %d %v, want a text", d, ok)
	}
	if APStalled.Lights() {
		t.Fatal("a stalled access point lights the bulb (D-254)")
	}
	w, err := Words(APStalled, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"access point", "a device you removed may still be able to join",
		"enforcer's page at home", "unplug its power", "plug it back in", "home networks stop working while it starts again"} {
		if !strings.Contains(w, want) {
			t.Errorf("APStalled text lacks %q: %q", want, w)
		}
	}
	if _, err := Words(APStalled, "ap0"); err == nil {
		t.Fatal("APStalled took a device name")
	}
}
