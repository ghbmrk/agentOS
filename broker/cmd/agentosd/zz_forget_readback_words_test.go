package main

// REQ: OWN-6

import (
	"strings"
	"testing"

	"github.com/ghbmrk/agentos/broker/owner/kernelsock"
)

// The readback before the tap says kinds in the same household words as
// the kernel's ask and the after-erase notice (#6371): a wrap key is a
// face, and a class the kernel has no word for is an "other item".
func TestTheForgetReadbackSaysKindsInHouseholdWords(t *testing.T) {
	r := newForgetPageRig(t)
	r.k.add("s3", "Fay", 1, nil)
	r.k.items["s3"] = append(r.k.items["s3"], kernelsock.Item{Store: "vision", Class: "vision-wrap-key"}, kernelsock.Item{Store: "misc", Class: "zz-unnamed"})
	f := r.find("sess-a", "Fay")
	want := "Found 3 items named Fay (1 face, 1 message, 1 other item). Confirm to forget them."
	if f.Text != want {
		t.Fatalf("readback %q, want %q", f.Text, want)
	}
	if strings.Contains(f.Text, "vision-wrap-key") || f.Text != (forgetFound{Name: "Fay", Handle: "h", Items: 3, Kinds: map[string]int{"message": 1, "vision-wrap-key": 1, "zz-unnamed": 1}}).Text() {
		t.Fatalf("readback %q names a raw class or differs from the flow's", f.Text)
	}
}
