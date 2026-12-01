package call_test

// REQ: CH-12

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ghbmrk/agentos/broker/call"
)

// checkCut holds Cut to its contract on any input, invalid UTF-8
// included (#6900): it never panics, a cut sentence is at most
// MaxSentence runes, and nothing is dropped except the line break a
// sentence ends on.
func checkCut(t *testing.T, in string) {
	t.Helper()
	s, rest, ok := call.Cut(in)
	if !ok {
		if s != "" || rest != in {
			t.Fatalf("Cut(%q) uncut = %q, %q", in, s, rest)
		}
		return
	}
	if n := utf8.RuneCountInString(s); n > call.MaxSentence {
		t.Fatalf("Cut(%q): sentence is %d runes", in, n)
	}
	if s+rest != in && s+"\n"+rest != in {
		t.Fatalf("Cut(%q) = %q, %q: text lost", in, s, rest)
	}
}

func cutSeeds() []string {
	m := call.MaxSentence
	return []string{
		"",
		"Hi. There",
		strings.Repeat("\xff", m+5),
		strings.Repeat("\xff", m),
		strings.Repeat("a", m-1) + "\xe2\x82",
		strings.Repeat("é ", m),
		strings.Repeat("日本語", m),
		strings.Repeat("👩‍💻 ", m/2),
		strings.Repeat("\xffa ", m),
		"Done.\xff" + strings.Repeat("x", m),
		strings.Repeat("€", m+1),
	}
}

func TestCutInvalidUTF8(t *testing.T) {
	for _, in := range cutSeeds() {
		checkCut(t, in)
	}
	in := strings.Repeat("\xff", call.MaxSentence+5)
	if s, _, ok := call.Cut(in); !ok || utf8.RuneCountInString(s) != call.MaxSentence {
		t.Fatalf("invalid run cut to %d runes, ok %v", utf8.RuneCountInString(s), ok)
	}
}

func FuzzCut(f *testing.F) {
	for _, in := range cutSeeds() {
		f.Add(in)
	}
	f.Fuzz(checkCut)
}
