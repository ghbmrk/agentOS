package control

import (
	"testing"
	"unicode/utf8"
)

// REQ: CH-12. CTL-prefix-invalid-tail (#6745): Prefix never returns more
// than len(s), so s[:Prefix(s, n)] cannot panic, invalid UTF-8 included.
func TestCH12PrefixInvalidTailWithinLen(t *testing.T) {
	cases := map[string]int{
		"a\xff":         2,
		"\xff":          1,
		"ab\xfe":        3,
		"\xc3":          1,
		"\xe2\x82":      2,
		"x\xed\xa0\x80": 4,
	}
	for s, want := range cases {
		for _, n := range []int{len(s), 10, 160} {
			if got := Prefix(s, n); got != want {
				t.Errorf("Prefix(%q, %d) = %d, want %d", s, n, got, want)
			}
		}
	}
}

// FuzzPrefixWithinLen: for every s and units, Prefix stays in [0, len(s)].
func FuzzPrefixWithinLen(f *testing.F) {
	for _, s := range []string{"a\xff", "\xff\xfe", "👩‍💻\xff", "hello", "é\x80"} {
		f.Add(s, 10)
	}
	f.Fuzz(func(t *testing.T, s string, units int) {
		if units < 0 || units > 1000 {
			return
		}
		p := Prefix(s, units)
		if p < 0 || p > len(s) {
			t.Fatalf("Prefix(%q, %d) = %d, len %d", s, units, p, len(s))
		}
		_ = s[:p]
		if utf8.ValidString(s) && !utf8.ValidString(s[:p]) {
			t.Fatalf("Prefix(%q, %d) = %d cuts inside a rune", s, units, p)
		}
	})
}
