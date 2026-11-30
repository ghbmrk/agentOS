package control

import "testing"

// REQ: CH-12. Mutgate kills for Prefix (#6898): U+FFFF is one UCS-2 unit
// (only runes past it take two), and a cut that lands before a joiner
// backs off to the start of the joined run.
func TestCH12PrefixUnitEdgeAndJoinBackoff(t *testing.T) {
	cases := []struct {
		s     string
		units int
		want  int
	}{
		// U+FFFF (3 bytes) counts 1, so "a" still fits in 2 units.
		{"￿a", 2, 4},
		// U+10000 counts 2, so "a" does not fit.
		{"\U00010000a", 2, 4},
		// "a👩" fills 3 units; the cut before the ZWJ backs off to 1.
		{"a👩‍💻", 3, 1},
	}
	for _, c := range cases {
		if got := Prefix(c.s, c.units); got != c.want {
			t.Errorf("Prefix(%q, %d) = %d, want %d", c.s, c.units, got, c.want)
		}
	}
}
