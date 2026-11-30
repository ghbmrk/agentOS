package nft_test

// REQ: NET-3

import (
	"errors"
	"slices"
	"testing"

	"github.com/ghbmrk/agentos/broker/enforcer/nft"
	"github.com/ghbmrk/agentos/broker/enforcer/policy"
)

// TestPairDirection (NET-3): a pair whose device end is named first still
// opens the path from the Household network to the device, never the
// reverse, so the device cannot start connections into the network.
func TestPairDirection(t *testing.T) {
	d := nft.FixturePolicy()
	d.Pairs = []policy.Pair{{A: "tv", B: "laptop"}}
	got, err := nft.Paths(d, nft.FixtureLayout())
	if err != nil {
		t.Fatal(err)
	}
	if want := []nft.Path{{From: "hh0", To: "ap0.101"}}; !slices.Equal(got, want) {
		t.Errorf("paths %v, want %v", got, want)
	}
}

// TestPairNamesNoDevice: pairs refuses a pair naming no device itself,
// not only through compiled's policy.Encode check.
func TestPairNamesNoDevice(t *testing.T) {
	for _, p := range []policy.Pair{{A: "ghost", B: "tv"}, {A: "tv", B: "ghost"}} {
		d := nft.FixturePolicy()
		d.Pairs = []policy.Pair{p}
		if paths, err := nft.PairPaths(d, nft.FixtureLayout()); !errors.Is(err, nft.ErrPolicy) {
			t.Errorf("pair %v: paths %v (err %v)", p, paths, err)
		}
	}
}
