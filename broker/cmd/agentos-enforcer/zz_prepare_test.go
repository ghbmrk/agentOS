package main

// REQ: NET-4

import (
	"sync"
	"testing"

	"github.com/ghbmrk/agentos/broker/enforcer/enrol"
)

// TestPrepareRefusesWithNoAccessPoint (NET-4, ENF-c-7; #6821 mutgate): with
// no access point configured, the join step's Prepare answers an error and
// no card, so enrolment shows no Owner Wi-Fi card for networks nothing will
// broadcast. Catches a Prepare that drops prepare's error and returns a card.
func TestPrepareRefusesWithNoAccessPoint(t *testing.T) {
	var log []string
	var mu sync.Mutex
	n := bareAP(&log, &mu)
	if card, err := n.Prepare(); err == nil || card != (enrol.Card{}) {
		t.Fatalf("Prepare with no access point: %+v %v", card, err)
	}
}
