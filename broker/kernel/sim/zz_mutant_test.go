package sim

// REQ: EVL-1, KRN-7, LOG-4, D-146

import (
	"strings"
	"testing"
)

// Each planted defect is named by the one check that sees it, on a seed
// whose plain run passes: an op's error that is no crash, an effect found
// only after the last boot, a dispatch only the final rederive judges, a
// batch both hardware keys co-signed over another hash, and a phone's
// cut-off the kernel took under the owner's signature.
func TestEachPlantedRunDefectIsNamed(t *testing.T) {
	for _, c := range []struct {
		m    Mutant
		seed uint64
		want string
	}{
		{MutantOpError, 0, "sim: an op failed"},
		{MutantStrayEffect, 0, "invariant: an effect with no dispatch record in the log"},
		{MutantOutrunEnd, 0, "invariant: entry 55 dispatched step 0 of p12 for task t1, not live"},
		{MutantStaleCosign, 1, "invariant: a batch the second hardware key co-signed was refused"},
		{MutantSelfCut, 2, "invariant: a cut-off no hardware key signed was taken"},
	} {
		if _, err := Run(Config{Seed: c.seed, Ops: 60}); err != nil {
			t.Fatalf("seed %d, plain: %v", c.seed, err)
		}
		if _, err := Run(Config{Seed: c.seed, Ops: 60, Mutant: c.m}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s on seed %d: got %v, want %q", c.m, c.seed, err, c.want)
		}
	}
}

// Each defect planted in the erase sim is named by its judge, on a seed
// whose plain run passes: a store that keeps an erased item, a read that
// gives another text, and reads the log never named (LOG-4).
func TestEachPlantedEraseDefectIsNamed(t *testing.T) {
	if _, err := RunErase(0, 0, MutantNone); err != nil {
		t.Fatalf("plain: %v", err)
	}
	for m, want := range map[Mutant]string{
		MutantStoreKeeps:   "invariant: an erased item is still readable or stored",
		MutantReadOther:    "invariant: a read gave another item's text",
		MutantUnloggedRead: "invariant: erased reads",
	} {
		if _, err := RunErase(0, 0, m); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", m, err, want)
		}
	}
}
