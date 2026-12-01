package seal

// REQ: HW-5a, STO-2

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ghbmrk/agentos/broker/kernel/secret"
)

// Only a tpm slot carries boot paths (HW-5a; MUT-6368-fu, #6511): a slot of
// any other kind never claims a policy it cannot enforce. For every kind, a
// new slot reports boot paths in Slots only if it is a tpm slot, SetPolicies
// takes it only if it is, and a store file whose slot holds Policies under a
// good MAC (written through commit, so only the kind check can refuse it)
// opens only if that slot is a tpm slot. A mutant that lets Policies onto
// another kind at makeSlot, SetPolicies or parse fails here.
func onlyTPMSlotsCarryPolicies(t *testing.T) {
	sw, key, ps := killTPM(t, 2)
	opener := killRecovery(0x5a, RecoveryLen)
	for kind, f := range map[Kind]Factor{
		KindTPM:        TPM{TPM: sw.TPM(), PolicyKey: &key.PublicKey, Policies: ps[:1]},
		KindPassphrase: Passphrase{Phrase: secret.Hide([]byte("long enough passphrase here")), Argon: Argon{Time: 1, MemKiB: ArgonFloorKiB, Threads: 1}},
		KindRecovery:   killRecovery(0x33, RecoveryLen),
	} {
		t.Run(string(kind), func(t *testing.T) {
			if f.kind() != kind {
				t.Fatalf("the %s case's factor is a %s", kind, f.kind())
			}
			tpm := kind == KindTPM
			path := filepath.Join(t.TempDir(), "store")
			s, err := Create(path, opener) // slot 0 opens the store; slot 1 is the kind under test
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			id, err := s.AddSlot(f)
			if err != nil {
				t.Fatal(err)
			}
			if got := s.Slots()[1]; got.ID != id || (got.Policies != nil) != tpm {
				t.Fatalf("a new %s slot reports boot paths %v", kind, got.Policies)
			}
			if err := s.SetPolicies(id, ps); (err == nil) != tpm || !tpm && !errors.Is(err, ErrNoSlot) {
				t.Fatalf("SetPolicies of a %s slot: %v", kind, err)
			}
			if got := s.Slots()[1].Policies; (len(got) == len(ps)) != tpm {
				t.Fatalf("after SetPolicies a %s slot reports %d boot paths", kind, len(got))
			}
			slots := slices.Clone(s.f.Slots)
			slots[1].Policies = slices.Clone(ps)
			if err := s.commit(slots, s.entries.Get()); err != nil {
				t.Fatal(err)
			}
			u, err := Unlock(path, opener)
			if tpm {
				if err != nil {
					t.Fatalf("a tpm slot with boot paths: %v", err)
				}
				u.Close()
			} else if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("a %s slot with boot paths under a good MAC: %v, want ErrCorrupt", kind, err)
			}
		})
	}
}
