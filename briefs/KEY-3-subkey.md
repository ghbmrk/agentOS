# KEY-3-subkey: the kernel's narrow-only sub-key signs KEY-9's narrowing as a key link

Board row: issue #6778 (follow-on of #5673, option B of comment 6913362031). Tier A, kernel serial slot after #6780. Builder: strongest model.

**Requirements:** KEY-3 ("The kernel holds a narrow-only sub-key of the owner's root: it can sign derivations that add caveats and nothing else, and the key-check library rejects any link that removes or loosens a caveat, whoever signed it"; one sub-key signs key derivations and log heads under separate domains), KEY-9 (the narrowing that keeps a grown key to its old worth), CLK-2 (the clerk checks the key too). ASSUMPTIONS `KEY-9-reach-b2b-1` and `-3`, and `KRN-task`'s "Until that sub-key exists".

## Split

The row is three packages, each one session, each landing alone and fail-closed:

- **a (this PR): the key library accepts a sub-key link.** No kernel or clerk change.
- **b: the kernel signs its narrowing.** New row, kernel serial slot after a. The owner's endorsement of the kernel's head key is a log entry, signed by an enrolled passkey; each `key.narrowed` entry carries the link the kernel signs with that key over the grant's tip, adding the kept `verbs` caveat (the fold checks the link's signature, so an audit replay with no signer folds the same); once a narrowing is logged, `Admit` takes a key under that grant only if its chain passes through the narrowing link, so the clerk's own `key.Verify` of the step's key enforces the narrowing with no change to the clerk view; until the owner has endorsed the key, #6780's log-side narrowing alone holds, as today. b also takes the task caveat off the planner host (`KRN-task`).
- **c: wiring.** New row, `cmd/agentosd` serial chain (D-111). The setup batch's tap signs the endorsement; the planner host takes its grant from the kernel's narrowed tip.

## a: design

1. **The endorsement travels in the link.** `Link.Sub *SubKey` (`{key, sig}`, omitted when nil): `Key` is the sub-key's Ed25519 public key and `Sig` an owner passkey's signature over `SubKeyMsg(key)`, domain `agentos.key.subkey.v1`. A clerk then needs only its anchors, so `Verify`'s signature is unchanged. `linkBody` includes `sub` when present, so the link's ID and signature cover it; a link without one has the same bytes and ID as before.
2. **A link with `Sub` is a third kind of signer.** Its sub-key is 32 bytes (`ErrMalformed`); it keeps its parent's holder (`ErrBadSig`, as a passkey's narrowing), so it is never a first link: a bare root has no holder, and a first link is a grant, which only a passkey signs; its `Sig` verifies under `Sub.Key` over the link's message and `Sub.Sig` under a passkey in `owners`, or `ErrBadSig`. Its caveats go through `Limits.apply` like any link's, so it can only add limits. A link with `Sub` is judged only this way: one signed by the holder instead is `ErrBadSig`.
3. **The endorsing passkey stands for it.** It is appended to `Verified.Narrowers`, so a passkey cut off since endorsing turns the kernel's narrowings into `cut-off` refusals (`kernel.Live`), fail-closed; the owner re-endorses with a live passkey. `ByOwner` stays false: a sub-key link is not the owner's approval, so it earns no KEY-9 one-use exemption and no `ByOwner` reading in the clerks.
4. **Helpers.** `Endorse(passkey, sub) SubKey`; `SubNarrow(k, sub, e, cav...)` narrows `k` for its own holder (refuses a bare root, as `Narrow`).

**Acceptance tests:**
- `broker/kernel/key/zz_subkey_test.go::TestASubKeyLinkNarrows`: an endorsed sub-key's narrowing verifies, the holder can still use and derive from it, its verbs caveat binds, and `Narrowers` names the endorser while `ByOwner` is false. Catches a sub-key path that refuses good links or forgets the endorser.
- `…::TestASubKeyLinkIsRefused`: one case per rule in design 2 (short key, changed holder, unendorsed or stranger-endorsed key, link signed by another key, holder-signed link carrying `Sub`, a loosening caveat, `Sub` swapped after signing). Catches each dropped check.
- `…::TestALinkWithoutSubKeepsItsID`: a link's ID and message without `Sub` equal the pre-change bytes (a fixed vector). Catches a wire change that reissues every key.
- `broker/test/keydiff`: the sweep generates sub-key links (endorsed, unendorsed, first-link, holder-changed, holder-signed) and keycheck agrees on validity and `Narrowers`; the KD-e reach list gains `subkey-link`; `reach_test.go` gains one library mutant per rule in design 2 and 3, each killed. keycheck's own tests cover each rule.
- FRM-key: `KeyVerdict.tla` gains signer `subkey`, an endorsed sub-key's narrowing for the holder (valid like a holder's link, never `ByOwner`); TLC holds every invariant and the regenerated vectors replay through `formal_test.go`, which builds `subkey` links with `SubNarrow`.

**Scope:** `broker/kernel/key/key.go`, `broker/kernel/key/zz_subkey_test.go`, `broker/kernel/key/formal_test.go`, `broker/kernel/key/testdata/formal/key.json`, `broker/kernel/formal/KeyVerdict.tla`, `broker/kernel/formal/ASSUMPTIONS.md`, `assurance/keycheck/src/{lib,wire}.rs`, `assurance/keycheck/ASSUMPTIONS.md`, `broker/test/keydiff/{diff,reach}_test.go`, `broker/kernel/ASSUMPTIONS.md` (one row), this brief.

**Guard files:** none.

**Offset (D-310):** about 40 trusted lines; main measures 58,742 against a ceiling of 59,120.

**Done:** CI green, each acceptance test passing, b and c filed as `work-item` rows.
