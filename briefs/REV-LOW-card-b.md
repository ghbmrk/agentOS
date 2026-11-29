# REV-LOW-card-b: enrollment resume and post-commit setup handoff

Board row: #6856 (tier A, lane:primary, class:release; split from #4402, findings 1 and 4 of the 23-Low review). Serves REC-4, HW-1. Usage estimate: 120k tokens.

## Requirements
- **c1 resume only the card's own store** (finding 1): a rerun that finds a staged store with locked pins commits it only when this run's passphrase opens the staged store's passphrase slot (the same card's retry). A staged store made from another card is freed (pins, counter, file) and enrollment starts again with this run's factors, page authority and code seed, so the published store always opens with the card the keeper last answered `ok` for. The rerun logs which of the two it did.
- **c4 no card loop after a commit** (finding 4): once a confirm latched on `kept`, the latch records it, and the card step's rerun (`Again`, from finish's card pending) draws no new card and resets no vault: it answers the fixed hold line `ErrKeptHold`. A restart keeps that hold. `ErrKept`'s line no longer claims a restart, which the rerun path never had.

## Design
- c1 (`broker/cmd/agentos-enroll/main.go`, `enroll`'s `stagedID != nil` branch): with locked pins, `sameCard` opens the staged store with this run's passphrase file (`seal.Unlock`). Opens: `commitAndDrop` as before. `seal.ErrWrongFactor` or `seal.ErrNoSlot`: log a fixed line, then the existing free-and-remove path, which `OtherPins` already allows for the staged ID. Any other error stops with nothing changed.
- Why not the finding's suggested fix (commit the older store and report it to the caller): the caller is a path-started unit with no channel to the page, the page latched and gave the vault the newer card, and the newer card printed the newer page authority's fingerprint. Committing the older store would need a new keeper-to-page signal and still leave the vault on another card. The older store was never published, so freeing it loses nothing; this also makes OWN-card-flow decision 8's premise (the store is the card of the last `ok`) hold.
- c4 (`broker/firstboot/card.go`): `cardState.Kept`; the `kept` latch saves it; `Again` on a kept step returns `ErrKeptHold` before touching the generation, the vault or the display; `NewCardStep` loads it. `ErrKept`'s text says "confirmed earlier". `broker/localui/firstboot.go` `CardBox`'s doc states the kept route.
- The page shows a finish failure as setup's generic retry line; making it show `ErrKeptHold` needs `broker/localui/setup.go`, held by #6863 and #6595: a release item.

## Scope (files)
- In scope: `broker/cmd/agentos-enroll/{main.go,ASSUMPTIONS.md}`, `broker/firstboot/{card.go,ASSUMPTIONS.md}`, `broker/localui/firstboot.go`, new tests `broker/cmd/agentos-enroll/zz_resume_card_test.go`, `broker/firstboot/zz_kept_hold_test.go`, `broker/localui/zz_cardbox_kept_test.go`, this brief.
- Out of scope: `broker/cmd/agentos-enroll/MUTANTS-EQUIVALENT` (#6820), `broker/firstboot/MUTANTS-EQUIVALENT` (#6598), `broker/localui/{setup.go,setuphooks.go,ASSUMPTIONS.md}` (open PRs), take.go (its `kept` answer is unchanged).

## Acceptance tests
- `TestResumeCommitsOnlyTheSameCardsStore` (c1): for each step cut (`cleaned` through `pins`), a rerun with the same factors ends enrolled; a cut at `pins` and a rerun with another card's factors (after a reboot) ends with a store that opens with the new card and not the old, and only its pins and counter on the TPM.
- `TestResumeWithAnotherCardStoresItsAuthority` (c1): the replacement run's staged page authority is the one stored.
- `TestKeptLatchHoldsTheRerun` (c4): a kept confirm latches with `Kept`; `Again` returns `ErrKeptHold` without calling reset or showing a card; a restart (`NewCardStep` on the same latch) still refuses `Again`, and `ResetUnlatched` resets nothing.
- `TestCardBoxKeptRetryNeverResetsTheVault` (c4): through `CardBox` with a keeper that answers `kept`, a confirm, a restart and two reruns never call the vault's reset or provision, and never void the codes.
