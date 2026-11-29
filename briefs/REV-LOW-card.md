# REV-LOW-card: Owner Card races in rotation, setup naming and photo unlock (findings 5, 14, 15)

Work item #4402. Written 2026-11-29 against main 8c07651e. Findings 1 and 4 (enrollment resume, post-commit setup handoff) moved to #6856 (REV-LOW-card-b, tier A) at claim, so each package fits one session. Source: Mark's 23-Low review, cmsg_01R91wiieBzMSvPKFsAJVvuKGzpVhVhSFNMJuM4ZAmLuTq; finding text in #4402's body.

**Scope:** `broker/localui/rotwire.go`, `broker/cmd/agentos-egress/rotation.go`, `broker/localui/setup.go` (`name` only), `broker/localui/vault.go` (`shrinkJS` only), new tests `broker/localui/zz_revlowcard_test.go` and `broker/cmd/agentos-egress/zz_revlowcard_test.go`, one row each in `broker/localui/ASSUMPTIONS.md` and `broker/cmd/agentos-egress/ASSUMPTIONS.md`, this brief. Not `broker/localui/pages.go` (open in #6595, #6598, #6620, #6699; the photo form is unchanged). Tier A; `premerge.py --needs-mark` decides the Security accept.
**Requirement IDs:** REC-4 (5), CH-21 (14), STO-2 (15).
**Dependencies:** none. D-320: no hot-list file. Open PRs touching scope files: #6595 (`setup.go` `aiPrivate`, another function); localui MUT-kill PRs add test files only.

## 5. A refused rotation cancels the pending card

`Rotation.Start` discards the waiting display (and cancels its vault rotation) before the vault checks the new request's proof; `custody.beginRotation` drops the pending rotation before `BeginRotate` authorizes. So session B, signed in but without a valid code, recovery key or passphrase, cancels session A's unconfirmed card.
**Do:** in the vault process, drop the earlier rotation only once the new one is authorized and `BeginRotate` returned a pending rotation; every refusal (code, recovery key, passphrase, parts owed, ID buried) leaves it held. In the page, call `BeginRotation` before touching the waiting display; a definite refusal (status below 500) returns with A's display, starter and result untouched; an ambiguous answer cancels B's ID as now and also keeps A (if the vault did replace it, A's commit gets 410 and its display says start again, so nothing false is shown); only a begun rotation discards A, voids results and installs B. ID binding (S-R1) and starter binding (#1338) are unchanged.
**Acceptance tests:** `broker/cmd/agentos-egress/zz_revlowcard_test.go::TestRefusedBeginKeepsPending` (pending A; begins refused for a wrong code, a wrong or malformed recovery key, a wrong passphrase, a buried ID: A still commits), `::TestAuthorizedBeginReplacesPending` (an authorized begin drops A: A's commit answers gone). `broker/localui/zz_revlowcard_test.go::TestRefusedStartKeepsWaitingCard` (two sessions; B's start refused by the vault: A's display stays, still served to A only, A confirms; the vault saw no cancel of A's ID), `::TestAmbiguousStartKeepsWaitingCard` (B's begin answers 500: B's ID cancelled, A's display kept), `::TestAuthorizedStartReplacesWaitingCard` (B begun: A discarded and its ID cancelled, B served to B only), `::TestUnsignedStartKeepsWaitingCard` (a session not signed in, as an expired one: its post never reaches the vault, A's card stays).

## 14. A second setup tab's name edit is lost at finish

`maybeFinish` snapshots the names, then runs `Finish` without `u.mu`; a name saved meanwhile (from another tab of the paired phone) is stored but never committed. A name save after `Done` is the same.
**Do:** `name` refuses while `finishing` with the existing "Setup is finishing. Reload the page." sentence, and after `Done` with `errSetupDone`; nothing is saved. A finish that fails clears `finishing`, so a retried name saves and the next finish commits it.
**Acceptance tests (`broker/localui/zz_revlowcard_test.go`):** `::TestNameRefusedWhileFinishing` (a name posted while `Finish` blocks is refused visibly and not stored; the committed names are the snapshot's; after `Done`, `name` answers `errSetupDone`), `::TestNameAfterFailedFinishCommits` (finish fails, a new name saves, the retried finish commits it).

## 15. Photo reselection: an older conversion overwrites a newer photo

`shrinkJS` awaits decoding and re-encoding; a second `change` meanwhile starts its own run, and whichever finishes last sets `f.files` and re-enables Next, so an older photo can replace a newer one, or Next is enabled while the newest is still converting.
**Do:** a generation counter incremented on every `change`; a run replaces the file and re-enables Next only while its generation is the latest. A cleared selection (no file) re-enables Next and voids pending runs. Resizing, the 12 MP bound and the send-unchanged fallback stay. The script stays within `TestVaultShrinkScript`'s word list, and its CSP hash is still derived from the constant.
**Acceptance test:** `broker/localui/zz_revlowcard_test.go::TestShrinkScriptGenerations` runs `shrinkJS` in Node over a stub DOM (as `broker/enforcer/page/pagejs_test.go` does; a missing `node` fails in CI): large photo 1 then large photo 2, completing in both orders: the file is photo 2's conversion and Next stays disabled until photo 2's run ends; reselect then clear: Next enabled, no file replaced; a decode error, and a photo under the bound: file unchanged, Next enabled.

## Assumptions (rows REV-LOW-card-1 and -2)

- The vault process's `rot.mu` serializes begin, commit and cancel, so the earlier rotation cannot change between authorization and replacement.
- `BeginRotate` changes nothing on the drive: a refused or abandoned begin needs no undo.

**Size:** M. **Model:** Opus 5.5 (tier A).
