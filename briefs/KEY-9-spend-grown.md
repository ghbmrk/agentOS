# KEY-9-spend-grown: AdmitSpend and Extend refuse a metered call under a grown key

Board section: Owner channel and approvals (SPEC §10). Work item #6786 (release item of #6780: L3 R1, comment 7237690363; Security 4, comment 7237849870).

**Problem:** after a declaration grows a key's reach, `Admit`, `Next` and the send check refuse its steps (`grown`), but `AdmitSpend` and `Extend` check spend only, so a plan keeps reserving metered spend under the grown key before its narrowing is logged, or under a narrowing that drops every verb.

**Requirements:** KEY-9, LOG-7 (ASSUMPTIONS `KEY-9-reach-b2b-1`).
1. Every key a metered call or an extension is checked under (the cited key, the funding extension, an extension offered to `Extend`) is refused `grown` while its root or first link waits for its narrowing.
2. Under a logged narrowing, spend is refused when the narrowing drops the verb of a step the plan has yet to take, so a narrowing that keeps no verb stops all spend.

**Scope:** `broker/kernel/kernel.go`, a new test file `broker/kernel/zzz_spend_grown_test.go`, `broker/kernel/ASSUMPTIONS.md`, this brief.

**Acceptance tests:** `broker/kernel`: `TestSpendUnderAGrownCitedKeyIsRefused` (1 and 2 on the cited key; catches spend checked against caps only), `TestSpendFollowsTheStepsStillToTake` (2; catches a check of the current step alone, or one refusing kept verbs), `TestEveryKeyASpendIsCheckedUnderIsCheckedForGrowth` (1 and 2 for a funding extension, an offered extension and a cited key under an extension; catches a check of one key only).

**Guard files:** none.

**Dependencies:** #5673 / #6780 (merged).

**Tier / gate:** tier A (kernel serial slot): L3, Security, UX and Potency at one head.

**Usage estimate:** one session, under 120k.
