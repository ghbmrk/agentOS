# CI-mutgate-split: test_mutgate split by test, and the shards rebalanced on post-split figures

Board section: Harness and operating model. Work item #6691. Follows #6689; CI-par-3, CI-checks-under-45 (#6464).

**Problem:** the issue's change, `test_mutgate` in `tools/unit_tests.py` `SPLIT`, merged in b04fa62f (CI-split-mutgate, 2026-11-26) as a runtime-guard fix. `unit-tests (1)` still runs 472 s to 681 s on main (runs 45971689544, 46040157361, 46079253035, 46110718959, 46129735884, 46194617738) while `unit-tests (0)` runs about 440 s: `SECONDS` predates the split (test_image_keeper 1407 s unsplit, 442 s split), so `shard()` gives shard 1 test_mutgate, test_image, test_premerge and test_image_noexec, 1971 s of module time against 849 s, with two 4-worker split modules on one 4-core runner.

**Requirements:**
- CI-mutgate-split-1: `SECONDS` are the median module wall times of the six main runs above (split modules at their split wall time), so `shard()` gives the two shards loads within a tenth of each other.
- CI-mutgate-split-2: test_mutgate and test_image, the split modules whose slowest parts set the run's length, run on different shards.
- The CI-par-3 evidence for test_mutgate: the six runs each ran all 296 or 297 tests across 4 workers with no strace fault (STRACE_FAULT) and a green checks job, whose clash audit reads every shard's traces.

**Scope:** `tools/unit_tests.py` (`SECONDS` and its comment), `tests/test_zz_unit_tests_seconds.py`, `tools/ASSUMPTIONS.md` (CI-mutgate-split row), this brief.

**Acceptance tests:** `tests/test_zz_unit_tests_seconds.py`: `Balance.test_the_shards_weigh_within_a_tenth_of_each_other` (CI-mutgate-split-1; catches figures that leave one shard heavy), `Balance.test_mutgate_and_image_run_on_different_shards` (CI-mutgate-split-2; fails on the pre-split figures), `Balance.test_every_split_module_is_weighed`.

**Acceptance:** the PR's CI is green, and its two unit-tests jobs' "Unit tests" steps are both report a wall time under main's shard-1 median, 525 s (one run is noisy evidence: shard 1 ranged 472 s to 681 s). The issue's 400 s target is not reachable by sharding: test_image's `DiffOracleTest.test_oracles_fail_when_their_subject_is_broken` alone runs 354 s to 555 s on these runs; that floor is a release item.

**Tier / gate:** tier from `tools/risk_tier.py`; L3 and the tier's reviews.
