# CI-image-oracle-floor: split DiffOracleTest so no one test sets the unit-tests floor

Board section: Harness and operating model. Work item #6807. Release finding from CI-mutgate-split (#6691).

**Problem:** `tests/test_image.py` `DiffOracleTest.test_oracles_fail_when_their_subject_is_broken` took 354-555 s on CI as one test (the `test_image: slowest part` line on main runs 45971689544 to 46194617738), so `unit_tests.py --split` could not bring the shard holding test_image under #6691's 400 s target. It ran the whole `TmpfilesDiffTest` class under each of two fakes; two of that class's tests run `test_passed_lines_change_nothing_guarded` again inside `not_run_misses`, so each fake ran the guarded test three times, where both oracles it checks sit in that one test. `test_allowlist_coverage_fails_on_a_harmful_group`, next slowest, ran two whole passes in one test.

**Requirements (local ID CI-image-oracle-floor):**
1. Each oracle is its own test: the WRITES oracle (a tool that writes nothing fails `test_passed_lines_change_nothing_guarded` with "the oracle is vacuous"), the passed-line oracle (a tool that writes /proc/sys for every line fails it with "unexpectedly found"), and MustRun failing a skip.
2. Each oracle test runs only `TmpfilesDiffTest.test_passed_lines_change_nothing_guarded`, not the whole class.
3. The allowlist-coverage check is two tests, the pass without the harmful group and the failure on it, each unchanged in what it asserts.

**Scope:** `tests/test_image.py` (DiffOracleTest only), this brief.

**Acceptance tests:** `tests/test_image.py`: `DiffOracleTest.test_writes_oracle_fails_when_tmpfiles_writes_nothing`, `test_passed_line_oracle_fails_when_every_line_writes_proc_sys`, `test_must_run_oracle_fails_on_a_skip` (requirements 1, 2), `test_allowlist_coverage_passes_without_the_harmful_group`, `test_allowlist_coverage_fails_on_a_harmful_group` (requirement 3). Each catches its subject's assertion dropped: with the vacuous-oracle loop or the passed-line `assertNotIn` removed, the matching test fails.

**Tier / gate:** tier C, no gate files.
