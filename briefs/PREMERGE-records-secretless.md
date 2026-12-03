# PREMERGE-records-secretless: the records read runs in a job with no secrets

Work item: #7015 (release items 1 and 2 of the Security review of #7014, comment 7302359197). Serves the invariant that a PR cannot weaken the merge gate on L3 alone (D-137): code the gate runs must not reach the gate's credentials.

**Requirement IDs:** none in SPEC.md (PLAN.md tooling). The brief's own items:
- **PREMERGE-records-secretless-a.** Both records reads (head's copy on the `git merge-tree` merge when `records_merged` picks it, base's copy on the merge and on base) run in premerge.yml's `records` job: no `environment:`, `permissions: {}`, no secret and no token. `premerge-gate` runs neither `mutgate.py` nor `_records`; it takes the reads as one JSON line, keyed by the tree read and the check copy read with, for the subtraction and verdict.
- **PREMERGE-records-secretless-b.** The gate fails closed: a records job that failed or was skipped, output that is missing or malformed, or a read of another tree or check copy, holds as `needs-records error`.
- **PREMERGE-records-secretless-c.** The PR's own check runs only once its Security accept is in: `records-plan` (read token, no environment, base code only) asks for the read only when `--check` reaches the records step.
- **PREMERGE-records-secretless-d.** `tools/ASSUMPTIONS.md` states the corrected bound (PREMERGE-records-hold-scope-1: everything the gate job held, the App key included) and the new one (PREMERGE-records-secretless-1).

**Acceptance tests:** `tests/test_premerge_records_merge.py::Workflow::test_the_records_job_holds_nothing_and_the_gate_runs_no_records_read`; `Secretless::test_a_missing_failed_or_malformed_records_output_holds`; `Secretless::test_the_gate_reads_what_the_records_job_read`; `Secretless::test_the_prs_own_read_is_keyed_by_its_check`; `Secretless::test_a_read_past_the_lines_the_gate_takes_holds`; `Secretless::test_the_records_line_stays_under_the_environment_limit`; `Secretless::test_a_records_line_past_the_byte_bound_prints_nothing_and_fails`; `Secretless::test_lines_equal_only_when_cut_do_not_subtract` (the #7017 L3 repros); `Secretless::test_the_records_base_is_the_plans_only_when_main_moved_on_from_it`; `CheckRecords` (the plan and gate forms of `--check`).

**Scope:** `.github/workflows/premerge.yml`, `tools/premerge.py`, `tests/test_premerge_records_merge.py`, `tests/test_workflows.py` (premerge.yml's line pin and its gate-step harness), `tools/ASSUMPTIONS.md`, this brief.

**Tier and merge:** tier A gate-file PR: L3 plus a separate Security accept (D-137).

**Guard files:** none. **Dependencies:** #7014 (branched from its head, D-320). **Usage estimate:** medium, one session.
