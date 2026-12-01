# PREMERGE-records-hold-scope: a records-tool PR holds only on main changes its own check reads differently

Work item: #7013 (defect on #6716/#6718; livelock on #6823, which main outran three times during its 4-5 hour CI). Serves PREMERGE-records-merge's invariant that a merge never breaks main's `mutgate.py records`.

**Requirement IDs:** none in SPEC.md (PLAN.md tooling). The brief's own items:
- **PREMERGE-records-hold-scope-a.** A PR changing the records check (RECORDS_TOOLS, or a tools/ module its own mutgate.py loads), whose changed check files are all gate files, and since whose merge base main changed a record or record-package code but none of the check, is read on the `git merge-tree` merge with head's copy of the check files over the gate checkout's, even when the merge leaves broker/ as base has it; only a problem base's check prints on base is subtracted. It reads `same` when that check prints nothing.
- **PREMERGE-records-hold-scope-b.** The #6716 hold stays: main adding a record the PR's check rejects holds as `needs-records`; main changing the check itself, or a PR changing a check file outside the gate files (the lister, a newly loaded module), or one whose mutgate.py does not parse, still holds as `needs-main-merge`.

**Acceptance tests:** `tests/test_premerge_records_merge.py::HoldScope` (`test_main_editing_record_package_code_neither_check_flags_reads_same` fails on main with `needs-main-merge`; `test_main_adding_a_record_the_prs_check_rejects_still_holds`; `test_main_changing_the_check_too_still_owes_a_main_merge`; `test_a_module_only_the_prs_check_loads_is_part_of_the_check`; `test_the_prs_check_files_are_put_over_this_checkouts`; `test_the_prs_own_check_runs_end_to_end`).

**Scope:** `tools/premerge.py`, `tests/test_premerge_records_merge.py` (where the records_merged tests live), `tools/ASSUMPTIONS.md` (PREMERGE-records-hold-scope-1), this brief.

**Tier and merge:** tier A gate-file PR: L3 plus a separate Security accept (D-137). Security owns the new trust step: the gate now runs the PR's own Security-accepted check files.

**Guard files:** none. **Dependencies:** #6716, #6718 (merged). **Usage estimate:** small, one session.
