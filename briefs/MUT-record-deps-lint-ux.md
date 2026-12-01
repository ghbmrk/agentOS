# MUT-record-deps-lint-ux: one problem line per entry naming every missing --dep, and receiver-variable method calls

Board row: #6566 (tier A, lane:primary, class:release). Source: UX 1 and 2 (#6561 comment 7092062770) and Potency 4 (#6561 comment 7092062564). Usage estimate: 80k tokens.

## Requirements
- **MUT-record-deps-lint-ux-1:** `waive`'s refusal of an entry that cites an undeclared name says nothing was written and to add the missing `--dep`s to this waive; each problem line carries the `mutgate:` prefix.
- **MUT-record-deps-lint-ux-2:** `undeclared_deps` gives one problem per entry, naming every cited name it lacks, and the one `mutgate.py waive FILE --accepted '<its accepted>' --dep …` command that, run as printed with FILE holding the entry's `Mutant-equivalent:` line, writes it again with every dep it needs (its present deps and the missing ones) and passes `records`.
- **MUT-record-deps-lint-ux-3:** a reason citing `v.m(` cites the method `T.m` when the package declares exactly one method named `m`, on `T`, and the entry's own declaration declares `v` as a `T`; the entries this newly flags on main are re-recorded with `waive --dep`, `--accepted` their original PR and their reason unchanged. The issue's rule without the declaration test flags 7 entries on main, 5 of them foreign methods (`f.Close()` on an `*os.File`, `ctx.Done()`, `tick.Stop()`, `ed25519.Sign`, a vault's `v.Close()`); recording those as deps would claim proofs rest on code they do not, so the rule requires `v`'s declared type (tools/ASSUMPTIONS.md MUT-record-deps-lint-ux-1).

## Scope (files)
- In scope: `tools/mutgate.py`, `tests/test_mutgate.py`, `tools/ASSUMPTIONS.md`, every `broker/**/MUTANTS-EQUIVALENT`, this brief.
- Out of scope: any `.go` file; the gate workflow.

## Acceptance tests
**Acceptance tests:** `tests/test_mutgate.py::RecordDepsLintUx::test_one_line_per_entry_names_every_missing_dep_and_runs_as_printed`, `::test_waive_refusal_says_nothing_was_written_one_prefix_per_line`, `::test_a_receiver_variable_method_call_cites_the_one_method_of_that_name`, `Record::test_every_record_in_the_repository_resolves`.

**Done:** CI green; the tests pass, and the first three fail on the base's `mutgate.py`.
