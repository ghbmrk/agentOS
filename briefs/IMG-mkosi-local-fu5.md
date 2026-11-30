# IMG-mkosi-local-fu5: local build refusal wording, post-checkout check and fsck claim

Work item: #6568, the release findings of #6440 (IMG-mkosi-local-fu3): UX item 2 (comment 7091872485), Potency items 1 and 2 (comment 7091872742), and the UX delta's exit-line item (comment 7092639913, posted on #6568 as comment 7092642069). Tier A.

**Scope:** `image/local-build.sh`, `tests/test_image.py`, `image/README.md`, `image/ASSUMPTIONS.md`, this brief. **Guard files:** none. **Depends on:** #6440 (merged).

## Decisions

1. **A refused half says it marked the host too.** Each half writes its own mark before it reads the other's (concurrent runs need it), so a refused run leaves its mark. The refusal adds "this host is now marked as staged too" (or "built too") and points at README, which says when that mark can be removed: only the refused half's mark, and only when no run of that half ever passed its checks on that host. Security may drop the README line; the clause stays either way.
2. **The post-checkout check goes.** `write-tree` equals the tree just read, `diff-files` compares after clean conversion, and W/src is a fresh root-only directory, so the check cannot fire short of a git bug. The claim becomes "checked out from verified objects" (README, the script's comment, ASSUMPTIONS IMG-mkosi-local-fu3-1). A byte-exact check is not the fix: CI's checkout applies the tree's own attributes the same way, so a byte check would refuse a copy CI builds alike.
3. **`--fsck-objects` stays, worded for what it adds.** `index-pack` derives each id from the object's bytes with or without the flag; the flag adds fsck's format rules for trees and commits. ASSUMPTIONS says so and that no test pins the flag.
4. **The pre-mkosi exit line names no file it may not hold.** It says W "holds what the build copied", true on every exit before mkosi (index-pack, read-tree, or an `install` of a TAR that is not a file).

**Acceptance tests:**
- Decision 1: `tests/test_image.py::ImageTest::test_the_local_wrapper_keeps_the_halves_on_separate_hosts` asserts each refusal names its own mark as written too; fails if the clause is dropped or names the wrong mark.
- Decision 2: the same file's `test_the_local_wrapper_copies_the_commit_not_what_the_caller_s_git_makes_of_it` keeps asserting W/src's bytes equal the commit's; a new assertion in `test_the_local_wrapper_runs_image_yml_steps_line_for_line`-adjacent text test holds README and the script free of "exactly the commit's tree".
- Decision 4: `test_the_local_wrapper_keeps_the_halves_on_separate_hosts` runs a build whose TAR is a directory named `stage-COMMIT.tar`; it stops at `install`, before any tar is in W, and the exit line says "holds what the build copied".
