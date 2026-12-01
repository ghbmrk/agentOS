"""PREMERGE-records-merge (#6716): premerge reads the MUTANTS-EQUIVALENT records on the merge it releases.

No requirement IDs: PLAN.md tooling, not SPEC.md behaviour. All data is synthetic. The replays of main's two breaks
(#6713, #6715) are commands in #6717's body, not tests: a test reading this checkout's git store must run on ci.yml's
records-only step (tests/records_audit.py), which builds no Go.
"""
import contextlib
import io
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import premerge  # noqa: E402

PROBLEM = "mutgate: broker/p/MUTANTS-EQUIVALENT: the entry for a.go F 'return 1' cites G, declared outside its own declaration"


def git(cwd, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                          cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class RecordsMerged(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.r = pathlib.Path(d.name)
        git(self.r, "init", "-q", "-b", "main")
        self.write("broker/p/a.go", "package p\n\nfunc F() int {\n\treturn 1\n}\n")
        self.write("broker/p/MUTANTS-EQUIVALENT", "# proofs\n")
        self.write("broker/q/b.go", "package q\n")
        self.write("tools/mutgate.py", "# gate\n")
        self.write("notes.md", "n\n")
        self.write(premerge.RECORDS_PROOF[0], f"class Records:\n{premerge.RECORDS_PROOF[1]}\n        run('records')\n")
        self.commit("base")
        git(self.r, "checkout", "-q", "-b", "pr")

    def write(self, name, text):
        (self.r / name).parent.mkdir(parents=True, exist_ok=True)
        (self.r / name).write_text(text)

    def commit(self, msg):
        git(self.r, "add", "-A"), git(self.r, "commit", "-qm", msg)
        return git(self.r, "rev-parse", "HEAD")

    def on_main(self, name, text):
        git(self.r, "checkout", "-q", "main")
        self.write(name, text)
        self.commit("main moves")
        git(self.r, "checkout", "-q", "pr")

    def merged(self, answers):
        """records_merged of pr into main, with `_records` answering answers[side] ('merge', 'own' when the merge is
        read with the PR's tools, or 'base')."""
        base = git(self.r, "rev-parse", "main")
        calls = []
        def fake(cwd, treeish, tmp, tools=None):
            side = "base" if treeish == "main" else "own" if tools else "merge"
            calls.append(side)
            return set(answers.get(side, ()))
        with mock.patch.object(premerge, "_records", fake):
            got = premerge.records_merged(self.r, "pr", "main")
        self.assertEqual(git(self.r, "rev-parse", "main"), base)
        return got, calls

    def test_a_pr_outside_broker_reads_nothing(self):
        self.write("notes.md", "m\n")
        self.commit("docs")
        self.assertEqual(self.merged({"merge": {PROBLEM}}), ((None, []), []))

    def test_a_problem_the_merge_adds_holds_and_one_base_has_is_mains(self):
        self.write("broker/p/a.go", "package p\n\nfunc F() int {\n\treturn 2\n}\n")
        self.commit("code")
        self.assertEqual(self.merged({"merge": {PROBLEM}}),
                         (("needs-records broker/p/MUTANTS-EQUIVALENT", [PROBLEM]), ["merge", "base"]))
        # main's own red holds nothing; a second, new problem still holds
        self.assertEqual(self.merged({"merge": {PROBLEM}, "base": {PROBLEM}}), ((None, []), ["merge", "base"]))
        other = PROBLEM.replace("broker/p/", "broker/q/")
        self.assertEqual(self.merged({"merge": {PROBLEM, other}, "base": {PROBLEM}})[0],
                         ("needs-records broker/q/MUTANTS-EQUIVALENT", [other]))
        self.assertEqual(self.merged({}), ((None, []), ["merge"]))

    def test_a_check_that_could_not_run_holds_whatever_base_says(self):
        # The lister failing to build on both sides must not cancel out to a pass.
        self.write("broker/p/a.go", "package p\n")
        self.commit("code")
        for why in ("mutgate: cannot build tools/mutgate_stmts.go", "mutgate records exited 1", "mutgate records ran past 90s"):
            with self.subTest(why):
                self.assertEqual(self.merged({"merge": {why}, "base": {why}}),
                                 (("needs-records error", [why]), ["merge"]))

    def test_a_merge_tree_error_is_no_conflict(self):
        # In CI's unit tests the object store was not writable: merge-tree failed (not 1) and the read was skipped.
        self.write("broker/p/a.go", "package p // err\n")
        self.commit("code")
        real = subprocess.run
        def run(argv, *a, **kw):
            if argv[:2] == ["git", "merge-tree"]:
                return subprocess.CompletedProcess(argv, 128, b"", b"fatal: unable to write object\n")
            return real(argv, *a, **kw)
        with mock.patch.object(premerge, "_records", lambda *a, **k: set()), mock.patch.object(premerge.subprocess, "run", run), \
                self.assertRaises(subprocess.CalledProcessError):
            premerge.records_merged(self.r, "pr", "main")

    def test_a_conflicted_merge_reads_nothing(self):
        self.write("broker/p/a.go", "package p // pr\n")
        self.commit("pr side")
        self.on_main("broker/p/a.go", "package p // main\n")
        self.assertEqual(self.merged({"merge": {PROBLEM}}), ((None, []), []))

    def test_main_moving_is_read_on_the_merge(self):
        # The incident shape: the PR's own base passes, main's later tree is what the merge carries.
        self.write("broker/p/MUTANTS-EQUIVALENT", "# proofs\n# one more\n")
        self.commit("record")
        self.on_main("broker/p/a.go", "package p\n\nfunc F() int {\n\treturn 3\n}\n")
        trees = []
        def fake(cwd, treeish, tmp, tools=None):
            trees.append(treeish)
            return {PROBLEM} if treeish != "main" else set()
        with mock.patch.object(premerge, "_records", fake):
            self.assertEqual(premerge.records_merged(self.r, "pr", "main")[0], "needs-records broker/p/MUTANTS-EQUIVALENT")
        merge = trees[0]
        self.assertEqual(git(self.r, "show", f"{merge}:broker/p/a.go"), "package p\n\nfunc F() int {\n\treturn 3\n}")
        self.assertEqual(git(self.r, "show", f"{merge}:broker/p/MUTANTS-EQUIVALENT"), "# proofs\n# one more")

    def test_a_pr_changing_the_check_holds_until_main_is_merged_in(self):
        # Only the lister is outside the gate files now: a gate-file check reads main's moves itself (#7013, below).
        for tool in [f for f in premerge.RECORDS_TOOLS if not premerge.MARK_PATHS.fullmatch(f)]:
            with self.subTest(tool):
                git(self.r, "checkout", "-q", "main")
                git(self.r, "branch", "-q", "-D", "pr")
                git(self.r, "checkout", "-q", "-b", "pr")
                self.write(tool, f"# stricter {tool}\n")
                self.commit("check")
                # main changed only what the check never reads: the merge is read as usual
                self.on_main("notes.md", f"main {tool}\n")
                self.on_main("broker/q/b.go", f"package q // no record here {tool}\n")
                self.assertEqual(self.merged({})[0][0], None)
                # main changed a record, or code under a directory holding one: the PR's check owes a CI run on it
                for name, text in (("broker/p/a.go", f"package p // {tool}\n"), ("broker/p/MUTANTS-EQUIVALENT", f"# {tool}\n")):
                    self.on_main(name, text)
                    self.assertEqual(self.merged({}), ((f"needs-main-merge {tool}", []), []))
                    git(self.r, "merge", "-q", "--no-edit", "main")
                    self.assertEqual(self.merged({})[0][0], None)

    def tool_pr(self, tool="tools/mutgate.py"):
        self.write(tool, "# stricter\n")
        self.write("broker/p/MUTANTS-EQUIVALENT", "# proofs only the new check accepts\n")
        self.commit("check and its records")

    def test_a_pr_changing_the_check_is_read_by_its_own_ci_once_main_is_merged_in(self):
        # #6718 item 1: base's older copy refuses the PR's re-proved records, which merging main in never clears.
        # Once main changed nothing the check reads since the merge base, the PR's own CI ran the PR's copy on the
        # same inputs the merge has, so the gate skips its read instead of holding as needs-records forever.
        self.tool_pr()
        self.on_main("broker/q/b.go", "package q // no record here\n")
        self.assertEqual(self.merged({"merge": {PROBLEM}}), ((None, []), []))

    def test_a_check_file_outside_the_gate_files_is_read_with_bases_copy(self):
        # #6724 L3: the lister is tier C with no Security accept, so a PR changing it (alone or with a gate file) and
        # adding records only the changed lister resolves must not read itself.
        outside = [f for f in premerge.RECORDS_TOOLS if not premerge.MARK_PATHS.fullmatch(f)]
        self.assertIn("tools/mutgate_stmts.go", outside)
        for files in ([f] for f in outside):
            with self.subTest(files):
                for f in files + ["tools/mutgate.py"]:
                    self.write(f, f"# changed {f}\n")
                self.write("broker/p/MUTANTS-EQUIVALENT", f"# proofs only the new lister accepts {files}\n")
                self.commit("lister and its records")
                self.assertEqual(self.merged({"merge": {PROBLEM}})[0],
                                 ("needs-records broker/p/MUTANTS-EQUIVALENT", [PROBLEM]))

    def test_main_changing_and_restoring_a_record_is_still_read_with_the_prs_check(self):
        # CI ran on a merge with main as it was at the push: a record main changed, then restored, owes a read, and
        # the gate makes it with the PR's own check (#7013); merging main in returns to the CI read (#6718).
        self.tool_pr()
        self.on_main("broker/p/a.go", "package p // changed\n")
        self.on_main("broker/p/a.go", "package p\n\nfunc F() int {\n\treturn 1\n}\n")
        self.assertEqual(self.merged({}), ((None, []), ["own"]))
        self.assertEqual(self.merged({"own": {PROBLEM}}),
                         (("needs-records broker/p/MUTANTS-EQUIVALENT", [PROBLEM]), ["own", "base"]))
        git(self.r, "merge", "-q", "--no-edit", "main")
        self.assertEqual(self.merged({"merge": {PROBLEM}}), ((None, []), []))

    def test_code_under_a_record_only_the_pr_adds_is_read_with_the_prs_check(self):
        self.write("broker/q/MUTANTS-EQUIVALENT", "# new\n")
        self.tool_pr()
        self.on_main("broker/q/b.go", "package q // changed under the PR's new record\n")
        self.assertEqual(self.merged({})[1], ["own"])
        self.on_main("broker/r/c.go", "package r // no record on either side\n")
        self.assertEqual(self.merged({}), ((None, []), ["own"]))

    def test_a_pr_changing_the_records_proof_is_read_with_bases_copy(self):
        # The route rests on ci.yml running the PR's copy in test_every_record_in_the_repository_resolves: a PR that
        # edits or drops that test is read as before, so a real new record problem still holds.
        self.tool_pr()
        self.assertEqual(self.merged({"merge": {PROBLEM}})[0], (None, []))
        for text in (f"class Records:\n{premerge.RECORDS_PROOF[1]}\n        return\n", "class Records:\n    pass\n",
                     f"class Records:\n    @unittest.skip('x')\n{premerge.RECORDS_PROOF[1]}\n        run('records')\n"):
            with self.subTest(text):
                self.write(premerge.RECORDS_PROOF[0], text)
                self.commit("proof edited")
                self.assertEqual(self.merged({"merge": {PROBLEM}})[0],
                                 ("needs-records broker/p/MUTANTS-EQUIVALENT", [PROBLEM]))

    def test_every_file_mutgate_loads_is_a_records_tool(self):
        # #6717 L3: risk_tier.py loads record_merge.py to read core.txt, so a PR changing it changes the check too.
        loaded = {f"tools/{m}.py" for m in premerge.gate_modules(roots=("mutgate",))}
        self.assertTrue({"tools/mutgate.py", "tools/risk_tier.py", "tools/record_merge.py"} <= loaded, loaded)
        built = {f"tools/{p.name}" for p in [__import__("mutgate").STMTS]}
        self.assertEqual(set(premerge.RECORDS_TOOLS), loaded | built | {"broker/core/core.txt"})
        # and the PR changing one holds while main changed a record
        self.write("tools/record_merge.py", "# changed\n")
        self.commit("tool")
        self.on_main("tools/record_merge.py", "# main's\n")
        self.assertEqual(self.merged({})[0], ("needs-main-merge tools/record_merge.py", []))

    def test_the_tree_is_read_with_this_checkouts_tools_and_no_token(self):
        # The child runs this checkout's mutgate.py on a copy whose tools/ and core.txt are this checkout's,
        # and the gate step's tokens stay out of its environment.
        self.write("tools/mutgate.py", "raise SystemExit('the PR copy ran')\n")
        self.write("broker/core/core.txt", "the PR's tier list\n")
        self.write("broker/p/a.go", "package p\n")
        self.commit("pr tools")
        seen, real = {}, subprocess.run
        def run(argv, cwd=None, env=None, **kw):
            if argv[0] == "git":
                return real(argv, cwd=cwd, **kw)
            dest = pathlib.Path(cwd)
            seen.update(argv=argv, env=env, tool=(dest / "tools/mutgate.py").read_bytes(),
                        core=(dest / "broker/core/core.txt").read_bytes(), go=(dest / "broker/p/a.go").read_text())
            return subprocess.CompletedProcess(argv, 1, "", PROBLEM + "\nnoise\n")
        with mock.patch.dict(os.environ, {"GH_TOKEN": "canary-gh", "STATUS_TOKEN": "canary-status"}), \
                mock.patch.object(premerge.subprocess, "run", run), tempfile.TemporaryDirectory() as tmp:
            got = premerge._records(self.r, "pr", tmp)
        self.assertEqual(got, {PROBLEM})
        self.assertEqual(seen["tool"], (ROOT / "tools/mutgate.py").read_bytes())
        self.assertEqual(seen["core"], (ROOT / "broker/core/core.txt").read_bytes())
        self.assertEqual(seen["go"], "package p\n")
        self.assertEqual(seen["argv"][1:3], ["-I", str(pathlib.Path(seen["argv"][2]))])
        self.assertTrue(seen["argv"][2].endswith("/tools/mutgate.py") and seen["argv"][3:] == ["records"])
        self.assertFalse({"GH_TOKEN", "STATUS_TOKEN"} & set(seen["env"]), seen["env"])
        self.assertFalse(any("canary" in v for v in seen["env"].values()))
        self.assertEqual((seen["env"]["GOWORK"], seen["env"]["GOTOOLCHAIN"], seen["env"]["GOFLAGS"]), ("off", "local", ""))

    def child(self, outcome):
        """_records on the PR tree with the mutgate child replaced by outcome (a CompletedProcess's (code, stderr) or an exception)."""
        if (self.r / "broker/p/a.go").read_text() != "package p // child\n":
            self.write("broker/p/a.go", "package p // child\n")
            self.commit("code")
        real = subprocess.run
        def run(argv, cwd=None, env=None, **kw):
            if argv[0] == "git":
                return real(argv, cwd=cwd, **kw)
            if isinstance(outcome, BaseException):
                raise outcome
            return subprocess.CompletedProcess(argv, outcome[0], "", outcome[1])
        with mock.patch.object(premerge.subprocess, "run", run), tempfile.TemporaryDirectory() as tmp:
            return premerge._records(self.r, "pr", tmp)

    def test_a_child_that_crashes_naming_no_problem_holds(self):
        # #6717 Security: a traceback prints no `mutgate: ` line, so the exit code is what holds it.
        crash = "Traceback (most recent call last):\n  File \"tools/mutgate.py\"\nKeyError: 'x'\n"
        self.assertEqual(self.child((1, crash)), {"mutgate records exited 1"})
        self.assertEqual(self.child((2, "")), {"mutgate records exited 2"})
        self.assertEqual(self.child((0, "noise\n")), set())
        self.assertEqual(self.child((1, PROBLEM + "\n" + crash)), {PROBLEM})

    def test_a_child_that_hangs_holds(self):
        # #6717 Security: a crafted tree that keeps the child past the cap must not read as no problem.
        got = self.child(subprocess.TimeoutExpired(["mutgate"], premerge.RECORDS_TIMEOUT))
        self.assertEqual(got, {f"mutgate records ran past {premerge.RECORDS_TIMEOUT}s"})
        self.assertFalse(premerge.NAMED.search(next(iter(got))))  # never subtracted against base

    def test_a_tree_without_broker_reads_no_problem(self):
        empty = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"  # git's empty tree: no broker/ to read, so no child runs
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(premerge._records(self.r, empty, tmp), set())

    def test_a_link_out_of_the_tree_is_refused(self):
        (self.r / "broker/p/MUTANTS-EQUIVALENT").unlink()
        (self.r / "broker/p/MUTANTS-EQUIVALENT").symlink_to("/etc/passwd")
        self.commit("link")
        why, problems = premerge.records_merged(self.r, "pr", "main")
        self.assertTrue(why.startswith("needs-records "), why)
        self.assertEqual(len(problems), 1)
        self.assertIn("the tree is refused", problems[0])

    def test_the_real_check_reads_a_bad_record(self):
        # End to end with this checkout's mutgate.py and Go: a record line that is no entry is named.
        self.write("broker/zzfake/a.go", "package zzfake\n")
        self.write("broker/zzfake/MUTANTS-EQUIVALENT", '{"file": "a.go"}\n')
        self.commit("bad record")
        why, problems = premerge.records_merged(self.r, "pr", "main")
        self.assertEqual(why, "needs-records broker/zzfake/MUTANTS-EQUIVALENT", problems)


class HoldScope(RecordsMerged):
    """PREMERGE-records-hold-scope (#7013): a PR changing the check holds only on main changes its own check reads
    differently. #6823 was merged with main three times and held each time, since main moved a record package within
    its 4-5 hour CI."""

    def test_main_editing_record_package_code_neither_check_flags_reads_same(self):
        # The acceptance test: a mutgate.py PR whose merge base predates a main commit editing a .go file in a record
        # package reads `same`, not needs-main-merge; the merge is read with the PR's copy and nothing else runs.
        self.tool_pr()
        self.on_main("broker/p/a.go", "package p\n\nfunc F() int {\n\treturn 5\n}\n")
        self.assertEqual(self.merged({}), ((None, []), ["own"]))

    def test_main_adding_a_record_the_prs_check_rejects_still_holds(self):
        # The #6716 case: main adds an entry base's check passes and the PR's rejects. The PR touches no broker/ file,
        # so the merge's broker/ is base's, and the read must still run, with the PR's check.
        self.write("tools/mutgate.py", "# stricter\n")
        self.commit("check only")
        self.on_main("broker/p/MUTANTS-EQUIVALENT", "# proofs\n# an entry only base's check accepts\n")
        self.assertEqual(self.merged({"own": {PROBLEM}}),
                         (("needs-records broker/p/MUTANTS-EQUIVALENT", [PROBLEM]), ["own", "base"]))
        # main's own red, which base's check prints on base, holds nothing; a new line beside it still holds
        self.assertEqual(self.merged({"own": {PROBLEM}, "base": {PROBLEM}}), ((None, []), ["own", "base"]))
        for why in ("mutgate records exited 1", "mutgate records ran past 90s"):
            self.assertEqual(self.merged({"own": {why}, "base": {why}}), ((f"needs-records error", [why]), ["own"]))

    def test_main_changing_the_check_too_still_owes_a_main_merge(self):
        # The merge's check is then neither side's, so the gate cannot read the merge with it.
        self.tool_pr()
        for tool in ("tools/risk_tier.py", "broker/core/core.txt", "tools/mutgate_stmts.go"):
            with self.subTest(tool):
                self.on_main(tool, f"# main's {tool}\n")
                self.on_main("broker/p/a.go", f"package p // {tool}\n")
                self.assertEqual(self.merged({}), (("needs-main-merge tools/mutgate.py", []), []))
                git(self.r, "merge", "-q", "--no-edit", "main")
                self.assertEqual(self.merged({"merge": {PROBLEM}}), ((None, []), []))
        with self.subTest("a module only the PR's check loads"):
            # main changes a file outside RECORDS_TOOLS that head's mutgate.py loads and the PR left alone: the
            # merge's check is again neither side's.
            self.on_main("tools/zzhelper.py", "# helper\n")
            git(self.r, "merge", "-q", "--no-edit", "main")
            self.write("tools/mutgate.py", "import zzhelper\n")
            self.commit("check loads a module")
            self.on_main("tools/zzhelper.py", "# main's helper\n")
            self.on_main("broker/p/a.go", "package p // helper\n")
            self.assertEqual(self.merged({}), (("needs-main-merge tools/mutgate.py", []), []))

    def test_a_module_only_the_prs_check_loads_is_part_of_the_check(self):
        # A file head's mutgate.py loads that base's does not is a check file: outside the gate files, it is not read
        # by the PR's copy; and a head whose check does not parse never runs.
        self.write("tools/zzhelper.py", "# helper\n")
        self.write("tools/mutgate.py", "import zzhelper\n")
        self.commit("check with a new module")
        self.on_main("broker/p/a.go", "package p // moved\n")
        self.assertEqual(self.merged({}), (("needs-main-merge tools/mutgate.py tools/zzhelper.py", []), []))
        self.assertEqual(premerge._loads(self.r, "pr"),
                         {"tools/mutgate.py", "tools/zzhelper.py", "tools/mutgate_stmts.go", premerge.CORE})
        self.write("tools/zzhelper.py", "# helper\n")
        self.write("tools/mutgate.py", "def (\n")
        self.commit("unparsable")
        self.assertIsNone(premerge._loads(self.r, "pr"))
        self.assertEqual(self.merged({})[0], ("needs-main-merge tools/mutgate.py", []))

    def test_the_prs_check_files_are_put_over_this_checkouts(self):
        # The child runs head's copy of each check file, this checkout's copy of every other tools/ file, and no
        # check file head lacks; tokens stay out of its environment as before.
        self.write("tools/mutgate.py", "# the PR's check\n")
        self.write("broker/core/core.txt", "the PR's tier list\n")
        self.commit("pr tools")
        seen, real = {}, subprocess.run
        def run(argv, cwd=None, env=None, **kw):
            if argv[0] == "git":
                return real(argv, cwd=cwd, **kw)
            dest = pathlib.Path(cwd)
            seen.update(tool=(dest / "tools/mutgate.py").read_text(), core=(dest / "broker/core/core.txt").read_text(),
                        rm=(dest / "tools/record_merge.py").exists(), other=(dest / "tools/premerge.py").read_bytes(),
                        env=env)
            return subprocess.CompletedProcess(argv, 0, "", "")
        with mock.patch.dict(os.environ, {"STATUS_TOKEN": "canary-status"}), \
                mock.patch.object(premerge.subprocess, "run", run), tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(premerge._records(self.r, "pr", tmp, ("pr", premerge.RECORDS_TOOLS)), set())
        self.assertEqual((seen["tool"], seen["core"], seen["rm"]), ("# the PR's check\n", "the PR's tier list\n", False))
        self.assertEqual(seen["other"], (ROOT / "tools/premerge.py").read_bytes())
        self.assertNotIn("STATUS_TOKEN", seen["env"])

    def test_the_prs_own_check_runs_end_to_end(self):
        # With a real child: head's mutgate.py rejects any record line saying `refused`; main adds one as a comment,
        # which base's real check reads as no entry. Then main edits code the PR's check accepts: same.
        self.write("tools/mutgate.py", "import pathlib, sys\n"
                   "bad = [p for p in pathlib.Path('broker').rglob('MUTANTS-EQUIVALENT') if 'refused' in p.read_text()]\n"
                   "for p in bad:\n    print(f'mutgate: {p}: refused by the PR', file=sys.stderr)\n"
                   "sys.exit(1 if bad else 0)\n")
        self.commit("stricter check")
        self.on_main("broker/p/a.go", "package p\n\nfunc F() int {\n\treturn 7\n}\n")
        self.assertEqual(premerge.records_merged(self.r, "pr", "main"), (None, []))
        self.on_main("broker/p/MUTANTS-EQUIVALENT", "# proofs\n# refused\n")
        self.assertEqual(premerge.records_merged(self.r, "pr", "main"),
                         ("needs-records broker/p/MUTANTS-EQUIVALENT",
                          ["mutgate: broker/p/MUTANTS-EQUIVALENT: refused by the PR"]))


class CheckGate(unittest.TestCase):
    def test_check_prints_the_hold_only_where_it_would_print_same(self):
        out = io.StringIO()
        with mock.patch.object(premerge, "verdict", return_value=("accept", "a" * 40)), \
                mock.patch.object(premerge, "_named", return_value=None), \
                mock.patch.object(premerge, "compare", return_value=[]), \
                mock.patch.object(premerge, "mark_range", return_value=["b.md"]), \
                mock.patch.object(premerge, "checks_held", return_value=[]), \
                mock.patch.object(premerge, "records_merged",
                                  return_value=("needs-records broker/p/MUTANTS-EQUIVALENT", [PROBLEM])) as rm, \
                tempfile.NamedTemporaryFile("w", suffix=".json") as f, contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            f.write("[]"), f.flush()
            code = premerge.main(["premerge.py", "--check", f.name, "7", "--runs", f.name, "--base", "main", "h"])
        self.assertEqual((code, out.getvalue()), (1, "needs-records broker/p/MUTANTS-EQUIVALENT\n"))
        self.assertIn(PROBLEM, err.getvalue())
        rm.assert_called_once_with(".", "h", "main")


class Workflow(unittest.TestCase):
    def test_the_records_proof_is_in_this_checkout(self):
        path, line = premerge.RECORDS_PROOF
        body = premerge._proof((ROOT / path).read_text())
        self.assertIn(line, body)
        self.assertIn('"records"', body)  # it runs `mutgate.py records` on the checkout CI tests


    def test_the_gate_job_installs_go_mods_toolchain(self):
        wf = (ROOT / ".github/workflows/premerge.yml").read_text()
        want = re.search(r"^toolchain go(\S+)$", (ROOT / "broker/go.mod").read_text(), re.M).group(1)
        self.assertEqual(re.findall(r'go-version: "([^"]+)"', wf), [want])
        gate = wf.split("\n  premerge-gate:\n", 1)[1].split("\n  merge:\n", 1)[0]
        self.assertLess(gate.index("actions/setup-go@"), gate.index("id: gate"))


if __name__ == "__main__":
    unittest.main()
