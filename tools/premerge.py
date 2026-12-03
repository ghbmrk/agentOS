#!/usr/bin/env python3
"""Check that the diff about to merge equals the diff its L3 accept reviewed (OPERATING §7).

  tools/premerge.py [--base origin/main] <reviewed-sha> [head]
  tools/premerge.py --needs-mark [--base origin/main] [head]   (--needs-mark in any position)
  tools/premerge.py --check <comments.json> <pr-number> [--runs runs.json] [--records reads.json [--records-base sha]]
                    [--records-plan] [--base origin/main] [head]
  tools/premerge.py --records [--base origin/main] [head]
  tools/premerge.py --bot <head-ref> --run <run.json> --output <artifact.zip> [--base origin/main] [head]

Replays the reviewed commit onto the base content `head` carries (`git merge-tree` of the reviewed
commit with the merge-base of `base` and `head`) and compares that tree with `head`'s, file by file:
bytes, binary content and modes count, except that an ASSUMPTIONS.md differing only in its rows' first-cell ids (a renumbering after a main-merge) reads as same,
and so does a DECISIONS.md whose only replay conflicts are table rows both sides appended at one spot, resolved by
keeping both sides' rows verbatim, either side first (#3224, #3233), the PR's rows renumbered or not when no other PR file names an old ID (#4030),
and so does a `*_allow.txt` whose lines are main's plus the PR's line changes, in any order, a line both added kept once or twice (#3991, #6375),
and so does any allow file (tools/record_merge.py CLASSES) that is the driver's clean merge of both sides (#6375),
and so does a MUTANTS-EQUIVALENT whose entries are main's plus the PR's entry changes, each side's entries in its own order (#6314),
a PR entry dropped for main's other proof of its key counting as removed (#6472). A replay file that fails a cheap gate never reads
same as is: a duplicate row ID (doclint) in an ASSUMPTIONS.md or DECISIONS.md, a MUTANTS-EQUIVALENT key on two different lines (an entry or row both sides added word for word is one, #6358), or an ASSUMPTIONS.md row or entry that
`merge=union` brought back (in the merge base and main, not in the reviewed commit). A head that resolves each union
hunk without those rows, keeping its rows inside the hunk, reads same (#3400, #3401), unless `git merge-file`
aligns the file unlike the replay: then every head reads changed and is resolved by hand. Main merged into the branch therefore reads as same, even next
to a PR hunk, while any other change reads as changed: a later push, a moved hunk, a side branch merged
in, or a merge resolution that edits a PR line. Not a diff fingerprint: diff context lines carry
neighbouring base changes (#1580, #1592), and a -U0 diff reads a hunk moved elsewhere as same. Not
`git patch-id`: it ignores whitespace. Prints `same` and exits 0, or `changed <files>` and exits 1:
those files need a delta review. Git 2.38 or later, no network; fetch first.

`--needs-mark` lists the files of merge-base..head, plus those the merge changes on base (a criss-cross merge,
#2138), that make the PR a gate-file PR (it changes how Claude is permitted or reviewed): prints `mark <files>` and
exits 1, or `agent` and exits 0 (OPERATING §7). It takes at most one positional
(the head); a base goes after `--base`, so a second positional, or a base..head with no changed files, is a
usage error (exit 2). With `mark` it also prints to stderr, for each CLAUDE*.md, AGENTS.md, .mcp.json or .claude file under
broker/vendor/ or broker/third_party/, a `vendored-instructions <file>:` line and that file's content diff against
base, each line behind `| ` with control characters escaped, so its Security reader sees it in a large vendor diff (#6648);
the line names its size (`+A -R lines`, or `binary, <old> -> <new> bytes`) and the body is never cut (#6681).

`--check` is the gate form: it reads a PR's issue comments (a JSON list as the GitHub API returns it), takes
the newest L3 verdict comment from a repository owner, member or collaborator, and prints `same` (exit 0) only
when that verdict is `accept` and the diff it reviewed (its `Record:` line head) equals `head`'s. Otherwise it
prints `changed <files>`, `not-accepted`, `edited-verdict <kind>` or `no-verdict` and exits 1, so a push after the accept, a later
fix-list and a PR never reviewed all fail (PREMERGE-required, #1834). A gate-file PR (the `--needs-mark` list)
or tier-A PR also needs a separate Security accept (D-137, #3817): the newest trusted verdict comment marked `security` and not
`l3` or `combined` is `accept` and its reviewed diff equals `head`'s; otherwise it prints `needs-security <files>`
and exits 1, naming the gate and tier-A files. Before that, the lens screen the PR's tier needs (OPERATING §3-§4, PREMERGE-lens #2644; tier from
tools/risk_tier.py over the same file list, read from the checkout, which in the workflow is the base): on tier A
the newest trusted verdicts marked `ux` and `potency` (one comment may carry both), on tier B the newest marked
`combined`, each an `accept` whose reviewed diff equals `head`'s. A tier-A diff confined to assurance tooling owes
`potency` only (D-086). Otherwise it prints `needs-lens <lens,...>` and exits 1. A verdict comment edited after posting never accepts: while it is the newest of
its kind the check prints `edited-verdict <kind>` (l3, a lens or security; #3105), until a newer comment supersedes
it. Likewise a verdict comment whose `Record:` line does not parse (a package ID with spaces, a missing line;
#3611) prints `unparsed-record <kind>` until a newer comment supersedes it, and an accept with a good Record line whose
marker sits outside its record block prints `misplaced-marker <kind>` (#5541). An accept whose Record head names no commit here prints
`unresolved-record <kind>` the same way (#3856). Never edit a posted verdict, post a new comment instead. SPEC.md needs nothing extra (D-137 supersedes D-130's `Transcribes:` and `Mark-approved:` lines).
Last, every verdict being in, it holds the checks main's ruleset does not require (HELD, #5366), since GitHub merges
an armed PR past a cancelled one: `--runs` is the head's and merge base's Actions runs (`checks_held`), and each held
workflow's newest pull_request run on the head must pass, else it prints `needs-check <workflow>:<state> ...` and
exits 1. Without `--runs` it prints `needs-runs` and exits 1, so no caller reads `same` with the checks unread;
`tools/premerge_runs.sh` builds the runs file, for premerge.yml and for a local check alike (#5386).
Then it reads the MUTANTS-EQUIVALENT records on the merge of `head` into `base` (PREMERGE-records-merge, #6716), with this
checkout's `tools/mutgate.py records` (Go on PATH): a problem the merge has and `base` lacks prints `needs-records <records>`,
a check that could not run `needs-records error`, and a PR changing the check itself while main changed what it reads since
the merge base `needs-main-merge <files>`; each exits 1 (`records_merged`). When the check files such a PR changed are
all gate files and main left them alone, a record or record-package code main changed is instead read on the merge with
the PR's own copy (PREMERGE-records-hold-scope, #7013); once main changed none of it, such a PR that leaves the records
test as base has it is read by its own CI's records test (PREMERGE-records-merge-fu, #6718); any other, such as one
changing the lister tools/mutgate_stmts.go, is still read with base's copy, so merging main again does not clear its
`needs-records`.

The gate never runs a records read itself (PREMERGE-records-secretless, #7015): the job that holds the premerge App key
must not run code that a PR or a crafted tree can steer. premerge.yml's `records-plan` job runs `--check --records-plan`,
which stops before `--runs` and prints `records` (exit 0) when every verdict is in and the records read has a read to make,
else `none` (exit 1); the `records` job, which holds no token, secret or environment, then runs `--records`: the same
`records_merged` with real reads, printing each read's problem lines as one JSON object keyed by the tree read and the
check copy read with (`records_key`). The gate's `--check --records <file>` takes its reads from that object, on the
merge into `--records-base` (the plan's base) when that is an ancestor of `base`; a read the object lacks prints
`needs-records error`, so a records job that failed, was skipped or read another tree holds. Without `--records`, `--check`
reads locally, as a session's local check does.

`--bot` is the gate form for the generated-file bot PRs, which carry no verdict (PREMERGE-wire, #1860): it
prints `bot` (exit 0) only when `head-ref` is one of the BOT branches, base..head changes nothing but that
bot's output, and that output is the bot's (MAIN-PROT-3, #757): byte-equal to the one file in `output`, the
artifact zip of `run`, an Actions run (its API JSON) of that bot's own workflow file on a commit of `base`.
Git authors are free text and any pusher's branch workflow gets a GitHub Actions token, so the proof is the
run: a workflow on a commit of main is reviewed code, and only a run's own jobs upload its artifacts.
Otherwise it prints `not-bot <files>` (the diff) or `bot-unproven <why>` and exits 1. The caller checks that
the branch is this repository's, not a fork's, and fetches the run and artifact the head commit's `Bot-Run:`
trailer names.
"""
import ast
import collections
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib

# By path: the workflow runs `python3 -I`, which keeps tools/ off sys.path.
_rm = importlib.util.spec_from_file_location("record_merge", pathlib.Path(__file__).resolve().parent / "record_merge.py")
record_merge = importlib.util.module_from_spec(_rm)
_rm.loader.exec_module(record_merge)
_spec = importlib.util.spec_from_file_location("risk_tier", pathlib.Path(__file__).resolve().parent / "risk_tier.py")
risk_tier = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(risk_tier)

# Pinned so local config (renames, external drivers, colour) cannot change the file list.
DIFF = ["diff", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-only", "-z"]


# Gate files: a PR touching any of these also needs a separate Security accept (D-137, OPERATING §7).
# CLAUDE*.md, AGENTS.md, .mcp.json and .claude (a directory or a symlink, #2138) count at any depth;
# broker/core/core.txt sets risk tiers (risk_tier.py); tools/trace.py and tools/old_core.txt are the old-core ratchet (D-139); tools/trusted_base.py, tools/trusted_core.txt and tools/ceilings.txt are the trusted core's budget and the ceilings (KRN-2cap, #2935; D-310); tools/mutgate.py is the mutation gate, which the mutgate workflow decides with once it is on the base (#3955, #4106); the tests that pin the merge gates count too
# (PREMERGE-paths, #1835), as do this gate's own tests and the lens rules, so a PR cannot weaken them on L3 alone (#2438). Matched with fullmatch and DOTALL, so a path with a newline in it cannot slip past `$`-style matching.
# A module a gate tool imports decides with it, so the gate tools' tools/ imports, followed to the end, are gate
# files too, with their tests (#6418 Security): derived from the base's sources, never a hand list.
GATE_TOOLS = ("risk_tier", "premerge", "trace", "trusted_base", "mutgate", "claims")


def gate_modules(tools=pathlib.Path(__file__).resolve().parent, roots=GATE_TOOLS):
    """The tools/ modules `roots` import, directly or through each other: an `import` or `from` of a module in
    `tools`, or a string naming one of its files (premerge loads its imports by path), followed to the end."""
    out, todo = set(), list(roots)
    while todo:
        name = todo.pop()
        if name in out or not (tools / f"{name}.py").is_file():
            continue
        out.add(name)
        for n in ast.walk(ast.parse((tools / f"{name}.py").read_text())):
            if isinstance(n, ast.Import):
                todo += [a.name.split(".")[0] for a in n.names]
            elif isinstance(n, ast.ImportFrom) and n.level == 0 and n.module:
                todo.append(n.module.split(".")[0])
            elif isinstance(n, ast.Constant) and isinstance(n.value, str) and re.fullmatch(r"\w+\.py", n.value):
                todo.append(n.value[:-3])
    return out


_IMPORTED = "|".join(sorted(gate_modules() - set(GATE_TOOLS)))
_CFG = r"(?:.*/)?"
# The tree files premerge's replay reads (#6444): `git merge-tree`, run in a checkout of the base, takes each
# directory's .gitattributes (a `merge=` line decides whether a conflict replays clean, so which heads read `same`),
# and merge-ort finds a submodule through the root .gitmodules. The other names git reads in a tree shape no merge.
REPLAY_INPUTS = rf"{_CFG}\.gitattributes|\.gitmodules"
NOT_REPLAY_INPUTS = (".gitignore", ".mailmap")
MARK_PATHS = re.compile(rf"{_CFG}CLAUDE(?:\.local)?\.md|{_CFG}AGENTS\.md|{_CFG}\.mcp\.json|{_CFG}\.claude(?:/.*)?|"
                        r"docs/OPERATING\.md|docs/LANES\.md|\.github/.*|broker/core/core\.txt|"
                        rf"tools/({'|'.join(GATE_TOOLS)})\.py|tools/(old_core|trusted_core|ceilings)\.txt|tools/ci_s(?:cope|plit)[^/]*|"
                        r"tests/test_premerge[^/]*|reviews/[^/]+/README[^/]*|tools/pins\.py|tests/test_pins\.py|" + REPLAY_INPUTS
                        + (rf"|tools/({_IMPORTED})\.py|tests/test_({_IMPORTED})[^/]*" if _IMPORTED else ""),
                        re.DOTALL)


def mark_paths(files):
    return sorted(f for f in files if MARK_PATHS.fullmatch(f))


# Agent config a dependency carries (#6648): a large vendor diff hides it from its Security reader, and an agent working
# in that directory later loads it, so --needs-mark prints its content diff.
VENDORED_AGENT = re.compile(r"broker/(?:vendor|third_party)/(?:.*/)?(?:CLAUDE(?:\.local)?\.md|AGENTS\.md|\.mcp\.json|"
                            r"\.claude(?:/.*)?)", re.DOTALL)


def _shown(text):
    """`text` with control and format characters escaped, so it cannot redraw or hide a line (tabs kept)."""
    return "".join(c if c.isprintable() or c == "\t" else c.encode("unicode_escape").decode() for c in text)


def _vendored_size(cwd, base, tree, f):
    """`+A -R lines`, or `binary, <bytes> -> <bytes> bytes`: a reader sees a section's size before its body (#6681).

    Every body is still shown in full: a cap lets padding push an instruction past it, and one NUL makes git
    call a text file binary, so neither a size nor a binary verdict decides what is printed."""
    stat = _git(cwd, *DIFF[:-2], "--numstat", base, tree, "--", ":(literal)" + f).split(b"\t")
    if stat[:2] != [b"-", b"-"]:
        return f"+{stat[0].decode()} -{stat[1].decode()} lines"
    size = [_git(cwd, "cat-file", "-s", f"{rev}:{f}", ok=(0, 128)).strip().decode() or "0" for rev in (base, tree)]
    return f"binary, {size[0]} -> {size[1]} bytes"


def vendored_agent_diff(cwd, base, head, files):
    """The content diff, base..merge result, of each vendored agent-config file in `files`, quoted line by line."""
    hit = [f for f in files if VENDORED_AGENT.fullmatch(f)]
    if not hit:
        return []
    tree, out = _replayed(cwd, base, head), []
    for f in hit:
        diff = _git(cwd, *DIFF[:-2], "--text", base, tree, "--", ":(literal)" + f)
        text = diff.decode(errors="backslashreplace").rstrip("\n")
        out.append(f"vendored-instructions {_shown(f)}: " + (_vendored_size(cwd, base, tree, f) if text
                                                              else "no content change against base"))
        out += ["| " + _shown(x) for x in text.split("\n")] if text else []
    return out


def mark_range(cwd, base, head):
    """Files the PR changes (merge-base..head) plus the files its merge changes on base (base..merge result).

    The second list catches a criss-cross merge (two merge bases), where `git merge-base` can pick the one at
    which head's Mark-only file is unchanged although the merge reverts base's copy of it (#2138). A conflicted
    merge-tree keeps its markers, so a conflicted file reads as changed."""
    def names(a, b):
        return {f for f in _git(cwd, *DIFF, a, b).decode(errors="surrogateescape").split("\0") if f}
    onto = _git(cwd, "merge-base", base, head).decode().strip()
    return sorted(names(onto, head) | names(base, _replayed(cwd, base, head)))


TRUSTED = {"OWNER", "MEMBER", "COLLABORATOR"}
# A comment is a verdict only when its first line, stripped, starts with VERDICT, so a comment lacking it anywhere can never
# change --check's output; premerge.yml starts the gate for a comment only when its body, or the body it had before an
# edit, contains VERDICT in any case (CI-premerge-event-filter, #6398).
VERDICT = "Verdict:"
_L3 = re.compile(r"^<!-- record: (?:l3|combined) -->$", re.M)
# D-137: a gate-file or tier-A PR also needs a Security accept in a comment of its own, so one review cannot count twice.
_SECURITY = re.compile(r"^<!-- record: security -->$", re.M)
# A well-formed Record line for some PR: one for another PR is that PR's record, not an unparsed one.
_RECORD = re.compile(r"^Record: PR #\d+ · package \S+ · head [0-9a-f]{7,40}\s*$", re.M)
_MARKER = re.compile(r"^<!-- record: \S+ -->$", re.M)
# The lines a record block runs on under its Record line; a fenced block is quoted text (#4261).
_HEADER = re.compile(r"<!-- record: \S+ -->$|\s*$")
_FENCE = re.compile(r"(`{3,}|~{3,})[^`]*$")


def _record_block(body):
    """(text, placed, line): where a comment's Record line and markers are read from, whether that is its record block,
    and its first unfenced `Record:` line (None without one).

    The record block is the comment's first `Record:` line outside a code fence and the run of marker and blank lines
    under it. When it carries a marker, an accept's markers and Record lines anywhere else are quoted text: they
    neither hide the review's own record nor lend it one (#4261). Otherwise `placed` is false and the whole comment is
    returned."""
    lines, fence = [], None
    for line in body.split("\n"):  # one pass: a fence left open runs to the end, as Markdown renders it
        if fence is None and _FENCE.match(line):
            fence = _FENCE.match(line).group(1)
        elif fence is None:
            lines.append(line)
        elif line.rstrip(" \t") == fence:
            fence = None
    at = next((n for n, line in enumerate(lines) if line.startswith("Record:")), None)
    if at is None:
        return body, False, None
    end = at + 1
    while end < len(lines) and _HEADER.match(lines[end]):
        end += 1
    own = "\n".join(lines[at:end])
    return (own, True, lines[at]) if _MARKER.search(own) else (body, False, lines[at])


# A tier-A diff confined to assurance tooling gets no UX pass (OPERATING §4 step 2, D-086).
ASSURANCE = re.compile(r"(?:tools/|tests/test_)(?:depaudit|canary|risk_tier)[^/]*|assurance/.*", re.DOTALL)


def lenses_owed(files):
    """The lens verdicts the tier of `files` needs besides L3 (OPERATING §3-§4)."""
    tier, _ = risk_tier.tier_of_change(files)
    if tier == "A":
        return ["potency"] if all(ASSURANCE.fullmatch(f) for f in files) else ["ux", "potency"]
    return ["combined"] if tier == "B" else []


def verdict(comments, pr, security=False, lens=None):
    """(verdict, reviewed-sha) of the newest trusted L3 verdict comment for PR `pr`, or None.

    With `security`, of the newest trusted Security verdict comment that carries no L3 marker instead;
    with `lens`, of the newest trusted verdict comment carrying that lens's marker.
    An accept's markers and Record line count only in the comment's record block, and an accept whose marker is only
    outside it reads as `misplaced` when its first unfenced Record line is a well-formed one for this PR, else as
    `unparsed` (`_record_block`, #4261, #5541); any other verdict reads the whole comment, so it fails closed.
    A qualifying comment edited after posting (updated_at missing or different from created_at) reads as verdict
    `edited`, which is never an accept, until a later comment supersedes it: a verdict is the text that was reviewed.
    A qualifying comment with no well-formed Record line for any PR reads as `unparsed` the same way (#3611)."""
    found = None
    for c in sorted(comments, key=lambda c: c.get("created_at") or ""):
        body = c.get("body") or ""
        first = body.split("\n", 1)[0].strip()
        if c.get("author_association") not in TRUSTED or not first.startswith(VERDICT):
            continue
        own, placed, line = _record_block(body)
        # Only an accept is held to its record block (#4261); any other verdict reads the whole comment, as before, so a
        # quoted or misplaced marker or record can only make it count, which fails closed.
        accept = first.split(":", 1)[-1].strip().lower() == "accept"
        read = own if accept else body
        ours = re.compile(rf"^Record: PR #{int(pr)} · package \S+ · head ([0-9a-f]{{7,40}})\s*$", re.M)
        rec = ours.search(read)
        if lens:
            marked = re.search(rf"^<!-- record: {re.escape(lens)} -->$", read, re.M)
        else:
            marked = _SECURITY.search(read) if security else _L3.search(read)
            if security and placed and _L3.search(own):
                marked = None
        misplaced = accept and not placed
        if marked and (misplaced or not rec):
            if misplaced or not _RECORD.search(read):
                found = ("misplaced" if misplaced and ours.match(line or "") else "unparsed", None)
        elif marked:
            edited = c.get("updated_at") != c.get("created_at") or not c.get("created_at")
            found = ("edited" if edited else first.split(":", 1)[1].strip().lower(), rec.group(1))
    return found


def _git(cwd, *args, ok=(0,)):
    r = subprocess.run(["git", "-c", "core.quotePath=true", *args], cwd=cwd, capture_output=True)
    if r.returncode not in ok:
        raise subprocess.CalledProcessError(r.returncode, r.args, r.stdout, r.stderr)
    return r.stdout


def _replayed(cwd, reviewed, onto):
    """Tree of the reviewed commit merged with `onto`; conflicts keep their markers, so they read as changed.

    diff3 markers, pinned, so `_appends_kept` can see that a conflict's base section is empty."""
    out = _git(cwd, "-c", "merge.conflictStyle=diff3", "merge-tree", "--write-tree", "--no-messages", reviewed, onto,
               ok=(0, 1))
    return out.split(b"\n", 1)[0].decode()


# Bot branch -> (its one output file, git statuses allowed, the workflow that writes it). bot/records left with
# records.yml (cut 4, #2234; #2235).
BOT = {
    "bot/trace": ("TRACE.md", "AM", ".github/workflows/trace.yml"),
    "bot/metrics": ("METRICS.md", "AM", ".github/workflows/metrics.yml"),
    "bot/board": ("BOARD.md", "AM", ".github/workflows/board.yml"),
}
# A run on main's own triggers; `pull_request*` and `workflow_run` runs carry other code or other inputs.
BOT_EVENTS = {"schedule", "workflow_dispatch", "push"}


def bot_outside(cwd, ref, head="HEAD", base="origin/main"):
    """Paths of base..head outside bot branch `ref`'s output; None when `ref` is not a bot branch or the diff is empty."""
    if ref not in BOT:
        return None
    name, statuses, _ = BOT[ref]
    onto = _git(cwd, "merge-base", base, head).decode().strip()
    out = _git(cwd, *DIFF[:-2], "--name-status", "-z", onto, head).decode(errors="surrogateescape").split("\0")
    pairs = list(zip(out[0::2], out[1::2]))
    if not pairs:
        return None
    return [f for st, f in pairs if st not in statuses or f != name]


def bot_unproven(cwd, ref, run, output, head="HEAD", base="origin/main"):
    """Why `head`'s copy of bot `ref`'s file is not proven the bot's, or None when it is (MAIN-PROT-3, #757).

    Proven: `run` (Actions API JSON) is a first attempt of the bot's workflow file, on a main trigger, in its own repository,
    at a commit `base` contains, so the code that made the output is reviewed; and `output` (that run's artifact
    zip) holds exactly the one file, byte-equal to the head's. A run's artifacts come only from its own jobs."""
    name, _, workflow = BOT[ref]
    repo = (run.get("repository") or {}).get("full_name")
    # Attempt 1 only: a rerun of an old main run would upload a fresh artifact of that old output (#4504 Security).
    attempt = run.get("run_attempt")
    if run.get("path") != workflow or run.get("event") not in BOT_EVENTS or type(attempt) is not int or attempt != 1 or \
            not repo or (run.get("head_repository") or {}).get("full_name") != repo:
        return "run"
    sha = run.get("head_sha")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha) or \
            subprocess.run(["git", "merge-base", "--is-ancestor", sha, base], cwd=cwd, capture_output=True).returncode:
        return "run-not-on-main"
    want = _git(cwd, "--literal-pathspecs", "show", f"{head}:{name}")
    try:
        with zipfile.ZipFile(output) as z:
            infos = z.infolist()
            # Sizes first, so a large or bomb entry is never inflated.
            if [i.filename for i in infos] != [name] or infos[0].file_size != len(want) or z.read(infos[0]) != want:
                return "output"
    except (OSError, EOFError, zlib.error, zipfile.BadZipFile, RuntimeError, NotImplementedError, ValueError):
        return "output"
    return None


ROW_ID = re.compile(rb"^\| *[A-Za-z]+-?\d+[a-z]? *\|", re.M)


def _same_mode(cwd, tree, head, path):
    """True when `path` has the same mode and object type in `tree` and `head` (#3266: the row exemptions compare
    text, so they need this to keep a chmod or a symlink swap reading as changed)."""
    a, b = (_git(cwd, "--literal-pathspecs", "ls-tree", "--full-tree", t, "--", path).split(b" ", 2)[:2] for t in (tree, head))
    return a == b


def _renumbered_only(cwd, tree, head, path, reviewed, onto):
    """True when an ASSUMPTIONS.md differs between `tree` and `head` only in the first-cell row ids, and the
    replay resurrected no row (a renumbered stale row is still a stale row, #3400)."""
    if path.rsplit("/", 1)[-1] != "ASSUMPTIONS.md":
        return False
    a, b = (_git(cwd, "show", f"{t}:{path}", ok=(0, 128)) for t in (tree, head))
    return (bool(a) and bool(b) and ROW_ID.sub(b"| # |", a) == ROW_ID.sub(b"| # |", b)
            and _stale(cwd, a, path, reviewed, onto) == collections.Counter() and _same_mode(cwd, tree, head, path))


FIRST_CELL = re.compile(rb"^\|[ \t]*([^|\s][^|]*?)[ \t]*\|")


def _duplicate_id(text):
    """True when a table of `text` holds a first-cell row ID on two different lines: doclint's assumption_ids rule
    (tools/doclint.py). A row repeated word for word is one row (#6358)."""
    seen, in_table = {}, False
    for line in text.decode(errors="surrogateescape").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not line.startswith("|"):
            in_table = False
        elif cells[0] in ("ID", "#"):
            in_table = True
        elif in_table and not set(cells[0]) <= set("-: "):
            if seen.setdefault(cells[0], line) != line:
                return True
    return False


def _merge_file(cwd, path, reviewed, base, onto):
    """`git merge-file -p --diff3` of `path` in the reviewed commit, `base` and `onto`, without `merge=union`, and
    the random label its conflict markers carry."""
    texts = [_git(cwd, "show", f"{t}:{path}", ok=(0, 128)) for t in (reviewed, base, onto)]
    mark = secrets.token_hex(16)  # labels no file can carry, so its text never reads as a marker
    with tempfile.TemporaryDirectory() as d:
        names = [pathlib.Path(d, n) for n in ("pr", "base", "main")]
        for n, t in zip(names, texts):
            n.write_bytes(t)
        merged = subprocess.run(["git", "merge-file", "-p", "--diff3", *(f"-L{mark}{i}" for i in range(3)), *map(str, names)],
                                cwd=cwd, capture_output=True).stdout
    return merged, mark


def _stale(cwd, text, path, reviewed, onto):
    """The table rows of an ASSUMPTIONS.md replay `text` that `merge=union` (.gitattributes) brought back, counted
    in copies, per conflict of the merge without the union: of a row in its base section, the copies beyond the
    merge's own (main's plus the reviewed commit's, less the base's), so a copy one side edited or deleted and the
    other left alone (#3369, #1912, #3441, #3502). A copy both sides deleted outside a conflict is gone from the
    merge too (#3534). Where `git merge-file` aligns the file unlike the replay, the whole file counts as one
    conflict. Empty for any other file; None for a criss-cross merge, which reads as stale (#6316: its union can
    bring back a row unseen)."""
    if path.rsplit("/", 1)[-1] != "ASSUMPTIONS.md":
        return collections.Counter()
    bases = _git(cwd, "merge-base", "--all", reviewed, onto).decode().split()
    if len(bases) != 1:
        return None
    merged, mark = _merge_file(cwd, path, reviewed, bases[0], onto)
    hunks, union, hunk, side = [], [], None, 0
    for line in merged.splitlines(keepends=True):
        bare = line.rstrip(b"\r\n")
        if hunk is None and bare == f"<<<<<<< {mark}0".encode():
            hunk, side = ([], [], []), 0
        elif hunk is None:
            union.append(line)
        elif bare == f"||||||| {mark}1".encode() and side == 0:
            side = 1
        elif bare == b"=======" and side == 1:
            side = 2
        elif bare == f">>>>>>> {mark}2".encode() and side == 2:
            union.extend(hunk[0] + hunk[2])
            hunks.append(hunk)
            hunk = None
        else:
            hunk[side].append(line)
    if hunk is not None or b"".join(union) != text:  # the whole file, the replay's copies in place of the union's
        hunks = [[_git(cwd, "show", f"{t}:{path}", ok=(0, 128)) for t in (reviewed, bases[0], onto)] + [text]]
    else:
        hunks = [(b"".join(h[0]), b"".join(h[1]), b"".join(h[2]), b"".join(h[0] + h[2])) for h in hunks]
    out = collections.Counter()
    for pr, mb, kept, rows in hunks:
        pr, mb, kept, rows = (collections.Counter(t.splitlines()) for t in (pr, mb, kept, rows))
        out += collections.Counter({x: n - max(kept[x] + pr[x] - mb[x], 0) for x, n in rows.items()
                                    if FIRST_CELL.match(x) and x in mb})
    return out


def _broken(cwd, tree, path, reviewed, onto):
    """True when the replay's `path` fails a cheap gate, so a head that keeps it never reads same (#3400): a
    duplicate row ID in an ASSUMPTIONS.md or DECISIONS.md (doclint), a row `merge=union` brought back, or a
    MUTANTS-EQUIVALENT that is no merge of its two sides (`_records_kept`)."""
    if path.rsplit("/", 1)[-1] == RECORD:
        return _records_kept(cwd, tree, tree, path, reviewed, onto) is not True
    if path != "DECISIONS.md" and path.rsplit("/", 1)[-1] != "ASSUMPTIONS.md":
        return False
    text = _git(cwd, "show", f"{tree}:{path}", ok=(0, 128))
    return _duplicate_id(text) or _stale(cwd, text, path, reviewed, onto) != collections.Counter()


def _less(rows, drop):
    """`rows` less the first drop[x] copies of each row x, in order: a multiset difference."""
    drop, out = drop.copy(), []
    for x in rows:
        if drop[x] > 0:
            drop[x] -= 1
        else:
            out.append(x)
    return out


def _stale_dropped(cwd, tree, head, path, reviewed, onto):
    """True when an ASSUMPTIONS.md replay conflicts without `merge=union` (.gitattributes) only in hunks of table
    rows, and `head` is that merge with each hunk resolved as the PR's rows plus main's, less each row the merge base
    shares with one side only (main deleted it, or the PR dropped it: the stale rows the union kept, #3369, #1912),
    or as main's rows with each stale row replaced by the PR's row of its ID, the rest of the PR's rows after them
    (e842a58 on #3369). Every hunk the
    same way, no duplicate ID left. A row never leaves its hunk, so nothing moves to another table (#3401)."""
    if path.rsplit("/", 1)[-1] != "ASSUMPTIONS.md":
        return False
    bases = _git(cwd, "merge-base", "--all", reviewed, onto).decode().split()
    if len(bases) != 1:
        return False
    merged, mark = _merge_file(cwd, path, reviewed, bases[0], onto)
    key = lambda line: FIRST_CELL.match(line) and FIRST_CELL.match(line).group(1)
    out, hunk, side, conflicts = ([], [], []), None, 0, 0  # resolutions 0 and 1; 2 is the union, to match the replay
    for line in merged.splitlines(keepends=True):
        bare = line.rstrip(b"\r\n")
        if hunk is None:
            if bare == f"<<<<<<< {mark}0".encode():
                hunk, side = ([], [], []), 0
            else:
                for o in out:
                    o.append(line)
        elif bare == f"||||||| {mark}1".encode() and side == 0:
            side = 1
        elif bare == b"=======" and side == 1:
            side = 2
        elif bare == f">>>>>>> {mark}2".encode() and side == 2:
            pr, base, main = hunk
            n = [collections.Counter(h) for h in hunk]  # copies, not set membership: a row can repeat (#3441)
            gone = collections.Counter({x: min(n[2][x], c - n[0][x]) for x, c in n[1].items() if c > n[0][x]})
            cut = collections.Counter({x: min(n[0][x], c - n[2][x]) for x, c in n[1].items() if c > n[2][x]})  # main deleted it: the union kept it too (#3401 L3)
            edit = {key(x): x for x in pr if key(x) in {key(g) for g in +gone}}
            out[0].extend(_less(pr, cut) + _less(main, gone))
            left, moved = gone.copy(), []
            for x in main:
                moved.append(edit.get(key(x), b"") if left[x] > 0 else x)
                left[x] -= 1
            out[1].extend(moved + _less([x for x in pr if x not in edit.values()], cut))
            out[2].extend(pr + main)
            hunk, conflicts = None, conflicts + 1
        elif FIRST_CELL.match(line):
            hunk[side].append(line)
        else:
            return False  # a hunk that is not all table rows, or a marker out of order
    want = _git(cwd, "show", f"{head}:{path}", ok=(0, 128))
    # merge-file's diff can align the file unlike merge-tree's: the union of its hunks must be the replay (#3401)
    replay = _git(cwd, "show", f"{tree}:{path}", ok=(0, 128))
    # With no conflict, out[0] can differ from the replay only by an identical duplicate the driver kept once (#6358).
    return (hunk is None and b"".join(out[2]) == replay
            and want in {b"".join(o) for o in out[:2]} | {_once(b"".join(o)) for o in out[:2]}
            and not _duplicate_id(want) and _same_mode(cwd, tree, head, path))


def _once(text):
    """`text` less each table row that repeats an earlier row word for word (tools/record_merge.py's `once`)."""
    seen, out, in_table = set(), [], False
    for line in text.splitlines(keepends=True):
        cells = [c.strip() for c in line.decode(errors="surrogateescape").strip().strip("|").split("|")]
        row = False
        if not line.startswith(b"|"):
            in_table = False
        elif cells[0] in ("ID", "#"):
            in_table = True
        else:
            row = in_table and not set(cells[0]) <= set("-: ")
        if not (row and line.rstrip(b"\r\n") in seen):
            out.append(line)
        if row:
            seen.add(line.rstrip(b"\r\n"))
    return b"".join(out)


def _appends_kept(cwd, tree, head, path, reviewed, onto):
    """True when DECISIONS.md conflicted in the replay only where both sides appended table rows at one spot (an
    empty base section), and `head` keeps both sides' rows, every conflict in the same order: the reviewed rows
    first or main's first. Main's rows stay verbatim; a reviewed row may differ only in its first-cell ID (a
    renumbering past main's rows, #4030), when no other file the PR changes, and no line of this one outside main's
    rows and ID cells, names its old ID. Any other conflict, line or order reads as changed."""
    if path != "DECISIONS.md":
        return False
    text, want = (_git(cwd, "show", f"{t}:{path}", ok=(0, 128)) for t in (tree, head))
    if not text or not want:
        return False
    out, block, side, conflicts = ([], []), None, 0, 0  # (line, side) pairs: True reviewed, False main's, None outside
    for line in text.splitlines(keepends=True):
        bare = line.rstrip(b"\n")
        if block is None:
            if bare == b"<<<<<<< " + reviewed.encode():
                block, side = ([], []), 0
            else:
                for o in out:
                    o.append((line, None))
        elif side == 0 and bare.startswith(b"||||||| "):
            side = 1  # base section: must stay empty
        elif side == 1 and bare == b"=======":
            side = 2
        elif side == 2 and bare == b">>>>>>> " + onto.encode():
            out[0].extend(block[0] + block[1])
            out[1].extend(block[1] + block[0])
            block, conflicts = None, conflicts + 1
        elif side in (0, 2) and line.startswith(b"|"):
            block[side // 2].append((line, side == 0))
        else:
            return False
    if block is not None or conflicts == 0 or _duplicate_id(want) or not _same_mode(cwd, tree, head, path):
        return False
    lines = want.splitlines(keepends=True)
    for o in out:
        old = set()
        if len(o) == len(lines) and all(x == y or (mine and ROW_ID.match(x) and ROW_ID.match(y)
                                                   and ROW_ID.sub(b"|#|", x) == ROW_ID.sub(b"|#|", y)
                                                   and not old.add(ROW_ID.match(x).group().strip(b"| ")))
                                        for (x, mine), y in zip(o, lines)):
            # The PR's rows and lines outside main's rows, read without ID cells, must not name an old ID (#4041).
            rest = b"".join(ROW_ID.sub(b"|#|", y) for (_, mine), y in zip(o, lines) if mine is not False)
            return not old or not (_names(old, rest) or _cited(cwd, onto, head, old, path))
    return False


def _cited(cwd, onto, head, ids, path):
    """True when a file other than `path` that onto..head changes names one of `ids` as a word in `head`."""
    files = [f for f in _git(cwd, *DIFF, onto, head).decode(errors="surrogateescape").split("\0") if f and f != path]
    return any(_names(ids, _git(cwd, "show", f"{head}:{f}", ok=(0, 128))) for f in files)


def _names(ids, text):
    """True when `text` names one of `ids` as a word."""
    return bool(re.search(rb"(?<![\w-])(?:" + b"|".join(map(re.escape, sorted(ids))) + rb")(?![\w-])", text))


def _lines_kept(cwd, tree, head, path, reviewed, onto):
    """True when `path` is an allowlist (`*_allow.txt`, one entry per line, order free) and `head`'s lines, as a
    multiset, are main's plus the lines the reviewed commit added less those it removed: a main-merge that kept
    both sides of a conflict at one spot (#3991) reads as same in any order. A line both sides added word for word
    may be kept once, as tools/record_merge.py keeps it (#6375). Any other line reads as changed."""
    if not path.endswith("_allow.txt"):
        return False
    bases = _git(cwd, "merge-base", "--all", reviewed, onto).decode().split()
    if len(bases) != 1 or not _same_mode(cwd, tree, head, path):
        return False
    # Split on \n only, as the readers do: bytes.splitlines() also splits on \r and would count unread entries (#4041).
    pr, mb, main, want = (collections.Counter(_git(cwd, "show", f"{t}:{path}", ok=(0, 128)).split(b"\n"))
                          for t in (reviewed, bases[0], onto, head))
    if any(record_merge._section(x) for side in (pr, main, want) for x in side):
        return False  # a sectioned file is no order-free list (#6418 Security)
    want_max = main + (pr - mb) - (mb - pr)
    return not want - want_max and not (want_max - want) - ((pr - mb) & (main - mb))


def _driver_kept(cwd, tree, head, path, reviewed, onto):
    """True when `path` is an allow file (tools/record_merge.py's class `line`) and `head`'s copy is the driver's
    clean merge of the reviewed commit's and main's copies on their one merge base: both sides' appends at one spot,
    in place, a line both appended once (#6375). The driver leaves every other change to a line in conflict."""
    if record_merge.record_class(path) != "line":
        return False
    bases = _git(cwd, "merge-base", "--all", reviewed, onto).decode().split()
    if len(bases) != 1 or not _same_mode(cwd, tree, head, path):
        return False
    pr, mb, main, want = (_git(cwd, "show", f"{t}:{path}", ok=(0, 128)) for t in (reviewed, bases[0], onto, head))
    text, clean = record_merge.merge(mb, pr, main, path)
    return clean and text == want


RECORD = "MUTANTS-EQUIVALENT"  # tools/mutgate.py's RECORD: one JSON entry per line, `#` and blank lines comments


def _entry_keys(lines):
    """The keys of a record's entry lines, a key being an entry less its proof (`reason`, `accepted`): two
    entries with one key name one mutant twice. None when a line is no JSON object (mutgate fails it)."""
    try:
        entries = [json.loads(x) for x in lines]
    except ValueError:
        return None
    if not all(isinstance(e, dict) for e in entries):
        return None
    return [json.dumps({k: v for k, v in e.items() if k not in ("reason", "accepted")}, sort_keys=True) for e in entries]


def _proved_on_main(pr, mb, main, want):
    """The entries of `pr` (the reviewed commit, each entry once) that `want` (the head's entries) drops for main's
    other proof of its key: a key the merge base lacks and `pr` and main each hold on one line, `want` holding
    main's line. A key in the merge base is an edit by each side, a conflict however resolved (#6472)."""
    keys = [_entry_keys(x) for x in (pr, mb, main)]
    if None in keys:
        return set()
    mine, base, theirs = (collections.Counter(k) for k in keys)
    proof = dict(zip(keys[2], main))
    return {x for x, k in zip(pr, keys[0]) if mine[k] == theirs[k] == 1 and not base[k]
            and x not in want and proof[k] != x and proof[k] in want}


def _records_kept(cwd, tree, head, path, reviewed, onto):
    """True when `path` is a MUTANTS-EQUIVALENT (merge=union, .gitattributes) and `head`'s lines, as a multiset,
    are main's plus the lines the reviewed commit added less those it removed, with each side's entries in that
    side's order and no key on two different lines: a union, or a hand merge keeping both sides (#6314). An entry
    both sides added word for word counts once, in either side's place (#6358). An entry the PR or the resolution
    edited, dropped or reordered, a key on two lines, or an entry the union brought back, reads False, except a PR
    entry dropped for main's other proof of a key the merge base lacks (`_proved_on_main`, #6472); None for a
    criss-cross merge, which reads as changed (L3 on #6315: its union can bring back an entry unseen)."""
    if path.rsplit("/", 1)[-1] != RECORD:
        return False
    bases = _git(cwd, "merge-base", "--all", reviewed, onto).decode().split()
    if len(bases) != 1:
        return None
    if not _same_mode(cwd, tree, head, path):
        return False
    # Split on \n only, as mutgate's record_entries does.
    pr, mb, main, want = (_git(cwd, "show", f"{t}:{path}", ok=(0, 128)).split(b"\n") for t in (reviewed, bases[0], onto, head))
    count, is_entry = collections.Counter, lambda x: bool(x.strip()) and not x.lstrip().startswith(b"#")
    entry = lambda lines: list(dict.fromkeys(x for x in lines if is_entry(x)))  # each entry once, first place
    # A PR entry whose key main added with another proof, `head` holding main's line and not the PR's, is a PR
    # line the resolution dropped for main's reviewed one: the PR's change only shrinks (#6472, record_merge.py).
    drop = _proved_on_main(entry(pr), entry(mb), entry(main), set(entry(want)))
    pr = [x for x in pr if x not in drop]
    # An entry repeated word for word is one entry to every reader (#6358): entries compare as a set, comments by count.
    expect, have = count(main) + (count(pr) - count(mb)) - (count(mb) - count(pr)), count(want)
    if ({x for x in expect if is_entry(x)} != {x for x in have if is_entry(x)}
            or +count({x: c for x, c in expect.items() if not is_entry(x)}) != count({x: c for x, c in have.items() if not is_entry(x)})):
        return False
    keys = _entry_keys(entry(want))
    if keys is None or len(set(keys)) != len(keys):
        return False
    both = (set(entry(pr)) & set(entry(main))) - set(entry(mb))  # one entry both sides added: neither side's order
    for side in (pr, main):  # each side's other surviving entries in its own order
        mine, kept = set(entry(side)) - both, set(entry(want))
        if [x for x in entry(want) if x in mine] != [x for x in entry(side) if x in kept and x in mine]:
            return False
    return True


def compare(cwd, reviewed, head="HEAD", base="origin/main"):
    onto = _git(cwd, "merge-base", base, head).decode().strip()
    tree = _replayed(cwd, reviewed, onto)
    out = _git(cwd, *DIFF, tree, head).decode(errors="surrogateescape")
    differ = {f for f in out.split("\0") if f}
    # The files the PR or the replay touched: a union can undo a PR's change, leaving tree equal to onto (#1912).
    pr = _git(cwd, "merge-base", reviewed, onto).decode().strip()
    touched = (_git(cwd, *DIFF, onto, tree) + b"\0" + _git(cwd, *DIFF, pr, reviewed)).decode(errors="surrogateescape")
    kept = {f for f in touched.split("\0") if f and f not in differ and _broken(cwd, tree, f, reviewed, onto)}
    return sorted(kept | {f for f in differ if not _renumbered_only(cwd, tree, head, f, reviewed, onto)
                          and not _appends_kept(cwd, tree, head, f, reviewed, onto)
                          and not _lines_kept(cwd, tree, head, f, reviewed, onto)
                          and not _driver_kept(cwd, tree, head, f, reviewed, onto)
                          and not _records_kept(cwd, tree, head, f, reviewed, onto)
                          and not _stale_dropped(cwd, tree, head, f, reviewed, onto)})


def _same(reviewed, head, base):
    """True when the reviewed head's diff equals `head`'s; an unknown SHA never matches."""
    try:
        return not compare(".", reviewed, head, base)
    except subprocess.CalledProcessError:
        return False


def _accepted(v, head, base):
    return bool(v) and v[0] == "accept" and _same(v[1], head, base)


# #3105: an edited accept read as a bare `not-accepted`, which looked like a gate bug; name the cause instead.
EDITED = "edited-verdict {}: a verdict edited after posting never counts, post a new comment"


# #3611: a Record line with a spaced package never parsed, so the accept read as absent; name that too.
UNPARSED = 'unparsed-record {}: Record line must be "Record: PR #{} · package <ID-without-spaces> · head <sha>"'
# #5541 (seen twice on #5539): a marker above a good Record line read as unparsed, which blamed the Record line.
# Every named cause fits premerge.yml's 120-character status cut with its longest real argument (#5543).
MISPLACED = "misplaced-marker {}: put each <!-- record: <kind> --> marker directly under the Record line"


# #3856 (seen on #3842): a Record head no `git rev-parse` resolves crashed --check with a traceback; name it as never accepting.
# The head shows as its first 7 characters, so a full 40-character head still fits the status cut (#5543).
UNRESOLVED = "unresolved-record {}: Record head {} is no single commit here, post a new verdict naming the reviewed head"


def _resolves(sha):
    return subprocess.run(["git", "rev-parse", "-q", "--verify", f"{sha}^{{commit}}"], capture_output=True).returncode == 0


def _named(v, kind, pr):
    """The named cause a verdict `v` of `kind` never accepts, or None."""
    if v and v[0] == "accept" and not _resolves(v[1]):
        return UNRESOLVED.format(kind, v[1][:7])
    if v and v[0] == "edited":
        return EDITED.format(kind)
    if v and v[0] == "unparsed":
        return UNPARSED.format(kind, int(pr))
    if v and v[0] == "misplaced":
        return MISPLACED.format(kind)
    return None


# PREMERGE-cancelled-checks (#5366): workflows main's ruleset does not require, so GitHub merges past a cancelled or
# missing run of them; --check holds each to its latest PR run on the head, less the jobs named here (image-vulncheck
# waits on Mark's #2919 paste). PREMERGE-held-rest (#5385) holds every other PR-triggered workflow file too, the slow
# image and real-model ones included: a long run only delays the merge, while an unheld one merges past a cancel.
HELD = {"assurance": (), "vulncheck": (), "image": ("image-vulncheck",), "lane-gate": (), "word-budget": (),
        "formal": (), "keycheck": (), "infer-real": (), "vision-real": (), "testkit": (),
        "enforcer-image": (), "camnode-image": (), "drone-sitl": ()}
# The PR-triggered workflow files left out of HELD: every job of ci and trusted-base is a required check of main's
# ruleset, and premerge is the gate itself. A workflow file with a PR trigger is in exactly one of the two (#5385).
UNHELD = ("ci", "trusted-base", "premerge")
# PREMERGE-gate-not-base-excusable (#6411): a DIFF_GATE workflow's verdict is on the PR's own diff (base to head), so a
# failure in main's run of the merge base says nothing about the PR, and none of its jobs is ever excused: mutgate's
# `claimed` carries a stale head and `mutgate` a survivor, whatever the base did. A TREE workflow judges the tree and
# keeps the #3532 excusal of a failure the head inherited. PREMERGE-held-class-table (#6425): every HELD workflow has a
# class here, a test keeps the keys equal to HELD's, and one missing from the table is read as DIFF_GATE (fail closed).
DIFF_GATE, TREE = "diff-gate", "tree"
HELD_CLASS = {"lane-gate": DIFF_GATE, "word-budget": DIFF_GATE,
              "assurance": TREE, "vulncheck": TREE, "image": TREE, "formal": TREE, "keycheck": TREE, "infer-real": TREE,
              "vision-real": TREE, "testkit": TREE, "enforcer-image": TREE, "camnode-image": TREE, "drone-sitl": TREE}
PASSED = ("success", "skipped")
# CI-mutgate-after-ci (#6569): mutgate.yml is a reusable workflow that ci.yml's `mutgate` job calls on a pull request once
# every other ci job passed, so its jobs are `mutgate / <job>` in ci's run, and main's ruleset requires none of them.
# --check holds `mutgate:<state>` until ci's newest pull_request run on the head completed with success, its one
# `mutgate / claimed` job succeeded and no `mutgate / ` job failed. The calling job skipped (a ci job failed, or any
# other cause) leaves no `mutgate / claimed` job, so it holds as mutgate:skipped: a skip never reads as a pass. This
# check applies when the merge base's ci.yml calls mutgate.yml or the head's does, so a PR that drops the call from its
# own ci.yml still owes it. A PR from before the call (neither calls it) is held by its standalone mutgate.yml
# pull_request run instead, a DIFF_GATE run as HELD held it, owed whenever main calls it (checks_held).
CI = ".github/workflows/ci.yml"
LEGACY_MUTGATE = "mutgate"
MUTGATE_JOB, MUTGATE_CLAIM = "mutgate / ", "mutgate / claimed"
_CALLS_MUTGATE = re.compile(r"^ +uses: *\./\.github/workflows/mutgate\.yml *(?:#.*)?$", re.M)


def _calls_mutgate(cwd, ref):
    """Whether `ref`'s ci.yml calls mutgate.yml."""
    shown = subprocess.run(["git", "show", f"{ref}:{CI}"], cwd=cwd, capture_output=True)
    return not shown.returncode and bool(_CALLS_MUTGATE.search(shown.stdout.decode(errors="replace")))
NO_RUNS = "needs-runs: every verdict is in; pass --runs <runs.json> (tools/premerge_runs.sh builds it) to read the held checks"
_GLOB = re.compile(r"[A-Za-z0-9._/*-]+")
_ITEM = re.compile(r"""\s*-\s*(?:"([^"]*)"|'([^']*)'|([^\s#'"]+))\s*(?:#.*)?""")


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def _block(lines, at):
    """The lines indented under lines[at], skipping blank and comment lines."""
    out = []
    for line in lines[at + 1:]:
        if line.strip() and not line.strip().startswith("#"):
            if _indent(line) <= _indent(lines[at]):
                break
            out.append(line)
    return out


def pr_paths(text, event="pull_request"):
    """The globs a workflow's `event` trigger (pull_request or pull_request_target) is filtered by: None without that
    trigger, [] when it runs on every PR. Read from this repository's block style only; any other form (a flow-style `on:`,
    `paths-ignore`, a negated or unusual glob) reads as [], so the run is owed and an absent one holds the merge."""
    lines = text.splitlines()
    at = next((i for i, line in enumerate(lines) if re.fullmatch(r"on:\s*(?:#.*)?", line)), None)
    if at is None:
        return [] if re.search(rf"\b{event}\b", text) else None
    on = _block(lines, at)
    found, globs = False, []
    for i, line in enumerate(on):
        key = re.fullmatch(r"(\s*)(pull_request(?:_target)?):\s*(#.*)?", line)
        if not key and re.match(r"\s*pull_request", line):
            return []  # `pull_request: {...}` and the like
        if not key or key.group(2) != event or _indent(line) != _indent(on[0]):
            continue
        found, sub = True, _block(on, i)
        if any(re.match(r"\s*(?:paths-ignore|branches-ignore)\s*:", s) for s in sub):
            return []
        p = next((j for j, s in enumerate(sub) if re.match(r"\s*paths\s*:", s)), None)
        if p is None or not re.fullmatch(r"\s*paths:\s*(?:#.*)?", sub[p]):
            return []
        items = _block(sub, p)
        for item in items:
            m = _ITEM.fullmatch(item)
            glob = m and next(g for g in m.groups() if g is not None)
            if not glob or not _GLOB.fullmatch(glob):
                return []
            globs.append(glob)
        if not items:
            return []
    return globs if found else None


def _glob_re(glob):
    """GitHub's path filter syntax for the characters `pr_paths` lets through: `**` crosses `/`, `*` does not."""
    out = re.escape(glob).replace(r"\*\*/", "\0").replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
    return re.compile(out.replace("\0", "(?:.*/)?"), re.DOTALL)


def _owed(cwd, head, base, path, files):
    """Whether a run of workflow `path` is expected for a PR from `head` into `base` changing `files`: GitHub reads a
    pull_request trigger from the head's copy of the workflow and a pull_request_target trigger from the base's."""
    for ref, event in ((head, "pull_request"), (base, "pull_request_target")):
        shown = subprocess.run(["git", "show", f"{ref}:{path}"], cwd=cwd, capture_output=True)
        globs = None if shown.returncode else pr_paths(shown.stdout.decode(errors="replace"), event)
        if globs is not None and (not globs or any(_glob_re(g).fullmatch(f) for g in globs for f in files)):
            return True
    return False


def _bind(run, pr, repo):
    """How a head run binds to this PR (#5380 review): `ours`, `foreign` or `unbound`. Another PR, a fork's included, can
    carry the same head commit, so a run binds by its head repository and branch, and a same-repository run also by
    naming only this PR into main. A fork PR's runs name no PR, so a fork's head repository and branch are the binding
    there. A same-repository run on this PR's branch whose `pull_requests` is empty, malformed, or names any other PR
    or base is `unbound` (#5392): it holds as `<workflow>:unbound`, not `missing`, since the run exists but GitHub's
    list does not tie it to this PR alone. A PR named twice is one PR (dedupe by number and base)."""
    if (run.get("head_repository") or {}).get("full_name") != pr["repo"] or run.get("head_branch") != pr["branch"]:
        return "foreign"
    if pr["repo"] != repo:
        return "ours"
    prs = run.get("pull_requests")
    if not (isinstance(prs, list) and all(isinstance(p, dict) and isinstance(p.get("number"), int)
                                          and isinstance(p.get("base"), dict) and isinstance(p["base"].get("ref"), str)
                                          for p in prs)):
        return "unbound"
    named = {(p["number"], p["base"]["ref"]) for p in prs}
    return "ours" if named == {(pr["number"], "main")} else "unbound"


def _jobs(run, attempt):
    """The run's jobs of `attempt` as (name, conclusion), or None when they were not supplied."""
    jobs = run.get("jobs")
    if not isinstance(jobs, list):
        return None
    mine = [j for j in jobs if j.get("run_id") == run.get("id") and j.get("run_attempt") == attempt]
    return [(j.get("name"), j.get("conclusion")) for j in mine] if len(mine) == len(jobs) else None


def _base_failed(runs, path, onto, repo):
    """Job names that failed in main's own first-attempt push or scheduled run of `path` on the merge base
    (PREMERGE-inherited, #3532): a pusher can rerun a base run, so only attempt 1 counts."""
    mine = [r for r in runs if r.get("path") == path and r.get("head_sha") == onto and r.get("head_branch") == "main"
            and r.get("event") in ("push", "schedule") and (r.get("head_repository") or {}).get("full_name") == repo]
    if not mine:
        return set()
    r = max(mine, key=lambda r: r.get("id") or 0)
    if r.get("run_attempt") != 1 or r.get("conclusion") != "failure":
        return set()
    return {n for n, c in _jobs(r, 1) or [] if c == "failure"}


def mutgate_held(runs, pr, sha):
    """`mutgate:<state>` unless ci's newest pull_request run on `sha` bound to this PR passed the mutation gate."""
    bound = [(_bind(r, pr, runs["repo"]), r) for r in runs["head"]
             if r.get("path") == CI and r.get("head_sha") == sha and r.get("event") == "pull_request"]
    mine = [r for b, r in bound if b == "ours"]
    if not mine:
        return ["mutgate:unbound" if any(b == "unbound" for b, _ in bound) else "mutgate:missing"]
    r = max(mine, key=lambda r: r.get("id") or 0)
    if r.get("status") != "completed":
        return [f"mutgate:{r.get('status') or 'unknown'}"]
    jobs = _jobs(r, r.get("run_attempt"))
    if jobs is None:
        return ["mutgate:unknown"]
    ours = [(n, c) for n, c in jobs if isinstance(n, str) and n.startswith(MUTGATE_JOB)]
    claims = [c for n, c in ours if n == MUTGATE_CLAIM]
    if claims != ["success"]:
        return [f"mutgate:{claims[0] if len(claims) == 1 and claims[0] else 'skipped'}"]
    bad = [c for _, c in ours if c not in PASSED]
    if bad:
        return [f"mutgate:{bad[0] or 'unknown'}"]
    return [] if r.get("conclusion") == "success" else [f"mutgate:{r.get('conclusion') or 'unknown'}"]


def checks_held(cwd, runs, head="HEAD", base="origin/main"):
    """`<workflow>:<state>` for each HELD workflow whose newest pull_request run on `head` did not pass.

    `runs` is {"repo": ..., "pr": {"number", "repo", "branch"}, "head": [...], "base": [...]}: this repository, the PR's
    number and head repository and branch, and the Actions runs (API JSON) on the head and on the merge base, each
    failed one, and ci's, with a `jobs` list (the head's latest attempt, the base's first). Only this PR's runs count (`_bind`). A run passes on `success` or
    `skipped`, or on `failure` when every failed job is one HELD exempts or one that failed on the merge base too, never in
    a workflow HELD_CLASS does not class TREE.
    A queued, running, cancelled or timed-out run holds, and so does a missing one the workflow's PR trigger owes, as
    `unbound` when only this branch's runs that name no PR or another PR are on the head."""
    pr = runs.get("pr") if isinstance(runs, dict) else None
    if not (isinstance(pr, dict) and isinstance(pr.get("number"), int) and all(isinstance(pr.get(k), str) for k in ("repo", "branch"))
            and isinstance(runs.get("repo"), str) and all(isinstance(runs.get(k), list) for k in ("head", "base"))):
        raise ValueError("runs must be {\"repo\": str, \"pr\": {\"number\": int, \"repo\": str, \"branch\": str}, \"head\": [...], \"base\": [...]}")
    sha = _git(cwd, "rev-parse", f"{head}^{{commit}}").decode().strip()
    onto = _git(cwd, "merge-base", base, head).decode().strip()
    files = [f for f in _git(cwd, *DIFF, onto, sha).decode(errors="surrogateescape").split("\0") if f]
    held = []
    # CI-mutgate-after-ci (#6569): a PR whose merge base or head calls mutgate from ci is held by mutgate_held. One from
    # before the call (neither does) is held, as HELD held it, by its own standalone mutgate.yml run, owed outright once
    # main calls it, so the open PRs need no new ci run and dropping mutgate.yml escapes nothing.
    called = _calls_mutgate(cwd, onto) or _calls_mutgate(cwd, sha)
    legacy = [] if called else [(LEGACY_MUTGATE, ())]
    main_calls = not called and _calls_mutgate(cwd, base)
    for name, exempt in [*HELD.items(), *legacy]:
        path = f".github/workflows/{name}.yml"
        bound = [(_bind(r, pr, runs["repo"]), r) for r in runs["head"] if r.get("path") == path
                 and r.get("head_sha") == sha and r.get("event") in ("pull_request", "pull_request_target")]
        mine = [r for b, r in bound if b == "ours"]
        if not mine:
            if (name == LEGACY_MUTGATE and main_calls) or _owed(cwd, sha, base, path, files):
                held.append(f"{name}:{'unbound' if any(b == 'unbound' for b, _ in bound) else 'missing'}")
            continue
        r = max(mine, key=lambda r: r.get("id") or 0)
        state = r.get("conclusion") if r.get("status") == "completed" else r.get("status")
        if state in PASSED:
            continue
        if state == "failure":
            jobs = _jobs(r, r.get("run_attempt"))
            excused = set(exempt) | _base_failed(runs["base"], path, onto, runs["repo"]) if HELD_CLASS.get(name) == TREE else set()
            bad = [(n, c) for n, c in jobs or [] if c not in PASSED]
            if bad and all(c == "failure" and n in excused for n, c in bad):
                continue
        held.append(f"{name}:{state or 'unknown'}")
    if called:
        held += mutgate_held(runs, pr, sha)
    return held


# PREMERGE-records-merge (#6716): CI resolves the MUTANTS-EQUIVALENT records on a PR's merge ref when CI runs, and main
# need not be in the branch, so two PRs each green on their own base can break main's `mutgate.py records` together
# (#6606 with #6561, fixed by #6713; #6640 with #6561, fixed by #6715). The gate reads them again on the merge it is
# about to release. RECORDS_TOOLS change what `records` reports; RECORDS_TREE is what it reads.
# Derived like the gate files: every tools/ module mutgate.py loads, directly or through risk_tier.py (record_merge.py
# reads core.txt), plus the lister it builds and the tier list, copied as bytes, never read here (#6717 L3).
CORE = risk_tier.CORE_LIST.relative_to(risk_tier.CORE_LIST.parents[2]).as_posix()
RECORDS_TOOLS = (*sorted(f"tools/{m}.py" for m in gate_modules(roots=("mutgate",))), "tools/mutgate_stmts.go", CORE)
RECORDS_TREE = ("broker", ":(exclude)broker/vendor")
RECORDS_TIMEOUT = 90  # seconds a side, two sides inside premerge-gate's 8 minutes
TOOLS = pathlib.Path(__file__).resolve().parent
# The child's environment: no token the gate step holds (GH_TOKEN, STATUS_TOKEN) reaches it.
RECORDS_ENV = ("PATH", "HOME", "TMPDIR", "LANG", "GOROOT", "GOCACHE")
NAMED = re.compile(r"broker/[^\s:'\"]+")


def records_key(cwd, treeish, tools=None):
    """The key of one records read (PREMERGE-records-secretless, #7015): the tree read, and for a read with a rev's copy
    of the check, that commit and the check's files, so a read the records job made of another tree or copy never
    answers for this one."""
    tree = _git(cwd, "rev-parse", "--verify", "--end-of-options", f"{treeish}^{{tree}}").decode().strip()
    if not tools:
        return tree
    rev = _git(cwd, "rev-parse", "--verify", "--end-of-options", f"{tools[0]}^{{commit}}").decode().strip()
    return " ".join((tree, rev, *tools[1]))


# What one read hands the gate (#7017 L3): each problem line becomes `<shown> #<sha256 of the whole line>`, its shown
# text printable ASCII only and cut, so two lines are equal only when the whole lines are, and a read of more lines than
# the gate takes becomes one line naming no file, which holds. The encoded `--records` line must also fit the 128 KiB an
# environment string may hold on Linux (MAX_ARG_STRLEN), or the gate's step could not start and would post nothing:
# RECORDS_BYTES bounds it, and `--records` prints nothing and fails past it, which the gate reads as no read (it holds).
RECORDS_SHOWN = (100, 150)  # lines a read, characters a line
RECORDS_BYTES = 100_000


def _records_line(line):
    text = "".join(c if " " <= c <= "~" else "?" for c in line)[:RECORDS_SHOWN[1]]
    return f"{text} #{hashlib.sha256(line.encode(errors='surrogateescape')).hexdigest()}"


def _shown_read(lines):
    lines = sorted(lines)
    if len(lines) > RECORDS_SHOWN[0]:
        lines = [f"mutgate records: {len(lines)} problem lines, more than the {RECORDS_SHOWN[0]} the gate takes"]
    return {_records_line(p) for p in lines}


def records_reads(cwd, head="HEAD", base="origin/main"):
    """{records_key: [problem]} for every read `records_merged` makes of head into base, run here (the records job),
    each line as `_shown_read` gives it; the records job decides on those lines, as the gate will."""
    reads = {}
    with tempfile.TemporaryDirectory() as tmp:
        def read(treeish, tools):
            got = _shown_read(_records(cwd, treeish, tmp, tools))
            reads[records_key(cwd, treeish, tools)] = sorted(got)
            return got
        records_merged(cwd, head, base, read)
    return reads


SHOWN = re.compile(r"[ -~]{0,%d} #[0-9a-f]{64}" % RECORDS_SHOWN[1])


def records_given(cwd, reads):
    """A read for `records_merged` that only looks up the records job's answers; a missing or malformed one names no
    file under broker/, so it holds as `needs-records error`."""
    def read(treeish, tools):
        key = records_key(cwd, treeish, tools)
        got = reads.get(key) if isinstance(reads, dict) else None
        if not isinstance(got, list) or not all(isinstance(p, str) and SHOWN.fullmatch(p) for p in got):
            return {"mutgate records: the records job made no read of tree " + key.split(" ", 1)[0]}
        return set(got)
    return read


class _Unread(Exception):
    """`records_merged` reached a read (`--check --records-plan`)."""


def _plan_read(treeish, tools):
    raise _Unread


def _records(cwd, treeish, tmp, tools=None):
    """The problems this checkout's `tools/mutgate.py records` prints on treeish's broker/ (vendor/ left out), run in a
    copy under tmp with this checkout's tools/ and broker/core/core.txt, so the tree is only data, as in mutgate.yml's
    trusted jobs. tools, a (rev, files) pair, puts rev's copy of each of those files over this checkout's, removing
    one rev lacks (PREMERGE-records-hold-scope, #7013). A run that fails naming no problem, or times out, returns why."""
    dest = pathlib.Path(tempfile.mkdtemp(dir=tmp))
    if not _git(cwd, "ls-tree", treeish, "--", "broker").strip():
        return set()  # no broker/: no record to read
    try:
        with tarfile.open(fileobj=io.BytesIO(_git(cwd, "archive", "--format=tar", treeish, "--", *RECORDS_TREE))) as t:
            t.extractall(dest, filter="data")  # refuses absolute paths and links leading out of dest
    except tarfile.FilterError as e:
        return {f"mutgate records: the tree is refused: {e}"}
    shutil.copytree(TOOLS, dest / "tools", ignore=shutil.ignore_patterns("__pycache__"))
    core = dest / CORE
    core.parent.mkdir(parents=True, exist_ok=True)
    core.unlink(missing_ok=True)
    shutil.copyfile(TOOLS.parent / CORE, core)
    for f in tools[1] if tools else ():
        (dest / f).unlink(missing_ok=True)
        if _git(cwd, "ls-tree", tools[0], "--", f).strip():
            (dest / f).parent.mkdir(parents=True, exist_ok=True)
            (dest / f).write_bytes(_git(cwd, "cat-file", "blob", f"{tools[0]}:{f}"))
    env = {k: os.environ[k] for k in RECORDS_ENV if k in os.environ} | {"GOFLAGS": "", "GOWORK": "off", "GOTOOLCHAIN": "local"}
    try:
        r = subprocess.run([sys.executable, "-I", str(dest / "tools/mutgate.py"), "records"], cwd=dest, env=env,
                           capture_output=True, text=True, timeout=RECORDS_TIMEOUT)
    except subprocess.TimeoutExpired:
        return {f"mutgate records ran past {RECORDS_TIMEOUT}s"}
    # A named line is read as the run's whole answer even when the child then exits non-zero: `cmd_records` prints its
    # problems only once every record is read, so a crash prints none. A mutgate that streams problems as it goes
    # must keep a crash distinguishable here, or a crash after a line main also prints would subtract to a pass.
    found = {l for l in r.stderr.splitlines() if l.startswith("mutgate: ")}
    return found or ({f"mutgate records exited {r.returncode}"} if r.returncode else set())


def _files(cwd, a, b, *paths):
    return [f for f in _git(cwd, *DIFF, a, b, "--", *paths).decode(errors="surrogateescape").split("\0") if f]


# PREMERGE-records-merge-fu (#6718): the test in which ci.yml runs a PR's own copy of the check on the PR's merge ref.
RECORDS_PROOF = ("tests/test_mutgate.py", "    def test_every_record_in_the_repository_resolves(self):")


def _proof(text):
    """The RECORDS_PROOF test's lines in text, its decorators through the line before the next method or class, or ''
    when text has none: a skip added above the def changes it."""
    head, sep, rest = text.partition(RECORDS_PROOF[1] + "\n")
    if not sep:
        return ""
    above = re.search(r"(?:^    @.*\n)*\Z", head, re.M).group(0)
    return above + sep + re.split(r"^(?=    def |\S)", rest, maxsplit=1, flags=re.M)[0]


def _blob(cwd, rev, path):
    return _git(cwd, "cat-file", "-p", f"{rev}:{path}", ok=(0, 128)).decode(errors="surrogateescape")


def _loads(cwd, rev):
    """The RECORDS_TOOLS rev's own copy of the check runs: the tools/ modules its mutgate.py loads (`gate_modules` on
    rev's tools/*.py), the lister and the tier list; None when one of them does not parse."""
    with tempfile.TemporaryDirectory() as d:
        for f in _git(cwd, "ls-tree", "-z", "--name-only", rev, "--", "tools/").decode(errors="surrogateescape").split("\0"):
            if f.endswith(".py") and "/" not in f[len("tools/"):]:
                (pathlib.Path(d) / f[len("tools/"):]).write_bytes(_git(cwd, "cat-file", "blob", f"{rev}:{f}"))
        try:
            mods = gate_modules(pathlib.Path(d), roots=("mutgate",))
        except (SyntaxError, ValueError):
            return None
    return {f"tools/{m}.py" for m in mods} | {"tools/mutgate_stmts.go", CORE}


def records_merged(cwd, head="HEAD", base="origin/main", read=None):
    """(why, [problem]) the merge of head into base fails MUTANTS-EQUIVALENT records it did not fail on base (#6716),
    or (None, []).

    The merge `git merge-tree` writes is read with this checkout's tools, on the merge and, when that fails, on base: a
    problem naming broker/ that base's tree has too is main's own red and holds nothing; any other failure (the lister
    did not build, a timeout) holds. A conflicted merge, or one that leaves broker/ as base has it, reads none: GitHub
    cannot merge the first, and the second is base's tree.

    A PR changing the check (RECORDS_TOOLS, or a file its own mutgate.py loads) is read by the check main will run
    after the merge, its own (#7013): while a main commit since its merge base changed a record or a .go file under a
    directory holding one on either side, the merge is read with head's copy of the check's files over this
    checkout's, even when broker/ merges as base has it, and only a problem base's own check also prints on base is
    main's. That runs the PR's code in the gate, so it is allowed only when every check file the PR changed is a gate
    file (MARK_PATHS: Security accepted this head before the gate reads records) and main changed none of the check
    since the merge base (the merge's check is then head's); otherwise it holds as `needs-main-merge`, so merging
    main in has CI run the PR's check on them. Once main changed none of it, every merge ref CI ran on had the inputs
    this merge has, so the PR's own RECORDS_PROOF run is the read (#6718), unless the PR changed that test or a check
    file outside MARK_PATHS: then base's copy reads it as any PR.

    read(treeish, tools) answers each read; by default `_records` runs it here (`records_reads`, `records_given`)."""
    onto = _git(cwd, "merge-base", base, head).decode().strip()
    loads = _loads(cwd, head)
    check = (*RECORDS_TOOLS, *sorted((loads or set()) - set(RECORDS_TOOLS)))
    mine, own = _files(cwd, onto, head, *check), None
    if mine:
        held = {f.rsplit("/", 1)[0] for rev in (base, head) for f in _git(cwd, "ls-tree", "-r", "-z", "--name-only", rev,
                "--", "broker").decode(errors="surrogateescape").split("\0") if f.endswith("/" + RECORD)}
        def moved(*paths):
            return _git(cwd, "log", "--first-parent", "--format=%H", f"{onto}..{base}", "--", *paths).strip()
        # Only a check whose every changed file is a gate file (Security reviews it) is trusted to read itself: the
        # lister tools/mutgate_stmts.go is tier C, so a PR changing it is still read with base's copy (#6724 L3).
        gated = loads is not None and all(MARK_PATHS.fullmatch(f) for f in mine)
        if moved(f":(glob)broker/**/{RECORD}", *(f":(glob){d}/**/*.go" for d in sorted(held))):
            if moved(*check) or not gated:
                return "needs-main-merge " + " ".join(mine), []
            own = (head, check)
        elif moved(*check):
            return "needs-main-merge " + " ".join(mine), []
        elif gated and (proof := _proof(_blob(cwd, base, RECORDS_PROOF[0]))) \
                and proof == _proof(_blob(cwd, head, RECORDS_PROOF[0])):
            return None, []
    out = subprocess.run(["git", "merge-tree", "--write-tree", "--no-messages", base, head], cwd=cwd, capture_output=True)
    if out.returncode == 1:  # conflicts: GitHub cannot merge it
        return None, []
    if out.returncode:  # an error (the object store not writable, a bad ref) never reads as a conflict
        raise subprocess.CalledProcessError(out.returncode, out.args, out.stdout, out.stderr)
    tree = out.stdout.decode().split()[0]
    if not own and not _files(cwd, base, tree, *RECORDS_TREE):
        return None, []
    with tempfile.TemporaryDirectory() as tmp:
        read = read or (lambda treeish, tools: _records(cwd, treeish, tmp, tools))
        new = set(read(tree, own))
        if any(NAMED.search(p) for p in new):
            new -= set(read(base, None))
    if not new:
        return None, []
    names = sorted({m.group(0) if (m := NAMED.search(p)) else "error" for p in new})
    return "needs-records " + " ".join(names), sorted(new)


def main(argv):
    args, base = argv[1:], "origin/main"
    needs_mark = "--needs-mark" in args  # in any position
    args = [a for a in args if a != "--needs-mark"]
    if args[:1] == ["--check"]:
        if len(args) < 3:
            print(__doc__)
            return 2
        comments, pr, args, runs = json.load(open(args[1])), args[2], args[3:], None
        reads = rbase = None
        plan = "--records-plan" in args  # in any position after the PR number
        args = [a for a in args if a != "--records-plan"]
        while args[:1] in (["--base"], ["--runs"], ["--records"], ["--records-base"]) and len(args) > 1:
            if args[0] == "--base":
                base = args[1]
            elif args[0] == "--runs":
                runs = json.load(open(args[1]))
            elif args[0] == "--records":
                try:
                    reads = json.load(open(args[1]))
                except ValueError:
                    reads = {}  # unreadable: every read is missing, so it holds
            else:
                rbase = args[1]
            args = args[2:]
        v = verdict(comments, pr)
        if v is None or v[0] != "accept" or _named(v, "l3", pr):
            print("no-verdict" if v is None else _named(v, "l3", pr) or "not-accepted")
            return 1
        head = args[0] if args else "HEAD"
        changed = compare(".", v[1], head, base)
        if changed:
            print("changed " + " ".join(changed))
            return 1
        files = mark_range(".", base, head)
        owed = {x: verdict(comments, pr, lens=x) for x in lenses_owed(files)}
        lenses = [x for x, lv in owed.items() if not _accepted(lv, head, base)]
        for state in ("edited", "unparsed", "misplaced"):
            hit = [x for x in lenses if owed[x] and owed[x][0] == state]
            if hit:
                print(_named((state,), ",".join(hit), pr))
                return 1
        hit = [m for m in (_named(owed[x], x, pr) for x in lenses) if m]
        if hit:
            print(hit[0])
            return 1
        if lenses:
            print("needs-lens " + ",".join(lenses))
            return 1
        tier, top = risk_tier.tier_of_change(files)
        owed = sorted(set(mark_paths(files)) | set(top if tier == "A" else []))  # #3817: tier A too (OPERATING §4 4a)
        sec = verdict(comments, pr, security=True)
        if owed and not _accepted(sec, head, base):
            print(_named(sec, "security", pr) or "needs-security " + " ".join(owed))
            return 1
        if plan:
            try:
                records_merged(".", head, base, _plan_read)
            except _Unread:
                print("records")
                return 0
            print("none")
            return 1
        if runs is None:
            print(NO_RUNS)
            return 1
        held = checks_held(".", runs, head, base)
        if held:
            print("needs-check " + " ".join(held))
            return 1
        if reads is None:
            why, problems = records_merged(".", head, base)
        else:
            # The plan's base, when main has only moved on from it since, so a main merge while the records job ran
            # does not leave every read missing; any other value reads on base.
            on = rbase if rbase and subprocess.run(["git", "merge-base", "--is-ancestor", "--end-of-options", rbase, base],
                                                   capture_output=True).returncode == 0 else base
            why, problems = records_merged(".", head, on, records_given(".", reads))
        if why:
            for p in problems:
                print(p, file=sys.stderr)
            print(why)
            return 1
        print("same")
        return 0
    if args[:1] == ["--records"]:
        args = args[1:]
        if args[:1] == ["--base"] and len(args) > 1:
            base, args = args[1], args[2:]
        if len(args) > 1:
            print(__doc__)
            return 2
        out = json.dumps(records_reads(".", args[0] if args else "HEAD", base), sort_keys=True)  # one ASCII line
        if len(out.encode()) > RECORDS_BYTES:
            print(f"records: {len(out.encode())} bytes, over {RECORDS_BYTES}", file=sys.stderr)
            return 1
        print(out)
        return 0
    if args[:1] == ["--bot"]:
        if len(args) < 2:
            print(__doc__)
            return 2
        ref, args = args[1], args[2:]
        run = output = None
        while args[:1] in (["--run"], ["--output"], ["--base"]):
            if len(args) < 2:
                print(__doc__)
                return 2
            if args[0] == "--run":
                run = args[1]
            elif args[0] == "--output":
                output = args[1]
            else:
                base = args[1]
            args = args[2:]
        if len(args) > 1:
            print(__doc__)
            return 2
        head = args[0] if args else "HEAD"
        outside = bot_outside(".", ref, head, base)
        if outside != []:
            print(" ".join(["not-bot", *(outside or [])]))
            return 1
        try:
            why = bot_unproven(".", ref, json.load(open(run)), output, head, base) if run and output else "no-run"
        except (OSError, ValueError, AttributeError):
            why = "run"
        print("bot-unproven " + why if why else "bot")
        return 1 if why else 0
    if args[:1] == ["--base"]:
        base, args = args[1], args[2:]
    if needs_mark:
        if len(args) > 1:  # `--needs-mark origin/main pr` would read origin/main as the head: pass --base
            print(__doc__)
            return 2
        head = args[0] if args else "HEAD"
        files = mark_range(".", base, head)
        if not files:  # `--needs-mark origin/main` reads origin/main as the head: an empty range is never `agent`
            print(f"empty range {base}..{head}: name the PR head", file=sys.stderr)
            return 2
        hit = mark_paths(files)
        print("mark " + " ".join(hit) if hit else "agent", flush=True)  # before stderr, so `2>&1` keeps it first
        for line in vendored_agent_diff(".", base, head, hit):  # #6648: stderr, so stdout's grammar is unchanged
            print(line, file=sys.stderr)
        return 1 if hit else 0
    if not 1 <= len(args) <= 2:
        print(__doc__)
        return 2
    changed = compare(".", args[0], args[1] if len(args) > 1 else "HEAD", base)
    print("changed " + " ".join(changed) if changed else "same")
    return 1 if changed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
