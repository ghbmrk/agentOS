#!/usr/bin/env python3
"""Run every tests/test*.py module in its own process tree under strace, several at once (CI-par).

ci.yml's unit-test step. Each module runs as `python -m unittest discover -s tests -p <module>.py
-v` under `strace -f -y`, which writes <dir>/<module>.trace for tests/records_audit.py
(CI-PATHS) and tests/clash_audit.py (CI-par-clash); only the number running at a time
changes. A module's output is buffered and printed whole, in name order, so logs do not
interleave; a line per finished module shows progress meanwhile. The longest modules start
first (SECONDS, then file size), and the step prints each module's wall time, the ideal (all
modules' time over the jobs) and the critical path: the worker that finished last and what it ran.
A run strace itself cut short (STRACE_FAULT, read from strace's own stderr, which the module's
output never reaches: JOIN) has no verdict and reruns whole, once, into a fresh trace; a run that
already showed a failed test is never rerun (#5358). Each run is its own
session, killed whole when strace ends, so nothing of a cut run outlives it, and a cut run's trace
stays as <module>.trace.cut, which records_audit.py and clash_audit.py read as the module's (#5364, #5413).
strace -f waits for every process it traces, so a module's process still running once the module's
first process has ended (a child that left its session, a daemon never stopped) would hold the step
until the job's timeout: it is killed instead, and the module fails, naming it (attempt(), #5475).
Exit 1 if any module failed or did not run, or if the longest unit runs over FLOOR seconds and
over LONG_POLE times the ideal: that one unit then sets the step's length. A unit is a module, so
split it (SPLIT), or for a module already split, its slowest part (one test with any class or
module setup and teardown its worker ran around it), which further splitting cannot shorten: the
step says the module is at its split limit. A module listed in SERIAL runs alone after the pool
drains: one that cannot share the runner with another module goes there, with its reason.
A module listed in SPLIT runs as `unit_tests.py --split <module>` under the same strace: that one
process forks worker processes, each taking the next test from a shared counter, so the module's
slowest test, not the module, sets the step's floor (CI-par-3). Its last line names that slowest
part and its time, for the long-pole check. The trace is still one tree whose
first process exits after every worker, as tests/records_audit.py requires.

Each module runs as a user of its own, under strace run as root, and its trace goes to TRACE_DIR,
which must not exist yet and is made mode 0700 for whoever ran sudo (#5413: JOIN, private()). So
no process a module controls can open, signal or trace strace, the runner, another module or a
trace, and the kernel, not a check of the trace, is what refuses it. The runner so runs as root,
locally too, and each module's user needs search permission on every directory above the repository:

CI-checks-under-45 (#6464): ci.yml runs the modules across runners, `--shards N --index I` on each
(shard(): a pure function of the module list and SECONDS, so every runner computes the same split).
A shard writes its results to <TRACE_DIR>/shard-<I>.json beside the traces and leaves the long-pole
check to `--combine`, which ci.yml's checks job runs on every shard's traces together: it fails unless
the shards are exactly 0..N-1 and each ran exactly shard()'s modules (so every module ran once), then
applies report() to all modules as one run, the long-pole check included, with the same formula.

    sudo -E env "PATH=$PATH" python3 tools/unit_tests.py TRACE_DIR [--jobs N] [--shards N --index I]
    python3 tools/unit_tests.py --split MODULE [--workers N]   (run from the repository root)
    python3 tools/unit_tests.py --combine TRACE_DIR
"""
import json
import argparse
import concurrent.futures
import grp
import hashlib
import io
import multiprocessing
import multiprocessing.connection
import os
import pathlib
import pwd
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
# bind: a fixed port or socket name shared by two modules is a clash; symlink, symlinkat, chdir
# and fchdir let tests/clash_audit.py resolve a path the kernel gave no file for, as it was walked.
# unlink, unlinkat, rename, renameat, renameat2 and truncate change a name as a write open does
# (#5413): another module's file, or a trace (tests/records_audit.py).
# --kill-on-exit: the kernel SIGKILLs every process strace still traces when strace exits, so a run
# strace gives up on (STRACE_FAULT) cannot go on untraced, whatever session it moved to (#5364).
STRACE = ["strace", "-f", "--kill-on-exit", "--seccomp-bpf", "-q", "-y", "-e",
          "trace=open,openat,openat2,bind,symlink,symlinkat,chdir,fchdir,"
          "unlink,unlinkat,rename,renameat,renameat2,truncate",
          "-e", "signal=none"]
# Modules that must not overlap another module, with why. Empty until a clash is seen.
SERIAL = {}
# Modules whose tests run across workers inside their one strace tree (CI-par-3), with why.
SPLIT = {"test_image": "about 10 min on a shared runner; one class is 45% of it, so it splits by test (#4332)",
         "test_image_keeper": "481s on the runner after #5167's way tests, over the step's long pole; it splits by test",
         "test_mutgate": "890s to 1189s on #6000's runs (633s on main), over 1.25 times the step's ideal; it splits by test"}
# Seconds per module on the CI runner, for ordering and for shard(): each the median of the module's
# wall time over both unit-tests shards of main's ci runs 45971689544, 46040157361, 46079253035,
# 46110718959, 46129735884 and 46194617738 (2026-11-27/28, after test_mutgate split; CI-mutgate-split,
# #6691). A split module's figure is its split wall time. A module not listed starts after these,
# biggest file first, and weighs 1.
SECONDS = {"test_mutgate": 524, "test_image": 481, "test_image_keeper": 442, "test_premerge": 376,
           "test_image_noexec": 130, "test_slice_inbox_slice": 96, "test_trusted_base": 57,
           "test_image_drivers": 55, "test_image_mor": 51, "test_image_dbus_reach": 48, "test_workflows": 45,
           "test_slice_boot": 40, "test_zz_cancel_stale": 40, "test_image_import_sweep": 32,
           "test_image_clerk_keys": 29, "test_record_merge": 29, "test_hostcheck": 28, "test_boot_net": 19,
           "test_image_imapconn": 19, "test_image_repro": 19, "test_unit_tests": 16, "test_ci_disk": 15,
           "test_premerge_records_merge": 15, "test_require_ran": 15, "test_image_static_elf": 13,
           "test_pins": 13, "test_image_wifidel": 12}
# git status and diff refresh the worktree's index under .git/index.lock as a side effect; two
# modules doing so at once in the shared worktree is a clash (tests/clash_audit.py). Without the
# optional lock, any write left there is a git command that changes the index: a real clash.
ENV = {**os.environ, "GIT_OPTIONAL_LOCKS": "0"}
# The OS boundary between a module and every trace stream (#5413). The runner and strace run as
# root; each module runs as a user of its own (user()), so the kernel refuses it every route to a
# stream: strace's and the runner's /proc entries, ptrace and signals (root's processes), another
# module's (another user's), and the trace directory (private(): only its owner enters it). The
# module's first step, under strace, is JOIN, a root sh that joins the module's stderr to its
# stdout and gives it /dev/null for stdin, then drop()'s setpriv, which takes the module's user
# with no new privileges (no setuid or file-capability program raises it again) before the module
# starts. So no process of the module ever holds strace's stderr, on which alone a fault is read
# (#5407), or its trace, and no site hook (.pth, sitecustomize, usercustomize) runs before the
# join. When an attempt ends, every process of the module's user is killed (sweep()).
JOIN = ["/bin/sh", "-c", 'command exec "$@" 0</dev/null 2>&1', "sh"]
GROUP = "agentos-tests"  # every module's user is in it, for the Go caches the modules share (go_dir())
LONG_POLE = 1.25
FLOOR = 60  # seconds: a module shorter than this never fails the long-pole check


def modules(root=ROOT):
    return sorted(p.stem for p in (root / "tests").glob("test*.py"))


def order(names, root=ROOT):
    """names longest first: SECONDS, then file size, then name."""
    return sorted(names, key=lambda m: (-SECONDS.get(m, 0), -size(m, root), m))


def shard(names, shards, index, root=ROOT):
    """The modules shard `index` of `shards` runs, in name order: each module, longest first (order()),
    goes to the shard with the least SECONDS so far (the lowest index on a tie), so every module is on
    exactly one shard whatever SECONDS says; stale or missing figures only balance the shards less well."""
    if not 0 <= index < shards:
        raise ValueError(f"shard {index} of {shards}: want 0 <= index < shards")
    load, out = [0] * shards, [[] for _ in range(shards)]
    for m in order(names, root):
        i = min(range(shards), key=lambda s: (load[s], s))
        load[i] += SECONDS.get(m, 1)
        out[i].append(m)
    return sorted(out[index])


def command(module, trace_dir, workers=None):
    if module in SPLIT:
        run = [sys.executable, "-c", "import runpy, sys; sys.argv.pop(0); runpy.run_path(sys.argv[0], run_name='__main__')",
               str(pathlib.Path(__file__).resolve()), "--split", module, "--workers", str(workers or os.cpu_count() or 1)]
    else:  # as `python -m unittest discover ...`
        run = [sys.executable, "-c", "import runpy, sys; runpy.run_module(sys.argv.pop(1), run_name='__main__', alter_sys=True)",
               "unittest", "discover", "-s", "tests", "-p", f"{module}.py", "-v"]
    return [*STRACE, "-o", str(pathlib.Path(trace_dir) / f"{module}.trace"), *JOIN, *drop(module), *run]


def user(module):
    """The name of the module's own user: ut-<module without test_>, or a hash where that is not a
    valid user name."""
    name = "ut-" + module.removeprefix("test_")
    if len(name) > 32 or not re.fullmatch(r"[a-z][a-z0-9_-]*", name):
        name = "ut-" + hashlib.sha256(module.encode()).hexdigest()[:20]
    return name


def drop(module):
    """setpriv's arguments that run the rest as the module's user and its groups, with no new
    privileges."""
    return ["setpriv", f"--reuid={user(module)}", f"--regid={user(module)}", "--init-groups", "--no-new-privs", "--"]


def sweep(module):
    """Kill every process of the module's user: kill(-1) as that user reaches its own processes only.
    Fails (CalledProcessError) if it cannot run as that user."""
    subprocess.run([*drop(module), sys.executable, "-I", "-c",
                    "import os\ntry: os.kill(-1, 9)\nexcept ProcessLookupError: pass"], check=True)


def _procs():
    """[(pid, state, ppid, real uid)] of every process, from /proc; one gone mid-read is left out."""
    found = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            fields = dict(line.split(":", 1) for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines()
                          if ":" in line)
        except OSError:
            continue
        found.append((int(pid), fields["State"].split()[0], int(fields["PPid"]), int(fields["Uid"].split()[0])))
    return found


def _children(pid):
    """Whether pid, one thread, has a child, a zombie one included: its /proc children list, or
    without one (a kernel built without CONFIG_PROC_CHILDREN) every process's parent."""
    try:
        return bool(pathlib.Path(f"/proc/{pid}/task/{pid}/children").read_text().split())
    except FileNotFoundError:
        return any(ppid == pid for _, _, ppid, _ in _procs())


def left(module):
    """The module's user's processes that have not ended (no zombie), each as `pid ['argv', ...]`
    (repr, so no line it prints can pass for the step's own)."""
    uid = pwd.getpwnam(user(module)).pw_uid
    found = []
    for pid, state, _, ruid in _procs():
        if ruid == uid and state not in "ZX":
            try:
                argv = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().decode("utf-8", "replace").split("\0")[:-1]
            except OSError:
                continue
            found.append(f"{pid} {argv!r}")
    return found


def scratch(trace_dir):
    """The run's other directory, next to the trace directory: each module's home, and the Go
    caches the modules share."""
    return pathlib.Path(str(pathlib.Path(trace_dir)) + ".run")


def go_dir(trace_dir):
    """GOCACHE and GOMODCACHE for every module: GROUP's, by a default ACL, so a file one module's
    go made the next one's go may use and replace (tests/clash_audit.py's shared())."""
    return scratch(trace_dir) / "go"


# Not passed to a module: the directories a tool keeps its own files in (XDG's, GOPATH), which
# name the runner's home and follow the module's HOME once unset; the runner's files for later steps
# (GITHUB_ENV and the like); and its runtime tokens.
UNSHARED = re.compile(r"XDG_\w+|GOPATH|GOENV|GITHUB_(?:ENV|PATH|OUTPUT|STATE|STEP_SUMMARY)|ACTIONS_\w+|\w*_TOKEN\w*")


def _runners(value):
    """Whether value names a path in the runner's home (ENV's HOME) other than the worktree or the
    job's temporary directory (RUNNER_TEMP: inputs such as the reference root): a tool's own
    directory there (NVM_DIR, a cache, a config) is the runner's, not the module's. PATH lists
    programs to run and is kept whole. Each path is matched with its .. and // resolved (#5450), every
    entry of a :-separated list is matched, and a relative one is taken from the worktree, where the
    module runs (#5484)."""
    home = _norm(ENV.get("HOME", ""))
    if not home:
        return False
    keep = [_norm(str(ROOT))] + ([_norm(ENV["RUNNER_TEMP"])] if ENV.get("RUNNER_TEMP") else [])
    for entry in value.split(":"):
        path = _norm(os.path.join(str(ROOT), entry))
        if (path == home or path.startswith(home + "/")) and not any(path == k or path.startswith(k + "/") for k in keep):
            return True
    return False


def _norm(path):
    """path with its .. and // resolved (normpath keeps a leading //, so that is collapsed first) and no
    trailing /, so "/" and "" are both ""."""
    return os.path.normpath(re.sub(r"^/+", "/", path)).rstrip("/") if path else ""


def env(module, trace_dir):
    """The module's environment: ENV, its own home, the shared Go caches, and git told the worktree,
    another user's, is safe to read (in command scope, which git takes for safe.directory)."""
    home = scratch(trace_dir) / "home" / module
    n = int(ENV.get("GIT_CONFIG_COUNT", 0))
    return {**{k: v for k, v in ENV.items() if not UNSHARED.match(k) and (k == "PATH" or not _runners(v))}, "HOME": str(home), "USER": user(module), "LOGNAME": user(module),
            "GOCACHE": str(go_dir(trace_dir) / "build"), "GOMODCACHE": str(go_dir(trace_dir) / "mod"),
            "GIT_CONFIG_COUNT": str(n + 1), f"GIT_CONFIG_KEY_{n}": "safe.directory", f"GIT_CONFIG_VALUE_{n}": str(ROOT)}


def _owner():
    """(uid, gid) of whoever ran the runner: sudo's caller, else root."""
    return int(os.environ.get("SUDO_UID", 0)), int(os.environ.get("SUDO_GID", 0))


def private(trace_dir, owner=None, others=None):
    """Make trace_dir, which must not exist, mode 0700 and owned by owner, and fail (OSError naming
    the directory) unless every directory above it is owned by root or owner and writable by no
    other user: a module may then neither enter it nor move it or any directory above it. others:
    the gids of the modules' groups."""
    uid, gid = owner or _owner()
    d = pathlib.Path(os.path.abspath(trace_dir))
    try:
        os.mkdir(d, 0o700)
    except FileExistsError:
        raise OSError(f"{d} exists: the trace directory must be new, so nothing in it predates the run") from None
    os.chown(d, uid, gid)
    os.chmod(d, 0o700)
    others = set(others or ())
    for a in d.parents:
        st = os.lstat(a)
        if not stat.S_ISDIR(st.st_mode):
            raise OSError(f"{a} is not a directory: a link above the trace directory may be swapped")
        if st.st_uid not in (0, uid):
            raise OSError(f"{a} is owned by uid {st.st_uid}: only root or uid {uid} may own a directory above "
                          f"the trace directory")
        sticky = st.st_mode & stat.S_ISVTX
        if not sticky and (st.st_mode & stat.S_IWOTH or st.st_mode & stat.S_IWGRP and st.st_gid in others):
            raise OSError(f"{a} is writable by other users: a module could move the trace directory")
    return d


def prepare(names, trace_dir):
    """As root: make GROUP and each module's user (a system user, its own group, no login or home
    in /etc/passwd), the trace directory (private()), and the scratch directory: a home per module
    that only its user enters, and the shared Go directory. Fails, naming the cause, unless each
    user can read the repository."""
    if os.geteuid() != 0:
        raise OSError("run as root (sudo -E env PATH=\"$PATH\" python3 tools/unit_tests.py DIR): each module runs "
                      "as a user of its own, and strace as root, so no module can reach a trace (#5413)")
    if subprocess.run(["getent", "group", GROUP], stdout=subprocess.DEVNULL).returncode:
        subprocess.run(["groupadd", "--system", GROUP], check=True)
    for m in names:
        if subprocess.run(["getent", "passwd", user(m)], stdout=subprocess.DEVNULL).returncode:
            subprocess.run(["useradd", "--system", "--user-group", "--groups", GROUP, "--no-create-home",
                            "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", user(m)], check=True)
    gids = {grp.getgrnam(GROUP).gr_gid} | {pwd.getpwnam(user(m)).pw_gid for m in names}
    private(trace_dir, others=gids)
    run = scratch(trace_dir)
    shutil.rmtree(run, ignore_errors=True)
    os.mkdir(run, 0o711)
    os.mkdir(run / "home", 0o711)
    for m in names:
        sweep(m)  # nothing of an earlier run of this user goes on into this one
        home = run / "home" / m
        os.mkdir(home, 0o700)
        os.chown(home, pwd.getpwnam(user(m)).pw_uid, pwd.getpwnam(user(m)).pw_gid)
    go = go_dir(trace_dir)
    os.mkdir(go, 0o2770)
    os.chown(go, 0, grp.getgrnam(GROUP).gr_gid)
    os.chmod(go, 0o2770)
    subprocess.run(["setfacl", "-m", f"g:{GROUP}:rwx,d:g:{GROUP}:rwx,d:m::rwx", str(go)], check=True)
    for m in names[:1]:
        probe = subprocess.run([*drop(m), "test", "-r", str(ROOT / "tools" / "unit_tests.py")], env=env(m, trace_dir))
        if probe.returncode:
            raise OSError(f"{user(m)} cannot read {ROOT}: give each directory above it search permission for "
                          f"other users (chmod o+x; ci.yml does so for $HOME)")


class _Claimed(unittest.TestSuite):
    """The tests this worker claims, one at a time, from a counter all workers share. TestSuite.run
    still sets up and tears down each class and module around the tests it is handed."""
    _cleanup = False  # run() would otherwise blank _tests[index], which this suite does not hold

    def __init__(self, tests, counter, ran, parts):
        super().__init__()
        self.all, self.counter, self.ran, self.parts = tests, counter, ran, parts

    def __iter__(self):
        # A part's time runs from handing out its test to handing out the next, or to the end of
        # run(): the test, its class and module setup if this worker had not set them up, the
        # previous class's teardown, and for the worker's last part its final class and module
        # teardown.
        while True:
            with self.counter.get_lock():
                i = self.counter.value
                self.counter.value += 1
            if i >= len(self.all):
                return
            self._close()
            self.ran.append(i)
            self.start = time.monotonic()
            yield self.all[i]

    def _close(self):
        if self.ran:
            self.parts[self.ran[-1]] = time.monotonic() - self.start

    def run(self, result, debug=False):
        try:
            return super().run(result, debug)
        finally:
            self._close()


def _flatten(suite):
    for t in suite:
        if isinstance(t, unittest.TestSuite):
            yield from _flatten(t)
        else:
            yield t


class _Streamed(unittest.TextTestResult):
    """A worker's result that also puts each failed test's verdict on the shared stdout as the test
    ends, in one write so the line stays whole: the worker's buffered report reaches the parent only
    when the worker ends, and a run strace cuts before then must still show the failure (#5358)."""

    def _now(self, test, verdict):
        os.write(1, f"\n{test.id()} ... {verdict}\n".encode("utf-8", "replace"))

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._now(test, "FAIL")

    def addError(self, test, err):
        super().addError(test, err)
        self._now(test, "ERROR")

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self._now(test, "unexpected success")

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            self._now(subtest, "FAIL" if issubclass(err[0], test.failureException) else "ERROR")


def _worker(tests, counter, conn):
    out, ran, parts = io.StringIO(), [], {}
    runner = unittest.TextTestRunner(stream=out, verbosity=2, resultclass=_Streamed)
    ok = runner.run(_Claimed(tests, counter, ran, parts)).wasSuccessful()
    conn.send((ran, ok, out.getvalue(), parts))
    conn.close()


def split(module, workers, write=sys.stdout.write):
    """Run tests/<module>.py, loaded as `unittest discover -s tests` loads it, across `workers`
    forked processes. 0 only if every test ran exactly once and passed."""
    tests = list(_flatten(unittest.defaultTestLoader.discover("tests", pattern=f"{module}.py")))
    if not tests:
        write(f"{module}: no tests found\n")
        return 1
    ctx = multiprocessing.get_context("fork")  # workers inherit the loaded tests
    counter = ctx.Value("q", 0)
    sys.stdout.flush()
    sys.stderr.flush()
    procs = {}
    for _ in range(max(1, min(workers, len(tests)))):
        recv, send = ctx.Pipe(duplex=False)
        p = ctx.Process(target=_worker, args=(tests, counter, send))
        p.start()
        send.close()
        procs[recv] = p
    got = {}
    pending = list(procs)
    while pending:
        for conn in multiprocessing.connection.wait(pending):
            pending.remove(conn)
            try:
                got[conn] = conn.recv()
            except EOFError:  # the worker died before it reported
                pass
    for p in procs.values():
        p.join()
    lost = sum(1 for conn, p in procs.items() if conn not in got or p.exitcode != 0)
    reports = list(got.values())
    ran = sorted(i for r in reports for i in r[0])
    for k, (_, _, out, _) in enumerate(reports, 1):
        write(f"--- {module} worker {k} of {len(procs)} ---\n{out}")
    missing = len(tests) - len(set(ran))
    write(f"{module}: {len(ran)} of {len(tests)} tests run across {len(procs)} workers"
          f"{f', {lost} worker(s) lost' if lost else ''}{f', {missing} not run' if missing else ''}\n")
    parts = {i: secs for r in reports for i, secs in r[3].items()}
    if parts:
        i = max(parts, key=parts.get)
        write(f"{module}: slowest part {parts[i]:.3f}s {tests[i].id()}\n")
    return 0 if not lost and ran == list(range(len(tests))) and all(r[1] for r in reports) else 1


# strace's own failure, not a test's: "strace: ptrace(PTRACE_LISTEN,pid:N,sig:0): Input/output
# error" (#5258, #5355; tools/depaudit.py's STRACE_FAULT). strace then stops tracing, the run is cut
# and its trace is partial, so the attempt has no verdict, whatever strace's exit status. Read on
# strace's own stderr only (JOIN), so a test's output never matches it (#5407). Both sightings
# cut test_mutgate in or after a test whose code kills a traced process group (tools/mutgate.py
# watch(): os.killpg SIGKILL), the likely trigger of strace's race.
STRACE_FAULT = re.compile(r"(?m)^strace: .*(?:Input/output error|PTRACE_)")
# A failed test in the output so far (failed_test()), failing closed: a match only stops a rerun.
# unittest's -v verdict follows the test's ` ... ` line, or a bare line or a child's partial line when
# the test printed, so a line ending FAIL, ERROR or unexpected success is a failed test unless a bare
# passing verdict follows it before the next ` ... ` line: then it was the test's own output, such as
# a go test's FAIL (#6574). The run's failure summary always counts.
FAILING = re.compile(r"(?:FAIL|ERROR|unexpected success)$")
PASSING = re.compile(r"ok|skipped '.*'|expected failure")
SUMMARY = re.compile(r"(?m)^(?:FAIL|ERROR): |^FAILED \(")


def failed_test(out):
    """Whether out, a module's -v output so far, shows a failed test (FAILING)."""
    if SUMMARY.search(out):
        return True
    pending = False  # a failing line not yet followed by a passing verdict in its test
    for line in out.split("\n"):
        line = line.rstrip("\r")
        if " ... " in line:  # the next test (or subtest) starts: the last one's verdict stands
            if pending:
                return True
            line = line.rsplit(" ... ", 1)[1]
        if FAILING.search(line):
            pending = True
        elif PASSING.fullmatch(line):
            pending = False
    return pending
RERAN = "the module reruns whole into a fresh trace"
# A module strace faults on runs once more, whole, into a fresh trace. Two, so at most one attempt
# is cut and kept (CUT): a cut trace ends mid-line, so a second one could not follow it whole.
STRACE_ATTEMPTS = 2
CUT = ".trace.cut"  # a cut attempt's trace: not `*.trace`, the one finished trace per module


HELD_POLL = 0.2  # seconds between looks for a process of the module holding strace (attempt())


def attempt(cmd, root=ROOT, environ=None, module=None):
    """(rc, output, strace's own stderr, held) of one traced run, started in its own session. When strace
    ends, whatever is left of that session's process group is killed before this returns, so
    nothing of the run goes on into the next one (#5364). strace's pid, and so the group id, stays held until the
    group is killed: it is reaped only after. Output goes to files, not pipes, so a process that
    keeps a copy of one cannot hold the run open.
    held (#5475): strace -f ends only when every process it traces has, so with module given, any
    process of the module's user still running once strace has no child left (the module's first
    process has ended: it is strace's only child) holds the run. Each is listed in held and killed
    (sweep()), so strace ends. Its processes are looked for before strace's children (a process of
    the module's user then shows the first process had started), and listed from a look after, so
    each listed outlived the first process."""
    held = []
    with tempfile.TemporaryFile() as log, tempfile.TemporaryFile() as err:
        p = subprocess.Popen(cmd, cwd=root, stdin=subprocess.DEVNULL, env=ENV if environ is None else environ, stdout=log,
                             stderr=err, start_new_session=True)
        try:
            if module is not None:
                pidfd = os.pidfd_open(p.pid)
                try:
                    while not select.select([pidfd], [], [], HELD_POLL)[0]:
                        if _children(p.pid):
                            continue
                        if left(module) and not _children(p.pid):  # looked for first: see held
                            found = left(module)
                            held += [f for f in found if f not in held]
                            if found:
                                sweep(module)
                finally:
                    os.close(pidfd)
            os.waitid(os.P_PID, p.pid, os.WEXITED | os.WNOWAIT)
        finally:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
        log.seek(0)
        err.seek(0)
        return p.returncode, log.read().decode("utf-8", "replace"), err.read().decode("utf-8", "replace"), held


def run_one(module, trace_dir, root=ROOT):
    """(module, rc, seconds, output). An attempt that strace cut short (STRACE_FAULT on strace's
    own stderr, which follows the module's output in the log) reruns the module whole, and strace
    -o rewrites its trace, so the trace kept is the passing attempt's; the cut attempt's trace is
    kept as <module>.trace.cut, for records_audit.py and clash_audit.py (each sees every attempt). A cut attempt
    that already showed a failing test fails the module and is not rerun, and a module strace cuts
    on every attempt fails. An attempt that held strace (attempt()'s held) fails the module, naming
    what it left running, and is not rerun either."""
    start, outs = time.monotonic(), []
    trace = pathlib.Path(trace_dir) / f"{module}.trace"
    cut = trace.with_name(module + CUT)
    cut.unlink(missing_ok=True)  # one left by an earlier run in this directory is not this run's
    for n in range(1, STRACE_ATTEMPTS + 1):
        try:
            rc, out, err, held = attempt(command(module, trace_dir), root, env(module, trace_dir), module)
        finally:
            sweep(module)  # nothing of this attempt goes on, in or out of its session
        failed = failed_test(out)
        if err:  # strace's own lines, after the module's, on a line of their own
            out += ("\n" if out and not out.endswith("\n") else "") + err
        if held:
            rc = rc or 1
            out += (("\n" if out and not out.endswith("\n") else "") + f"unit_tests: {module} left {len(held)} "
                    f"process(es) running after its first process ended, which held strace -f open; killed, and the "
                    f"module fails (#5475):\n" + "".join(f"  {h}\n" for h in held))
        if not STRACE_FAULT.search(err):
            outs.append(out)
            break
        rc = rc or 1
        last = failed or held or n == STRACE_ATTEMPTS
        outs.append(f"{out}\nunit_tests: strace failed itself on attempt {n} of {STRACE_ATTEMPTS}, so the "
                    f"run and its trace are cut short; "
                    + ("a test had already failed, so the module fails without a rerun\n" if failed else
                       "it had left a process running, so the module fails without a rerun\n" if held else
                       "the module fails\n" if last else RERAN + "\n"))
        if last:
            break
        if trace.exists():  # the one cut attempt's trace (STRACE_ATTEMPTS)
            trace.replace(cut)
    return module, rc, time.monotonic() - start, "".join(outs)


def size(module, root=ROOT):
    try:
        return (root / "tests" / f"{module}.py").stat().st_size
    except OSError:
        return 0


def run(names, trace_dir, jobs, runner=run_one, progress=lambda line: print(line, end="", flush=True),
        lanes=None):
    """Run names (SERIAL ones last, one at a time) and return {module: (rc, seconds, output)}.
    lanes, if given, gets [(worker, module)] in finishing order."""
    pooled = order(m for m in names if m not in SERIAL)
    results = {}
    lock = threading.Lock()
    lanes = [] if lanes is None else lanes

    def done(module, rc, secs, out, lane):
        with lock:
            results[module] = (rc, secs, out)
            lanes.append((lane, module))
            progress(f"{len(results)}/{len(names)} {module} {'ok' if rc == 0 else 'FAILED'} {secs:.0f}s\n")

    def pooled_run(module):
        done(*runner(module, trace_dir), threading.current_thread().name)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        for f in concurrent.futures.as_completed([pool.submit(pooled_run, m) for m in pooled]):
            f.result()
    for m in names:
        if m in SERIAL:
            done(*runner(m, trace_dir), "serial")
    return results


def critical_path(results, lanes):
    """The pool worker whose modules took longest in all, then the SERIAL ones: [(module, seconds)]."""
    per = {}
    for lane, m in lanes:
        if lane != "serial":
            per.setdefault(lane, []).append(m)
    worst = max(per.values(), key=lambda ms: sum(results[m][1] for m in ms), default=[])
    return [(m, results[m][1]) for m in worst + [m for lane, m in lanes if lane == "serial"]]


def slowest_part(module, out):
    """(seconds, test id) from a split run's last line, or None if it did not print one."""
    lines = out.splitlines()
    m = re.fullmatch(rf"{re.escape(module)}: slowest part (\d+\.\d+)s (\S+)", lines[-1] if lines else "")
    return (float(m.group(1)), m.group(2)) if m else None


def long_pole(results, jobs, split=None):
    """(module, seconds, ideal, part) for the longest unit if it is over LONG_POLE times the ideal
    step (all modules' time over jobs) and over FLOOR. A unit is a module, or for one in split, its
    slowest part: part is then (seconds, test id), or None if the run named none (its whole time
    counts)."""
    split = SPLIT if split is None else split
    if not results:
        return None
    units = {}
    for m, (_, secs, out) in results.items():
        part = slowest_part(m, out) if m in split else None
        units[m] = (part[0] if part else secs, part)
    m = max(units, key=lambda m: units[m][0])
    secs, part = units[m]
    ideal = sum(r[1] for r in results.values()) / max(1, jobs)
    return (m, secs, ideal, part) if secs > FLOOR and secs > LONG_POLE * ideal else None


def report(names, results, write=sys.stdout.write, jobs=1, lanes=(), wall=None, split=None, logs=True, pole=True):
    """logs: print each module's output (a shard's run; --combine's shards printed theirs). pole: apply the
    long-pole check (left to --combine for a shard, whose share of the modules is not the run's)."""
    split = SPLIT if split is None else split
    failed = [m for m in names if m not in results or results[m][0] != 0]
    for m in names if logs else ():
        rc, secs, out = results.get(m, (None, 0.0, "did not run\n"))
        write(f"::group::{m} ({'ok' if rc == 0 else 'FAILED'}, {secs:.0f}s)\n{out}::endgroup::\n")
    write("module times, slowest first:\n")
    for m in sorted(results, key=lambda m: -results[m][1]):
        part = slowest_part(m, results[m][2]) if m in split else None
        write(f"  {results[m][1]:7.1f}s  {m}{'  FAILED' if m in failed else ''}"
              + (f"  (split; slowest part {part[0]:.1f}s, {part[1]})" if part else "") + "\n")
    total = sum(r[1] for r in results.values())
    path = critical_path(results, lanes)
    write(f"{total:.0f}s of tests over {jobs} jobs: {total / max(1, jobs):.0f}s ideal"
          + (f", {wall:.0f}s wall" if wall is not None else "") + "\n")
    write(f"critical path {sum(s for _, s in path):.0f}s: " + ", ".join(f"{m} {s:.0f}s" for m, s in path) + "\n")
    for m in failed:
        write(f"::error::{m} failed\n")
    pole = long_pole(results, jobs, split) if pole else None
    if pole and pole[0] in split and pole[3]:
        write(f"::error::{pole[0]} is already split (tools/unit_tests.py SPLIT): its slowest part, {pole[3][1]}, "
              f"took {pole[1]:.0f}s, over {LONG_POLE} times the step's ideal {pole[2]:.0f}s. It is at its split "
              f"limit: a part is the test plus any class or module setup and teardown its worker ran around it, "
              f"so shorten that test or that setup or teardown, or break the test into smaller ones\n")
    elif pole and pole[0] in split:
        write(f"::error::{pole[0]} is already split (tools/unit_tests.py SPLIT), but its run gave no slowest part "
              f"(it stopped before its last line: see its log above), so its whole time counts: {pole[1]:.0f}s, "
              f"over {LONG_POLE} times the step's ideal {pole[2]:.0f}s\n")
    elif pole and RERAN in results[pole[0]][2]:
        write(f"::error::{pole[0]} took {pole[1]:.0f}s, over {LONG_POLE} times the step's ideal {pole[2]:.0f}s, "
              f"counting the run strace cut short and its rerun (see its log above)\n")
    elif pole:
        write(f"::error::{pole[0]} took {pole[1]:.0f}s, over {LONG_POLE} times the step's ideal {pole[2]:.0f}s: "
              f"split it (tools/unit_tests.py SPLIT)\n")
    return 1 if failed or pole else 0


def shard_file(trace_dir, index):
    return pathlib.Path(trace_dir) / f"shard-{index}.json"


def combine(trace_dir, write=sys.stdout.write, root=ROOT):
    """Every shard's shard-<I>.json in trace_dir as one run: 1 unless the files are shards 0..N-1 of one N,
    each ran exactly shard()'s modules for its index, and report() passes on all modules together."""
    shards, problems, results, walls, lanes = {}, [], {}, {}, {}
    for f in sorted(pathlib.Path(trace_dir).glob("shard-*.json")):
        try:
            data = json.loads(f.read_text())
            shards[f.name] = (int(data["shards"]), int(data["index"]), int(data["jobs"]), float(data["wall"]),
                              {str(m): (int(r[0]), float(r[1]), str(r[2])) for m, r in data["results"].items()},
                              [(str(a), str(b)) for a, b in data["lanes"]])
        except (OSError, ValueError, KeyError, TypeError, IndexError) as e:
            problems.append(f"{f.name} is not a shard's results: {e!r}")
    names = modules(root)
    counts = {n for n, *_ in shards.values()}
    if len(counts) != 1:
        problems.append(f"the shards' files name {sorted(counts) or 'no'} shard counts; want one")
    else:
        n = counts.pop()
        got = sorted(i for _, i, *_ in shards.values())
        if got != list(range(n)):
            problems.append(f"shards {got} reported; want each of 0..{n - 1} once")
        for name, (_, i, jobs, wall, res, ln) in sorted(shards.items()):
            if name != shard_file("", i).name:
                problems.append(f"{name} holds shard {i}")
            want = shard(names, n, i, root) if 0 <= i < n else []
            if sorted(res) != want:
                problems.append(f"shard {i} ran {sorted(set(res) - set(want)) or 'nothing'} beyond, and not "
                                f"{sorted(set(want) - set(res)) or 'nothing'} of, the modules shard() gives it")
            walls[i] = wall
            results.update((m, r) for m, r in res.items() if m in want)
            lanes[i] = [(a, b) for a, b in ln if b in want]
    jobs = max((j for _, _, j, *_ in shards.values()), default=1)
    for p in problems:
        write(f"::error::{p}\n")
    write("".join(f"shard {i}: {walls[i]:.0f}s wall\n" for i in sorted(walls)))
    slowest = max(walls, key=walls.get, default=None)  # the critical path is the slowest shard's
    if slowest is not None:
        write(f"the slowest shard is shard {slowest}\n")
    rc = report(names, results, write, jobs=jobs, lanes=lanes.get(slowest, ()), wall=walls.get(slowest), logs=False)
    return 1 if problems or rc else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("trace_dir", nargs="?")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--split", metavar="MODULE", help="run one module's tests across --workers processes")
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--shards", type=int, help="with --index: run only shard()'s modules for that shard")
    ap.add_argument("--index", type=int)
    ap.add_argument("--combine", metavar="TRACE_DIR", help="check every shard's results as one run")
    args = ap.parse_args(argv)
    if args.split:
        return split(args.split, args.workers)
    if args.combine:
        return combine(args.combine)
    if not args.trace_dir:
        ap.error("TRACE_DIR is required")
    sharded = args.shards is not None or args.index is not None
    if sharded and (args.shards is None or args.index is None or not 0 <= args.index < args.shards):
        ap.error("--shards N and --index I go together, with 0 <= I < N")
    names = shard(modules(), args.shards, args.index) if sharded else modules()
    try:
        prepare(names, args.trace_dir)
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"::error::{e}")
        return 1
    lanes = []
    start = time.monotonic()
    try:
        results = run(names, args.trace_dir, args.jobs, lanes=lanes)
    finally:
        shutil.rmtree(scratch(args.trace_dir), ignore_errors=True)
    wall = time.monotonic() - start
    if sharded:
        shard_file(args.trace_dir, args.index).write_text(json.dumps(
            {"shards": args.shards, "index": args.index, "jobs": args.jobs, "wall": wall,
             "results": {m: list(r) for m, r in results.items()}, "lanes": lanes}))
    return report(names, results, jobs=args.jobs, lanes=lanes, wall=wall, pole=not sharded)


if __name__ == "__main__":
    sys.exit(main())
