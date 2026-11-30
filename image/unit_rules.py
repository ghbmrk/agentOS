#!/usr/bin/env python3
"""The files each unit of a built tree loads, as the tree's own systemd reads them, for the unit-rule
lint (#4677, Mark's option A on #4698).

Which file is a unit's, which drop-ins apply and in what order, which name is an alias and which
file a link or a mask hides are systemd's to decide, and two review rounds on #4737 each found
another place a hand-written copy of its precedence went wrong. So this file decides none of it. It
boots the tree's own /usr/lib/systemd/systemd as PID 1 of a container namespace (offline_systemd.Manager: its own
mount, PID, network and cgroup namespaces, over an overlay of the tree, starting nothing), so its generators run and their output stays readable. It then asks that manager, over
its private bus with the runner's own systemctl, for each unit name the tree's unit directories
hold: `systemctl show -p Id,Names,LoadState,FragmentPath,DropInPaths`. That is a structured reply
of one block per name, never a dump of unit values (#4779 Security 1: an Environment= value can
hold newlines). Unit names cannot hold a space or a control byte, and every name in a unit or
drop-in directory is held to SAFE first, so no path in the reply can either; each path is then
checked to be one the tree holds.

What it adds is attribution: whether a file's lines are a package's or ours. A file is a package's
only when it is byte-identical to one a package installed (dpkg's md5sums and conffiles, which
mkosi.postinst copies out), keyed by its path resolved through the merged-/usr top links alone,
and no link brings it in. A link is ours, because no package database lists a link's target: a
unit file, drop-in or drop-in directory reached through a link is ours. One link is not: a
unit-directory entry whose own target, resolved in the tree with its last component unfollowed, is
an entry of a unit directory is an alias, and keeps that entry's provenance. The rules themselves,
and what a package's lines may do, are broker/kernel/privfile's (unitCheck.unit, builtUnits): this
prints records, it judges nothing.

A drop-in of ours is also printed alone, to be read in the worst context (unitCheck.unit: as a root
unit's, with no line that changes how unseen lines read), wherever a unit the tree does not list may
read it. systemd (dropin.c unit_file_find_dirs) reads a directory for other names only through a
template or a name whose part before the @ or the type ends in -, so every drop-in of ours in a
shared directory (type-wide, a-.service.d, x@.service.d, a-@i.service.d) is printed alone,
whatever loaded. One in any other directory is read only by the unit of that name, so it is
printed alone only when no unit loads under that name. So is each file of ours in a unit that did
not finish loading as the lint's instance (bad-setting), which may stop before its drop-ins while an
instance under another name does not (a unit under any other name loads as it would at boot). A lint
instance in error (systemd could not read its template's files) fails the run, and so does a
generator that failed: either hides files a boot reads. A name masked or in error is taken not to
load at boot, which holds only for units no generator writes, or while the generators' output in the
container matches a boot's. /etc/fstab is printed whole when it is ours; the units its generator
writes are read like any other.

Root's user manager (user@0.service, which a root login starts) runs its units as root too, so once the
system manager's records are taken the tree's systemd --user is started in the same container as uid 0
(offline_systemd.UserManager), and its units, from the directories its own UnitPath names, are printed the
same way, each marked user (#6002). So are the system and user managers' configuration files of ours
(manager_confs), the env files an EnvironmentFile= line of ours names, as the tree holds them at boot
(env_files), and each env file of ours a package's EnvironmentFile= line names (env_files' second map, #6312).
Every EnvironmentFile= must name a fixed path that only root writes at boot (env_path_refusal, #6474).

Usage (as root): unit_rules.py OUT VERSION prints build OUT's records as JSON; --control OUT VERSION
prints them with CONTROL planted, which the lint must refuse; --fixture ROOT PACKAGED prints a fixture
tree's records under the runner's systemd, with ROOT/usr over the runner's /usr (its unit directories
hidden) and PACKAGED a file listing, one per line, the tree's files that count as a package's, and as
"listed PATH" a path a package lists that the tree no longer holds as installed.
"""
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import offline_systemd  # noqa: E402


def _finalize():
    """mkosi.finalize as a module: its tmpfiles_lines, tmpfiles_words and config_lines are the image's one
    reading of tmpfiles.d lines and unit files (#6495), so this lint reads them as the build check does."""
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("agentos_finalize", str(HERE / "mkosi" / "mkosi.finalize"))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


FINALIZE = _finalize()
tmpfiles_words = FINALIZE.tmpfiles_words

INSTANCE = "agentos-unit-lint"
# The system manager's unit directories (systemd path-lookup.c, v255 to v257), highest first. A
# directory missed here makes an alias into it read as a link of ours, which holds more, never less.
UNIT_DIRS = ("/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient",
             "/run/systemd/generator.early", "/etc/systemd/system", "/etc/systemd/system.attached",
             "/run/systemd/system", "/run/systemd/system.attached", "/run/systemd/generator",
             "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
             "/run/systemd/generator.late")
# Every type whose units load a unit file or drop-in (unit_load_fragment_and_dropin; .device too, #5507).
# .scope does not: scope_load refuses any unit not made at runtime, so no file of the tree loads one.
TYPES = (".service", ".socket", ".device", ".mount", ".swap", ".target", ".path", ".timer", ".slice", ".automount")
DEP_DIRS = (".wants", ".requires", ".upholds")
# Every name in a unit directory, a drop-in directory or a dependency directory: the bytes a unit
# name may hold (unit-name.c) and a drop-in's. A name with any other byte (a space, a newline) could
# not be told apart in systemctl's reply, so the tree is refused.
SAFE = re.compile(r"[A-Za-z0-9:_.@\\+-]+\Z")
PROPS = ("Id", "Names", "LoadState", "FragmentPath", "DropInPaths", "Triggers", "TriggeredBy")
# systemd will not start a bad-setting or error unit, but its files are held as a loaded one's: stricter.
STATES = ("loaded", "bad-setting", "error", "masked", "not-found")
# Every template is loaded as one instance of each instance name the tree holds (so a-@i.service.d is
# read with every a-x@i that reads it), and as the lint's own instance (INSTANCE), which no file in the
# tree may name (safe()), so it loads from the template's files alone, as an instance a boot starts
# under any other name does. Its drop-ins are printed alone besides (shared()), so whether it loads
# decides nothing.
# The top links of a merged /usr: the only links a dpkg path may be resolved through.
MERGED = {"/bin", "/sbin", "/lib", "/lib64"}
# A drop-in of ours on a packaged root unit that no package's socket feeds (systemd's own oneshot), so the
# Environment= rule refuses it rather than the fed-service one (#5072: journald, fed by its sockets, was
# refused first): the lint must refuse it, or a pass of the built tree means nothing (#4677 Security R-1).
# The same drop-in on root's user manager's unit of that name (systemd ships both) shows its units reach the
# lint too (#6002). CONTROL_WANT holds one refusal per line, each of which the lint must give.
CONTROL_TEXT = "[Service]\nEnvironment=LD_PRELOAD=/var/lib/agentos-x/x.so\n"
CONTROL = {"etc/systemd/%s/systemd-tmpfiles-setup.service.d/zz-agentos-unit-control.conf" % d: CONTROL_TEXT
           for d in ("system", "user")}
CONTROL_WANT = "\n".join((
    'etc/systemd/system/systemd-tmpfiles-setup.service.d/zz-agentos-unit-control.conf: Environment=LD_PRELOAD'
    '=/var/lib/agentos-x/x.so: variable "LD_PRELOAD"',
    "root's user manager: systemd-tmpfiles-setup.service: etc/systemd/user/systemd-tmpfiles-setup.service.d/"
    'zz-agentos-unit-control.conf: Environment=LD_PRELOAD=/var/lib/agentos-x/x.so: variable "LD_PRELOAD"'))


class View:
    """A tree at ROOT (optionally with USR as its /usr), every path absolute in the tree, links
    resolved in it, never on the runner: each public reader (lstat, kind, entries, text, data, readlink)
    resolves every component of its path through resolve() first. Only four calls touch the host, each
    at a path resolve() gave and _lstat found, so no tree link is left in its directory: _lstat, _list,
    _readlink and data()'s os.open (O_NOFOLLOW) (#5703)."""

    def __init__(self, root, usr=None):
        self.root, self.usr = str(root), usr and str(usr)

    def host(self, p):
        if self.usr and (p == "/usr" or p.startswith("/usr/")):
            return self.usr + p[4:]
        return self.root + p

    def _lstat(self, q):
        """The lstat of Q, a path resolve() gave, so no tree link is left in its directory."""
        try:
            return os.lstat(self.host(q))
        except (FileNotFoundError, NotADirectoryError):
            return None

    def _list(self, q):
        """The names in Q, a path resolve() gave with its last component followed."""
        if self._lstat(q) is None:
            return []
        try:
            return sorted(os.listdir(self.host(q)))
        except (FileNotFoundError, NotADirectoryError):
            return []

    def _readlink(self, q):
        """The target of Q, a link at a path resolve() gave."""
        return os.readlink(self.host(q))

    def resolve(self, p, last=True):
        """(p resolved in the tree, [each link followed]). A link's target, absolute or not, is read in
        the tree, and .. stops at its root; from the first missing component on, p is kept as given.
        With last False, p's own last component is not followed. Every component the walk steps on goes
        through _lstat first, so a subclass that refuses a path there refuses every walk onto it."""
        links, done, rest = [], "/", [c for c in p.split("/") if c]
        while rest:
            c = rest.pop(0)
            if c == ".":
                continue
            if c == "..":
                done = os.path.dirname(done)
                continue
            nxt = os.path.join(done, c)
            st = self._lstat(nxt)
            if st is None:
                return os.path.join(nxt, *rest), links
            if not (st.st_mode & 0o170000 == 0o120000) or (not last and not rest):
                done = nxt
                continue
            links.append(nxt)
            if len(links) > 40:
                raise SystemExit("unit rules: %s: more than 40 links" % p)
            t = self._readlink(nxt)
            if t.startswith("/"):
                done = "/"
            rest = [x for x in t.split("/") if x] + rest
        return done, links

    def lstat(self, p):
        return self._lstat(self.resolve(p, last=False)[0])

    def entries(self, d):
        return self._list(self.resolve(d)[0])

    def kind(self, p):
        st = self.lstat(p)
        return st and st.st_mode & 0o170000

    def readlink(self, p):
        """P's own link target, None when P is not a link (its directory resolved in the tree)."""
        q = self.resolve(p, last=False)[0]
        st = self._lstat(q)
        return self._readlink(q) if st and st.st_mode & 0o170000 == 0o120000 else None

    def data(self, p):
        """P's bytes, P's directory resolved in the tree; a link at P itself is refused (O_NOFOLLOW)."""
        q = self.resolve(p, last=False)[0]
        if self._lstat(q) is None:
            raise FileNotFoundError(p)
        fd = os.open(self.host(q), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            return f.read()

    def text(self, p):
        return self.data(p).decode("utf-8", "surrogateescape")


# #5703: what is mounted over the tree before systemd-tmpfiles-setup runs, so nothing the tree holds there
# is boot state. systemd's mount_table (src/shared/mount-setup.c, v255 to v257) mounts every API file
# system at or under /proc, /sys, /dev or /run; tmp.mount mounts /tmp (its 50-agentos-noexec.conf
# drop-in). Nothing rests on the list being whole (package .mount units may add more): a mount it
# misses leaves a tree link that is not there at boot in the records, or fails the run (tmpfiles_lines,
# tmpfiles_links), never drops a link. boot_links resolves every link at a MountView over BootView.
BOOT_MOUNTS = ("/dev", "/proc", "/sys", "/run", "/tmp")


class BootView(View):
    """VIEW as the box finds it when systemd-tmpfiles runs: each of BOOT_MOUNTS is a directory holding
    nothing, whatever the tree has there (the run's container mounts its own /run too, but a reader
    called on a plain tree must not read the tree's mounts as boot state). The hiding sits in the host
    primitives, so every path, however its links lead there, is hidden once it resolves under one."""

    def __init__(self, view):
        super().__init__(view.root, view.usr)

    @staticmethod
    def hidden(p):
        return any(p.startswith(m + "/") for m in BOOT_MOUNTS)

    def _lstat(self, q):
        if q in BOOT_MOUNTS:
            return super()._lstat("/")  # a directory, as the mount is, whatever the tree has there
        return None if self.hidden(q) else super()._lstat(q)

    def _list(self, q):
        return [] if self.hidden(q) or q in BOOT_MOUNTS else super()._list(q)


def unit_dirs(view, top=UNIT_DIRS):
    """Each unit directory (TOP: UNIT_DIRS, or a user manager's UnitPath) as resolved in the tree, once, in
    TOP's order."""
    out = []
    for d in top:
        r, _ = view.resolve(d)
        if view.kind(r) == 0o040000 and r not in out:
            out.append(r)
    return out


def safe(name, where):
    if not SAFE.match(name):
        raise SystemExit("unit rules: %s/%r: a name with a byte outside [A-Za-z0-9:_.@\\+-], which "
                         "systemctl's reply could not carry unambiguously" % (where, name))
    if "@" + INSTANCE + "." in name:
        raise SystemExit("unit rules: %s/%s: a name of the lint's own instance, which stands for every "
                         "instance a boot may start, so no file may be its own" % (where, name))


def names(view, dirs):
    """Every unit name the tree's unit directories hold: each unit file's, each instance a drop-in
    directory names, and each unit a .wants, .requires or .upholds link names; and each template as an
    instance of INSTANCE and of every instance name met with its type. Every name met is held to SAFE."""
    out = set()

    def add(n):
        if n.endswith(TYPES):
            out.add(n)
    for d in dirs:
        for e in view.entries(d):
            safe(e, d)
            sub = view.resolve(d + "/" + e)[0]
            if e.endswith(".d") or e.endswith(DEP_DIRS):
                for c in view.entries(sub):
                    safe(c, d + "/" + e)
                    if not e.endswith(".d"):
                        add(c)
                add(e[:-2] if e.endswith(".d") else "")
            else:
                add(e)
    # n = pre@inst.type; a template has an empty inst
    split = [(b[:b.index("@") + 1], b[b.index("@") + 1:], e) for b, e in map(os.path.splitext, out) if "@" in b]
    for pre, inst, ext in split:
        if not inst:
            out.discard(pre + ext)
            out |= {pre + i + ext for _, i, e in split if e == ext and i} | {pre + INSTANCE + ext}
    return sorted(out)


def shared(n):
    """Whether a drop-in directory n.d may be read by a unit of another name (see the docstring): any
    name but a unit name whose part before the @ or the type does not end in -, with a nonempty
    instance after an @."""
    base, ext = os.path.splitext(n)
    pre, at, inst = base.partition("@")
    return ext not in TYPES or not pre or pre.endswith("-") or (at and not inst)


class Provenance:
    """Whether a file systemd names is ours: see the module's docstring."""

    def __init__(self, view, dirs, packaged):
        self.view, self.dirs, self.packaged = view, set(dirs), packaged
        self.linked = set()  # files a link of ours reaches
        for d in dirs:
            for e in view.entries(d):
                p = d + "/" + e
                if e.endswith(".d"):
                    for c in view.entries(view.resolve(p)[0]):
                        self.mark(p + "/" + c)
                elif e.endswith(TYPES):
                    self.mark(p)

    def alias_target(self, p):
        """The unit-directory entry that p, a unit-directory link, names, if p is an alias; else None.
        The link's own target is read once and resolved in the tree, its last component unfollowed
        (#4779 L3 1: never folded by spelling)."""
        d, _ = self.view.resolve(os.path.dirname(p))
        if d not in self.dirs or self.view.kind(d + "/" + os.path.basename(p)) != 0o120000:
            return None
        t = self.view.readlink(d + "/" + os.path.basename(p))
        r, _ = self.view.resolve(t if t.startswith("/") else d + "/" + t, last=False)
        if os.path.dirname(r) in self.dirs and os.path.basename(r).endswith(TYPES):
            return r
        return None

    def mark(self, p):
        final, links = self.view.resolve(p)
        if links and self.alias_target(p) is None and final != "/dev/null":
            self.linked.add(final)

    def ours(self, p, depth=0):
        t = self.alias_target(p)
        if t is not None:
            if depth > 40:
                raise SystemExit("unit rules: %s: more than 40 aliases" % p)
            return self.ours(t, depth + 1)
        final, links = self.view.resolve(p)
        return bool(links) or final in self.linked or not self.packaged(final)


def tree_path(view, p):
    """p, a path systemd named, as the tree holds it: absolute, every byte SAFE or /, resolving to a
    regular file or to /dev/null. Else the run fails."""
    if not p.startswith("/") or not all(SAFE.match(c) for c in p.split("/")[1:]):
        raise SystemExit("unit rules: systemd named %r, not an absolute path of safe names" % p)
    final, _ = view.resolve(p)
    if final != "/dev/null" and view.kind(final) != 0o100000:
        raise SystemExit("unit rules: systemd named %s, which the tree does not hold as a file" % p)
    return final


def words(s, prop):
    """A list property of one reply block, split as systemctl quotes it (offline_systemd.shell_words)."""
    return offline_systemd.shell_words(s[prop], "%s %s" % (s["Id"], prop))


def packaged_names(view, dirs, prov):
    """Every unit name a package ships a unit file for, in any unit directory: whether or not a file of
    ours hides it."""
    out = set()
    for d in dirs:
        for e in view.entries(d):
            final, _ = view.resolve(d + "/" + e)
            if e.endswith(TYPES) and final != "/dev/null" and view.kind(final) == 0o100000 and not prov.ours(d + "/" + e):
                out.add(e)
    return out


def package_sockets(shown, pkg):
    """The sockets whose endpoint is a package's: one whose name, or a name of the unit it activates
    (Triggers, or the template an Accept=yes socket starts), a package ships, and one a package's service takes (TriggeredBy, Sockets=). Who may
    connect to such a socket is the package's (#5072 Security 1)."""
    def shipped(n):
        base, ext = os.path.splitext(n)
        names = words(shown[n], "Names") if n in shown else [n]
        return any(x in pkg or "@" in base and x.split("@")[0] + "@" + ext in pkg for x in names)
    out = set()
    for n, s in shown.items():
        if s["LoadState"] != "loaded":
            continue
        if n.endswith(".socket"):
            # the service it activates: Triggers, or, with Accept=yes (no Triggers), its name's template
            feeds = words(s, "Triggers") + [n[:-len(".socket")] + "@.service"]
            if shipped(n) or any(shipped(t) for t in feeds):
                out.add(s["Id"])
        if shipped(n):
            out |= {t for t in words(s, "TriggeredBy") if t.endswith(".socket")}
    return out


def fed_services(shown, pkgsock):
    """Whether a unit name is a service a package's socket (PKGSOCK) hands its connections or listening
    fds to: read from each such socket's side (its Triggers, its implicit same-name service and every
    instance of its <prefix>@.service, which Accept=yes starts), since the lint's manager drops an
    inactive service between show calls and with it the TriggeredBy those edges add (#5072 Security
    round 3), and from the service's own TriggeredBy (Sockets=). Every name of such a unit counts."""
    feeds, prefixes = set(), set()
    for n, s in shown.items():
        if n.endswith(".socket") and s["LoadState"] == "loaded" and s["Id"] in pkgsock:
            feeds |= set(words(s, "Triggers"))
            for x in words(s, "Names"):
                feeds.add(x[:-len(".socket")] + ".service")
                prefixes.add(x[:-len(".socket")].split("@")[0] + "@")
    for n, s in shown.items():
        if set(words(s, "TriggeredBy")) & pkgsock:
            feeds.add(n)
    fed = set(feeds)
    for n, s in shown.items():
        names = set(words(s, "Names"))
        if names & feeds:
            fed |= names
    # an instance's template is fed too: the lint's manager shows only the lint's instance of it, and
    # files of ours in the template's directories reach every instance (#5072 round 4)
    prefixes |= {u.split("@")[0] + "@" for u in fed if "@" in u}

    def is_fed(u):
        return u.endswith(".service") and (u in fed or u.startswith(tuple(prefixes)))
    is_fed.names, is_fed.prefixes = {u for u in fed if u.endswith(".service")}, prefixes
    return is_fed


def unread(view, shown, dirs, packaged, top=UNIT_DIRS):
    """A mask for each unit file or drop-in a package lists (packaged.listed) that systemd does not read as
    installed: changed, no longer a regular file, reached by a link, or gone while a unit still loads under
    its name or its directory is shared. Provenance by current bytes alone makes a changed one ours
    (#5072 round 5), so this holds it from the package's side. A unit removed whole, fragment and
    drop-ins, with nothing loading under its name (drop.py's dpkg-db-backup), hides nothing."""
    loads = set()
    for s in shown.values():
        if s["LoadState"] in ("loaded", "bad-setting", "error"):
            for n in words(s, "Names"):
                base, ext = os.path.splitext(n)
                loads.add(n)
                if "@" in base:
                    loads.add(base.split("@")[0] + "@" + ext)  # any instance loads its template's files
    top, out = set(dirs) | set(top), []  # listed paths are as dpkg laid them out (dpkg_packaged)
    for p in sorted(getattr(packaged, "listed", ())):
        parent, base = os.path.split(p)
        if parent in top and base.endswith(TYPES):
            name = base
        elif os.path.dirname(parent) in top and parent.endswith(".d") and base.endswith(".conf"):
            name = os.path.basename(parent)[:-2]
        else:
            continue
        # a link of ours anywhere on it (a unit directory, a parent, a drop-in directory) is a mask too,
        # since its files then read as ours (#5072 Security round 6)
        final, links = view.resolve(p)
        if view.lstat(final) is None:  # gone, whatever link led there
            n = name if "." in name else "." + name
            if name not in loads and (parent in top or not shared(n)):
                continue
        elif not links and view.kind(final) == 0o100000 and packaged(final):
            continue
        out.append({"path": p, "hides": p})
    return out


def tree_links(view, usr_view=None):
    """Every link the tree holds (/proc and /sys aside), sorted: its own path, which boot_links resolves. The
    tree is listed, never walked through a link, so each listed path's directories are real ones. With USR_VIEW
    (a fixture's own tree), /usr is listed there, not in the view's /usr, which is the fixture over the runner's
    whole /usr: walking that took the privfile tests past 10 minutes (#5652 L3)."""
    out, todo = [], ["/"]
    while todo:
        d = todo.pop()
        lister = usr_view if usr_view and (d == "/usr" or d.startswith("/usr/")) else view
        for e in lister.entries(d):
            p = os.path.join(d, e)
            kind = (usr_view if usr_view and p == "/usr" else lister).kind(p)
            if p in ("/proc", "/sys"):
                continue
            if kind == 0o040000:
                todo.append(p)
            elif kind == 0o120000:
                out.append(p)
    return sorted(out)


# Where systemd-tmpfiles reads its files, highest first: a name in a higher one hides it in a lower one.
TMPFILES_DIRS = ("/etc/tmpfiles.d", "/run/tmpfiles.d", "/usr/local/lib/tmpfiles.d", "/usr/lib/tmpfiles.d")


def tmpfiles_lines(view, usr_view=None):
    """[(file, line)] for every line of the tree's tmpfiles.d files, each name read once from the highest
    directory holding it (one linked to /dev/null, or not a regular file, masks it), in name order. With
    USR_VIEW, /usr's directories are listed there (tree_links). #5703 Security delta 2: a link anywhere
    on the way to a file, but a file's own link to exactly /dev/null, fails the run, so no file is read
    from where the tree's content is not the box's at boot (BOOT_MOUNTS, or a mount the list misses).
    mkosi.finalize refuses every link under tmpfiles.d in the built image, so the image needs none. Lines
    are read by mkosi.finalize's tmpfiles_lines, their fields by its tmpfiles_words (#6495)."""
    chosen = {}
    for d in TMPFILES_DIRS:
        lister = usr_view if usr_view and d.startswith("/usr/") else view
        _, via = lister.resolve(d)
        if via:
            raise SystemExit("unit rules: %s: a tmpfiles.d directory reached through a link (%s), which "
                             "the reader does not read" % (d, via[0]))
        for e in lister.entries(d):
            t = lister.readlink(os.path.join(d, e))
            if t is not None and t != "/dev/null":
                raise SystemExit("unit rules: %s/%s: a tmpfiles.d file that is a link to %s, not a /dev/null "
                                 "mask, which the reader does not read" % (d, e, t))
            if e.endswith(".conf"):
                chosen.setdefault(e, os.path.join(d, e))
    out = []
    for e in sorted(chosen):
        final, _ = view.resolve(chosen[e])
        if final == "/dev/null" or view.kind(final) != 0o100000:
            continue
        # #6495 Security R1: lines end at LF, CR or NUL and lose only blanks, as systemd-tmpfiles reads them
        out += [(chosen[e], line) for _, line in FINALIZE.tmpfiles_lines(view.data(final))]
    return out


def tmpfiles_links(view, usr_view=None, mounts=()):
    """{path: (file, line, target, type)} for each link a tmpfiles.d L line makes at boot (#5651, KRN-2), its target
    absolute (the factory copy when it gives none): tmpfiles.allow gates these lines by review alone. VIEW is
    a BootView (boot_links), which resolves the targets with the tree's links and the other lines' (MountView).
    Every L line counts, with any modifier; a tree entry at a plain L line's path fails the run, unless it is
    a link resolving to the line's target, since that L leaves the entry (L+ removes it). An L line, any
    modifier, whose path is at, under or above one of MOUNTS (mount_points) fails the run: at boot the mounted
    file system, not the tree, holds what is there, and L+ cannot replace a mount point, remove a directory
    holding one, or write to a read-only mount (#5725). Its path's directory and its target are resolved in
    the tree, and a tree link on either way fails the run, since it may sit under a mount the tree does not
    show. An L line holding a specifier, quote or escape, an encoded (~) or credential (^) target, a path not
    absolute and normal, or a path another tmpfiles.d line also names (which one applies is
    systemd-tmpfiles' to decide) fails the run too."""
    lines, named = tmpfiles_lines(view, usr_view), {}
    for f, line in lines:
        w = (tmpfiles_words(line, 2) or ([],))[0]  # None: systemd-tmpfiles skips the line
        if len(w) > 1:
            named.setdefault(w[1], []).append(w[0])
    found = {}
    for f, line in lines:
        w, arg = tmpfiles_words(line) or ([], "")
        if not w or not w[0].startswith("L"):
            continue
        if any(ch in line for ch in "%\"\'\\"):
            raise SystemExit("unit rules: %s: L line %r holds a specifier, a quote or an escape, which the "
                             "unit lint does not read" % (f, line))
        if "~" in w[0] or "^" in w[0]:
            raise SystemExit("unit rules: %s: L line %r: its target is encoded or a credential, which the "
                             "unit lint does not read" % (f, line))
        p = w[1] if len(w) > 1 else ""
        if not p.startswith("/") or p.startswith("//") or os.path.normpath(p) != p:  # normpath keeps a leading //
            raise SystemExit("unit rules: %s: L line %r: its path is not absolute and normal" % (f, line))
        if len(named[p]) > 1:
            raise SystemExit("unit rules: %s: a tmpfiles.d L line and another line name it, and which "
                             "applies is not read" % p)
        m = covering(p, mounts)
        if m:
            raise SystemExit("unit rules: %s: L line %r: its path is at, under or above %s, where a mount puts a "
                             "file system the unit lint does not see, and no L line, L+ included, can replace "
                             "what it holds; move the line off the mount" % (f, line, m))
        _, via = view.resolve(os.path.dirname(p))
        if via:
            raise SystemExit("unit rules: %s: L line %r: its path's directory passes through a link in the "
                             "tree (%s), which may not be there at boot" % (f, line, via[0]))
        target = "/usr/share/factory" + p if arg in ("", "-") else os.path.join(os.path.dirname(p), arg)
        found[p] = (f, line, target, w[0])
    for key, (f, line, target, typ) in found.items():
        final, via = view.resolve(target)
        if via:
            raise SystemExit("unit rules: %s: L line %r: its target passes through a link in the tree (%s), "
                             "which may not be there at boot" % (f, line, via[0]))
        # #5703 L3 6872965749: a plain L leaves whatever the tree has at its path, so a tree entry there
        # fails the run unless it is a link that resolves where the line's does (debian's /etc/mtab);
        # L+ removes the entry first. Which of the two is there at boot rests on mounts; neither is picked.
        if "+" not in typ and view.lstat(key) is not None and (
                view.readlink(key) is None or view.resolve(key)[0] != final):
            raise SystemExit("unit rules: %s: L line %r: the tree already has an entry there, which a plain L "
                             "leaves in place; use L+, remove the entry, or make it a link to the same target"
                             % (f, line))
    return found


def tmpfiles_copies(view, links, usr_view=None, mounts=()):
    """#5707 (KRN-2): systemd-tmpfiles copies a link as a link for a C line (copy_tree_at), so a C line
    whose source is a link, or a directory holding one anywhere below it, would make a link at boot that
    LINKS (boot_links) do not hold: the run fails. VIEW is a BootView. Its source (the factory copy when it
    names none) is read like an L line's target: a specifier, quote or escape, an encoded (~) or credential
    (^) source, one not absolute and normal, one under a boot mount (empty in VIEW, filled at boot), or one
    passing through a link, the tree's or one in LINKS, fails the run too, as does one at, under or above
    any L line's path or one of MOUNTS (mount_points: its file system, not the tree, is the source at boot),
    or one outside /usr (#5715: no exception; the image drops systemd's /.extra lines)."""
    lines = tmpfiles_lines(view, usr_view)
    ls = [w[1] for w, _ in filter(None, (tmpfiles_words(line, 2) for _, line in lines))
          if len(w) > 1 and w[0].startswith("L")]
    for f, line in lines:
        w, arg = tmpfiles_words(line) or ([], "")
        if not w or not w[0].startswith("C"):
            continue
        if any(ch in line for ch in "%\"\'\\"):
            raise SystemExit("unit rules: %s: C line %r holds a specifier, a quote or an escape, which the "
                             "unit lint does not read" % (f, line))
        if "~" in w[0] or "^" in w[0]:
            raise SystemExit("unit rules: %s: C line %r: its source is encoded or a credential, which the "
                             "unit lint does not read" % (f, line))
        src = "/usr/share/factory" + (w[1] if len(w) > 1 else "") if arg in ("", "-") else arg
        if not src.startswith("/") or src.startswith("//") or os.path.normpath(src) != src:
            raise SystemExit("unit rules: %s: C line %r: its source is not absolute and normal" % (f, line))
        if any(src == m or src.startswith(m + "/") for m in BOOT_MOUNTS):
            raise SystemExit("unit rules: %s: C line %r: its source is under %s, whose content at boot the "
                             "unit lint does not see; copy from /usr" % (f, line, "/" + src.split("/")[1]))
        m = covering(src, mounts)
        if m:
            raise SystemExit("unit rules: %s: C line %r: its source is at, under or above %s, where a mount puts "
                             "a file system the unit lint does not see; copy from a path under /usr that no "
                             "mount covers" % (f, line, m))
        todo = [src]
        while todo:
            p = todo.pop()
            kind = view.kind(p)
            if kind == 0o120000:
                raise SystemExit("unit rules: %s: C line %r: its source is or holds a link, %s, which "
                                 "systemd-tmpfiles copies as a link" % (f, line, p))
            if kind == 0o040000:
                todo += [os.path.join(p, e) for e in view.entries(p)]
        _, via = view.resolve(src)
        via += [k for k in links if (src == k or src.startswith(k + "/"))]
        if via:
            raise SystemExit("unit rules: %s: C line %r: its source passes through a link (%s), which the "
                             "unit lint does not read" % (f, line, via[0]))
        # #5715 L3 6874735402, Security 6874738412: an L line's link at or under the source is made at boot
        # (and stays in a persistent /etc or /var), not in the tree the walk reads, and boot_links drops an
        # L key whose link resolves to a file, so every L line counts, at, under or above the source.
        under = src.rstrip("/") + "/"
        for k in ls:
            if k == src or k.startswith(under) or src.startswith(k.rstrip("/") + "/"):
                raise SystemExit("unit rules: %s: C line %r: an L line makes a link at, under or above its "
                                 "source, %s, which systemd-tmpfiles may copy as a link; drop the L line or "
                                 "move the source" % (f, line, k))
        # A source in persistent writable state copies what a running service left there between boots,
        # which no lint of the tree sees: only read-only /usr (verity, I4) is a source. #5715 L3 6874919503,
        # Security 6874914212: a /.extra exception compared path text, which //, /./ or a link on the way
        # bypassed; the image drops systemd's /.extra lines (mkosi.conf RemoveFiles), so none is kept.
        if not (src == "/usr" or src.startswith("/usr/")):
            raise SystemExit("unit rules: %s: C line %r: its source is not under /usr, the one tree no service "
                             "writes between boots and the image holds whole (a /.extra source is neither); "
                             "copy from /usr" % (f, line))


# #5725 Security 6876826072: systemd-gpt-auto-generator mounts the ESP at /boot or /efi from the boot disk, and
# exits in the lint's container, so no unit name shows it. finish_image.py (REPART_TYPES, #5289) holds the
# disk to the ESP, /usr, its verity and root, so these are the only points gpt-auto mounts.
GPT_AUTO_MOUNTS = ("/boot", "/efi")


def mount_points(view):
    """#5708: the Where= of every .mount and .automount unit name in the tree's unit directories, generators'
    included (systemd loads such a unit only under the name its Where= escapes to), and GPT_AUTO_MOUNTS,
    but / and BOOT_MOUNTS, which BootView already reads as the tree or as empty. Ours count with a
    package's: what a mounted file system holds at a path is not in the tree, whoever ships the unit."""
    out = set(GPT_AUTO_MOUNTS)
    for n in names(view, unit_dirs(view)):
        base, ext = os.path.splitext(n)
        if ext not in (".mount", ".automount") or "@" in base or base == "-":
            continue
        w = os.path.normpath("/" + re.sub(r"\\x([0-9a-fA-F]{2})", lambda x: chr(int(x.group(1), 16)),
                                          base.replace("-", "/")))
        if w != "/" and w not in BOOT_MOUNTS:
            out.add(w)
    return sorted(out)


def covering(p, mounts):
    """The first of MOUNTS at, under or above P (a mount below P puts its directories on P's way), or None."""
    for m in mounts:
        if p == m or p.startswith(m + "/") or m.startswith(p.rstrip("/") + "/"):
            return m
    return None


# #5703 L3 6872796820: the kernel's own links under /proc, /sys and /dev (/proc/self/root, /proc/<pid>/root,
# /proc/thread-self, /dev/fd) lead back into /, and the reader cannot follow them, so a link whose target
# resolves at or under one fails the run, but at exactly these: none is a directory a path steps through
# into / (/dev/shm is a plain tmpfs). /dev/null masks; /dev/shm and /proc/self/mounts are debian.conf's
# /run/shm and /etc/mtab lines.
API_MOUNTS = ("/proc", "/sys", "/dev")
API_TARGETS = ("/dev/null", "/dev/shm", "/proc/self/mounts")


class OnMount(Exception):
    """A walk stepped past MOUNT, a mount point, or (LINKED) onto one the tree holds as a link (MountView)."""

    def __init__(self, mount, linked=False):
        super().__init__(mount)
        self.mount, self.linked = mount, linked


class Dotted(Exception):
    """A walk kept PATH as given past a path the tree does not hold, with a . or .. still in it (MountView)."""

    def __init__(self, path):
        super().__init__(path)
        self.path = path


class MountView(BootView):
    """VIEW (a BootView) with LINES ({path: target}, the tmpfiles.d L lines' links) made, where no walk may step
    past one of MOUNTS (mount_points). #5725 re-plan: at boot a mounted file system, not the tree, holds
    what is under its Where=, so where a walk goes once it steps past one (a link, a .. after a directory, a
    nested mount) is not the tree's to say; the Where= itself is a directory, which a walk may end at or leave
    again by ... The refusal sits in the host primitive _lstat, which resolve() calls on every component it
    steps on, a link's target, a chain's next link and a .. included, so every walk past a mount point, or onto
    one the tree holds as a link, raises OnMount, by construction, and none is read on. A path kept as given past a missing
    component is held to the same: each of its own components is checked against MOUNTS, and one keeping a .
    or .. raises Dotted, since a directory made there at boot may be a link the kernel follows first. An L
    line's missing directories read as directories, as systemd-tmpfiles makes them."""

    def __init__(self, view, mounts, lines):
        super().__init__(view)
        self.mounts, self.lines = tuple(mounts), dict(lines)
        self.parents = {os.path.dirname(k) for k in self.lines}  # systemd-tmpfiles makes an L path's directories
        for q in list(self.parents):
            while q != "/":
                q = os.path.dirname(q)
                self.parents.add(q)

    # #5735 L3 6878105739, Security 6878175777: a mount point is a directory at boot, whatever file system is
    # mounted there, so a walk may end at one or step back out of it with .. (the kernel's .. at a mount's root
    # goes to the mount point's parent); only a step past it, into what is mounted, is refused. So debian's
    # `L /var/lock - - - - ../run/lock` over run-lock.mount passes, and /var/lock/x is still refused.
    def _refuse(self, q):
        for m in self.mounts:
            if q.startswith(m + "/"):
                raise OnMount(m)

    def _lstat(self, q):
        self._refuse(q)
        if q in self.mounts:
            # systemd mounts nothing over a link (a non-canonical Where=), so the tree's link stays there at boot
            # and is refused.
            st = super()._lstat(q)
            if st is not None and st.st_mode & 0o170000 == 0o120000:
                raise OnMount(q, linked=True)
            return os.stat_result((0o040755,) + (0,) * 9)
        if q in self.lines:
            return os.stat_result((0o120777,) + (0,) * 9)  # the link the L line makes at boot
        st = super()._lstat(q)
        if st is None and q in self.parents:
            return os.stat_result((0o040755,) + (0,) * 9)
        return st

    def _readlink(self, q):
        return self.lines[q] if q in self.lines else super()._readlink(q)

    def resolve(self, p, last=True):
        final, links = super().resolve(p, last)
        cur = ""
        for c in final.split("/")[1:]:
            if c in (".", ".."):
                raise Dotted(final)
            cur += "/" + c
            self._refuse(cur)
        return final, links


def boot_links(view, usr_view=None, every=False):
    """The links a path may pass through at boot, {link: its target resolved} (with EVERY, every link, whatever
    its end's kind, link_refusals): the tree's and tmpfiles.d's L
    lines', each one that does not resolve to a file other than a directory (one an endpoint path's directory
    may pass through, a dangling one included, #5620 R-c, R-i), read at a MountView. The mount points are read
    from VIEW, not the BootView, since generators write their units under /run. Every link, one to a file
    included, is resolved there, and the run fails (#5725 re-plan) on one that steps past a mount point, or is
    or passes through a link at one: at its own path (move it off the mount), or on the way to its target, through a link, an L line's link, a .. or
    a chain of them (point it at a path no mount covers); on one the walk cannot follow (a loop or more than 40
    links: no mount is on its way, since the walk stops at the first); on one that keeps a . or .. past a path
    the tree does not hold; and on an L line whose path's directory passes through another L line's link. A
    link into an API mount but API_TARGETS fails the run too, and so does a tmpfiles.d C line that may copy a
    link (tmpfiles_copies)."""
    boot, mounts = BootView(view), mount_points(view)
    lines = tmpfiles_links(boot, usr_view, mounts)
    # #5731 Security 6877511165: a plain L leaves a tree entry at its path (tmpfiles_links lets only a link
    # through there), so at boot that path is the tree's link, not the line's: the MountView keeps it, and
    # every walk through it reads the tree's link.
    kept = {k for k, (_, _, _, typ) in lines.items() if "+" not in typ and boot.lstat(k) is not None}
    mv = MountView(boot, mounts, {k: t for k, (_, _, t, _) in lines.items() if k not in kept})
    drop = ", or drop it (mkosi.conf RemoveFiles=) if a package makes it"

    def walk(k, line, p):
        what = "%s: L line %r" % lines[k][:2] if line else "the tree's"
        thing, fix = ("line", "remove the line") if line else ("link", "remove the loop or shorten the chain" + drop)
        to = ""
        try:
            if not line:
                # #5731 L3 6877540425: an L line's path above a tree link replaces the directory holding it.
                over = [l for l in lines if k.startswith(l + "/")]
                if over:
                    raise SystemExit("unit rules: a link %s (the tree's) sits under %s, which %s: L line %r "
                                     "replaces at boot; remove the link or the line"
                                     % ((k, over[0]) + lines[over[0]][:2]))
                to = " to " + mv.readlink(k)
            if line and mv.resolve(os.path.dirname(k))[1]:
                raise SystemExit("unit rules: %s: a tmpfiles.d L line's path passes through another link, "
                                 "which the unit lint does not read" % k)
            return mv.resolve(p)[0]
        except OnMount as e:
            if e.linked:  # #5735 UX 6878301805 1
                if k == e.mount:
                    raise SystemExit("unit rules: a link %s (%s) is the Where= of a mount unit, and systemd mounts "
                                     "nothing over a link (a non-canonical Where=); remove the link or the mount "
                                     "unit%s" % (k, what, "" if line else drop))
                raise SystemExit("unit rules: a link %s (%s)%s passes through %s, a link at a mount unit's Where=; "
                                 "remove that link or the mount unit" % (k, what, to, e.mount))
            if k == e.mount or k.startswith(e.mount + "/"):
                raise SystemExit("unit rules: a link %s (%s) sits at or under %s, where a mount puts a file system "
                                 "the unit lint does not see; move the %s off the mount%s"
                                 % (k, what, e.mount, thing, "" if line else drop))
            raise SystemExit("unit rules: a link %s (%s)%s steps on the mount point %s on its way, where a "
                             "mount puts a file system the unit lint does not see; point the %s at a path no "
                             "mount covers%s" % (k, what, to, e.mount, thing, "" if line else drop))
        except Dotted as e:
            raise SystemExit("unit rules: %s: a link (%s) resolving to %s, which keeps a . or .. component the "
                             "unit lint does not follow; write the target without . or .." % (k, what, e.path))
        except OSError as e:
            raise SystemExit("unit rules: a link %s (%s) the unit lint cannot read (%s); %s"
                             % (k, what, e, "remove the line" if line else
                                "drop the link (mkosi.conf RemoveFiles=) if a package makes it"))
        except SystemExit as e:
            if not str(e).endswith("more than 40 links"):
                raise
            raise SystemExit("unit rules: a link %s (%s)%s is on a loop or a chain of more than 40 links, which "
                             "the unit lint cannot follow; %s" % (k, what, to, fix))

    out, finals = {}, {}
    for k in sorted(set(tree_links(boot, usr_view)) | set(lines)):
        # A kept path records the tree's link, which is what is there at boot; its line's target is walked
        # too, so a refusal of either fails the run (tmpfiles_links held both to one path at the BootView).
        if k in lines:
            final = walk(k, True, lines[k][2] if k in kept else k)
        if k not in lines or k in kept:
            final = walk(k, False, k)
        finals[k] = final
        if mv.kind(final) in (None, 0o040000):
            out[k] = final
    if every:  # #6474: every link with its end at boot (link_refusals)
        return finals
    tmpfiles_copies(boot, out, usr_view, mounts)
    for k, v in sorted(out.items()):
        if v not in API_TARGETS and any(v == m or v.startswith(m + "/") for m in API_MOUNTS):
            raise SystemExit("unit rules: %s: a link to %s, under %s, whose own links the unit lint does not "
                             "follow" % (k, v, "/" + v.split("/")[1]))
    return out


def records(view, shown, dirs, prov, usr_view=None):
    """The records of one run: {"units": [{"unit", "alone", "package", "fed", "files": [{"path", "ours",
    "text"}]}], "fstab": {"path", "text"} or None, "masks": [{"path", "hides"}], "links": boot_links()}, from SHOWN, systemctl's
    reply for every name names() found. package marks a socket whose endpoint is a package's
    (package_sockets), fed a service such a socket hands its connections to (fed_services); a mask is a
    file of ours that hides a package's drop-in."""
    recs, masks, held, prefixes = unit_records(view, shown, dirs, prov)
    fstab = None
    final, _ = view.resolve("/etc/fstab")
    if view.kind(final) == 0o100000 and not prov.ours("/etc/fstab"):
        for line in view.text(final).split("\n"):
            w = line.split()
            if w and not w[0].startswith("#") and (w[0].startswith("/") or "=" in w[0]):
                # fstab-generator skips a device line in the manager's container mode, so the unit a boot
                # writes from a package's line would go unread (an fstab of ours is printed whole below)
                raise SystemExit("unit rules: a package's /etc/fstab names a device, which systemd in a "
                                 "container skips: %r" % line.strip())
    if view.kind(final) == 0o100000 and prov.ours("/etc/fstab"):
        fstab = {"path": "/etc/fstab", "text": view.text(final)}
    return {"units": recs, "fstab": fstab, "masks": masks, "links": boot_links(view, usr_view),
            "held": {"names": sorted(held), "prefixes": sorted(prefixes)}}


def unit_records(view, shown, dirs, prov, top=UNIT_DIRS):
    """One manager's unit records, masks, held names and held prefixes (records()), from SHOWN, its reply
    for every name names() found in DIRS, its unit directories as resolved in the tree (TOP as it names
    them)."""
    recs, own, done = [], set(), set()
    pkgsock = package_sockets(shown, packaged_names(view, dirs, prov))
    for name in sorted(shown):
        s = shown[name]
        if s["LoadState"] not in STATES:
            raise SystemExit("unit rules: %s: load state %r; systemd cannot load it" % (name, s["LoadState"]))
        if s["LoadState"] == "not-found":
            continue  # a name no unit loads under: its drop-ins are read alone below
        # A masked or error name stands for its own directory: no other unit loads under that name.
        own |= {n + ".d" for n in words(s, "Names")}
        if s["LoadState"] == "masked" or s["Id"] in done:
            continue
        if s["LoadState"] == "error" and "@" + INSTANCE + "." in s["Id"]:
            # systemd could not read the template's files, so which drop-ins its instances read (one of
            # ours may mask a package's User= line) and what a package's lines run cannot be seen (#4821
            # Security R1)
            raise SystemExit("unit rules: %s: load state error; the lint's instance stands for every instance "
                             "a boot may start, so its template must load" % s["Id"])
        done.add(s["Id"])
        frag = [s["FragmentPath"]] if s["FragmentPath"] else []
        files = []
        for p in frag + words(s, "DropInPaths"):
            final = tree_path(view, p)
            if final != "/dev/null":  # a drop-in linked to /dev/null masks its name; nothing is read
                files.append({"path": p, "ours": prov.ours(p), "text": view.text(final)})
        if frag:
            recs.append({"unit": s["Id"], "alone": False, "files": files})
        if not frag or s["LoadState"] != "loaded" and "@" + INSTANCE + "." in s["Id"]:
            # no fragment, or the lint's instance did not finish loading (it may have stopped before the
            # drop-ins, and an instance under another name may not): each file of ours alone too
            recs += [{"unit": s["Id"], "alone": True, "files": [f]} for f in files if f["ours"]]
    for d in dirs:
        for e in view.entries(d):
            if not e.endswith(".d"):
                continue
            n = e[:-2]
            if "." not in n:  # a type-wide directory, service.d: no unit has its name
                n = "." + n
            if e in own and not shared(n):
                continue  # read only under that name, and systemd gave it to the unit of that name
            for c in view.entries(view.resolve(d + "/" + e)[0]):
                p = d + "/" + e + "/" + c
                final, _ = view.resolve(p)
                if c.endswith(".conf") and final != "/dev/null" and view.kind(final) == 0o100000 and prov.ours(p):
                    recs.append({"unit": n, "alone": True,
                                 "files": [{"path": p, "ours": True, "text": view.text(final)}]})
    # A .conf of ours (a /dev/null link, an empty file, any file) named as a package's drop-in of its type
    # hides that file's lines, say SocketMode= or User= (#5072 round 4); a unit file a package lists and
    # systemd does not read as installed is unread() below
    masks, pkgdrop, ourdrop = [], {}, []
    for d in dirs:
        for e in (e for e in view.entries(d) if e.endswith(".d")):
            ext = os.path.splitext(e[:-2])[1] or "." + e[:-2]  # service.d: .service
            for c in (c for c in view.entries(view.resolve(d + "/" + e)[0]) if c.endswith(".conf")):
                p = d + "/" + e + "/" + c
                final, links = view.resolve(p)
                if prov.ours(p):
                    ourdrop.append((ext, c, p))
                elif view.kind(final) == 0o100000:
                    pkgdrop.setdefault((ext, c), []).append(p)
    masks += [{"path": p, "hides": q} for ext, c, p in ourdrop for q in pkgdrop.get((ext, c), [])]
    masks += unread(view, shown, dirs, prov.packaged, top)
    fed = fed_services(shown, pkgsock)
    for rec in recs:
        rec["package"] = rec["unit"] in pkgsock
        rec["fed"] = fed(rec["unit"])
    # every name a package's socket or a service it feeds goes by, for a [Unit] line of ours in any unit
    # that names one (JoinsNamespaceOf=, Conflicts=: systemd adds the edge on both units, #5072 round 5)
    held = set(fed.names)
    for s in shown.values():
        if s["Id"] in pkgsock:
            held |= set(words(s, "Names"))
    return recs, masks, held, fed.prefixes


def lint(root, usr, cmdline, packaged, plant_files=None, own_usr=False):
    """Boot the tree's systemd (with PLANT_FILES over the tree), ask it for every unit name and return
    the records."""
    with tempfile.TemporaryDirectory() as plant:
        for p, text in (plant_files or {}).items():
            f = pathlib.Path(plant) / p
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
        os.chmod(plant, 0o755)
        m = offline_systemd.Manager(root, usr, cmdline, plant)
        try:
            view = View(m.view_root)
            dirs = unit_dirs(view)
            shown = m.show(names(view, dirs), PROPS)
            failed = m.failed_generators()
            if failed:
                # a failed generator wrote none or only some of its units, which a boot may write and start
                raise SystemExit("unit rules: generators failed, so their units are not all in the tree: %s"
                                 % ", ".join(sorted(failed)))
            pkg = packaged(view)
            recs = records(view, shown, dirs, Provenance(view, dirs, pkg), View(root) if own_usr else None)
            # Root's user manager (#6002), started only now, so nothing it writes under /run is in the
            # system manager's records.
            u = m.user_manager()
            top = u.unit_path()
            udirs = unit_dirs(view, top)
            ushown = u.show(names(view, udirs), PROPS)
            failed = u.failed_generators()
            if failed:
                raise SystemExit("unit rules: root's user manager: generators failed, so their units are not all "
                                 "in the tree: %s" % ", ".join(sorted(failed)))
            urecs, umasks, uheld, upre = unit_records(view, ushown, udirs, Provenance(view, udirs, pkg), top)
            for rec in recs["units"]:
                rec["user"] = False
            for rec in urecs:
                rec["user"] = True
            recs["units"] += urecs
            recs["masks"] += umasks
            # one set for both managers: a name or prefix held in either is held in both, which holds more
            recs["held"] = {"names": sorted(set(recs["held"]["names"]) | uheld),
                            "prefixes": sorted(set(recs["held"]["prefixes"]) | set(upre))}
            recs["managers"] = manager_confs(view, pkg)
            recs["env"], recs["pkg_env"] = env_files(view, recs["units"], pkg, View(root) if own_usr else None)
            return recs
        finally:
            m.stop()


# #6002: the files a system manager and root's user manager read their own configuration from (systemd
# 257's system.conf(5) and user.conf, the .conf.d directories of CONF_PATHS, and, for a user manager,
# $XDG_CONFIG_HOME and $XDG_CONFIG_DIRS and $XDG_DATA_DIRS for uid 0), more than either reads: a file
# printed that systemd does not read holds more, never less. DefaultEnvironment= reaches every unit the
# manager starts and ManagerEnvironment= its generators (broker/kernel/privfile managerEnv).
MANAGER_CONF_DIRS = ("/etc/systemd", "/run/systemd", "/usr/local/lib/systemd", "/usr/lib/systemd",
                     "/root/.config/systemd", "/etc/xdg/systemd", "/usr/local/share/systemd", "/usr/share/systemd")
MANAGER_CONFS = ("system.conf", "user.conf")


def manager_confs(view, packaged):
    """[{"path", "text"}] for each manager configuration file of ours (MANAGER_CONF_DIRS): one reached
    through a link, or not byte-identical to a package's (PACKAGED), once; a /dev/null link masks."""
    out, seen = [], set()
    for d in MANAGER_CONF_DIRS:
        for n in MANAGER_CONFS:
            dropins = sorted(c for c in view.entries(d + "/" + n + ".d") if c.endswith(".conf"))
            for p in [d + "/" + n] + [d + "/" + n + ".d/" + c for c in dropins]:
                final, links = view.resolve(p)
                if final in seen or final == "/dev/null" or view.kind(final) != 0o100000:
                    continue
                if links or not packaged(final):
                    seen.add(final)
                    out.append({"path": p, "text": view.text(final)})
    return out


def env_values(f):
    """The EnvironmentFile= values unit file F ({"path", "ours", "text"}) sets, as systemd's config_parse reads
    them (mkosi.finalize's config_lines): a line ending in an unescaped backslash continues into the next, the
    backslash read as a space, and a comment line inside a continuation is skipped (#6495 Security R2).
    Every section counts, which reads more, never less. A file config_lines does not read fails the run: one
    holding a NUL or CR byte, which systemd reads as a line end and this reader refuses rather than models,
    and one where config_parse itself stops (invalid UTF-8, a bad section header, a line of 1 MiB or more).
    The refusal says which, and gives a step for a file of ours and another for a package's (#6495 UX)."""
    try:
        lines = FINALIZE.config_lines(f["text"].encode("utf-8", "surrogateescape"))
    except FINALIZE.Unparsable as e:
        path = f.get("path", "a unit file")
        if "\0" in f["text"] or "\r" in f["text"]:
            why = ("it holds a NUL or CR byte, which systemd reads as a line end and the unit lint refuses rather "
                   "than models, so the lint does not read its EnvironmentFile= lines")
        else:
            why = ("systemd's config_parse stops reading it there (%s), and so does the unit lint, which then "
                   "does not read its EnvironmentFile= lines" % e)
        if f.get("ours"):
            step = "rewrite the file with LF line ends and no NUL byte, as valid UTF-8 with well-formed section headers"
        else:
            step = ("the file is a package's, so mask the unit (a link to /dev/null of its name in "
                    "/etc/systemd/system), replace it whole with a unit of ours of the same name there, or drop "
                    "the package")
        raise SystemExit("unit rules: %s: %s; %s (#6495)" % (path, why, step))
    return [v for _, k, v in lines if k == "EnvironmentFile"]


# #6474 re-plan (#6495 Security reject 7075986224): an EnvironmentFile= is checked from the reader's side.
# Every round of #6495 modelled one more writer route (a tmpfiles type, a mode, an owner, a fresh
# directory, a glob), and the list is open-ended, so the lint now refuses every value it would have to
# model. ENV_TREES are the trees an env file may sit in, both written by root alone by construction:
# /usr is the dm-verity image, /etc/agentos is made by onboarding as root's 0700 directory and is in no
# image (ASSUMPTIONS I5, I6). /run, /var, /tmp, /home, /root and the rest of /etc are boot or run-time
# state, or trees a package or a service user may write, so none passes. ENV_MAGIC are the bytes systemd
# expands in the value (a specifier, safe_glob's *, ? and [) or the lint would have to read as an escape:
# each makes the set of files unknowable before boot, so each fails the run rather than being expanded.
ENV_TREES = ("/etc/agentos", "/usr")
ENV_READ_ONLY = ("/usr",)  # the dm-verity image: no unit, tmpfiles line or user writes there on the box
ENV_MAGIC = "%*?[\\"
ENV_CUT = "%*?["  # the bytes at which a tmpfiles.d path stops being fixed (a specifier or a glob)


def env_chain_refusal(boot, p, uid=0):
    """Why the tree at boot (BOOT, a BootView) does not leave env path P to root alone, or None: each
    component of P the tree holds, / included, is a directory (P itself a regular file), owned by UID, with
    no group or other write bit, and not a link. The walk stops at the first component the tree lacks: its
    parent is then a directory only root writes, so nothing but root may make the rest."""
    cur = ""
    for c in [""] + p.split("/")[1:]:
        cur = (cur.rstrip("/") + "/" + c) if c else "/"
        st = boot._lstat(cur)
        if st is None:
            return None
        kind, last = st.st_mode & 0o170000, cur == p
        if kind == 0o120000:
            return "%s is a link, which the lint does not follow for an env file" % cur
        if kind != (0o100000 if last else 0o040000):
            return "%s is not a %s" % (cur, "regular file" if last else "directory")
        if st.st_uid != uid:
            return "%s is owned by uid %d, not root" % (cur, st.st_uid)
        if st.st_mode & 0o022:
            return "%s has mode %04o, which lets its group or others write it" % (cur, st.st_mode & 0o7777)
    return None


OWN = "\0own:"  # env_path_refusal: a cause in the value itself, whose step is the reading unit's


def env_path_refusal(boot, value, tmpfiles, mounts, uid=0, made=()):
    """Why the EnvironmentFile= VALUE (its leading - dropped) may load a file other than root wrote, or
    None. It is absolute and normal and holds no ENV_MAGIC byte; it is under one of ENV_TREES; no mount
    point (MOUNTS) covers it; env_chain_refusal finds its chain root's alone; no path PID 1 may make for a
    unit (MADE, pid1_made) is on its way or in its tree (env_made_refusal); and no tmpfiles.d line
    (TMPFILES: [(file, line, path)], ours or a package's) names it or a directory above it, a path holding a
    specifier or glob read as the string its fixed part begins, so no line re-modes, re-owns, links, copies
    or writes on its way at boot, whatever its type."""
    p = value[1:] if value.startswith("-") else value
    if any(c in p for c in ENV_MAGIC):
        return OWN + "it holds a specifier, a glob (*, ? or [) or a backslash, so which file it names is not fixed"
    if not p.startswith("/") or p.startswith("//") or os.path.normpath(p) != p:
        return OWN + "it is not an absolute, normal path"
    if not any(p.startswith(t + "/") for t in ENV_TREES):
        return OWN + "it is not under %s, the trees only root writes" % " or ".join(ENV_TREES)
    m = covering(p, mounts)
    if m:
        return "%s is a mount point on its way, whose file system the lint does not see; move the mount off it" % m
    why = env_chain_refusal(boot, p, uid)
    if why:
        return why + "; make that component a root-owned directory (the file a regular file) no group or other writes"
    why = env_made_refusal(p, made)
    if why:
        return why
    for f, line, q in tmpfiles:
        cut = q
        for c in ENV_CUT:
            cut = cut.split(c)[0]
        # a fixed path names P or a directory on its way; one with a specifier or glob may name any path its
        # fixed part begins, so it is read as a string prefix, which names more, never less
        if p.startswith(cut) if cut != q else p == q or p.startswith(q.rstrip("/") + "/"):
            return "%s: tmpfiles.d line %r names it or a directory on its way; drop or move that line" % (f, line)
    return None


def tmpfiles_way_lines(boot, packaged, usr_view=None):
    """#6474: the tmpfiles.d lines at boot, [(file, line, path)], each read as systemd-tmpfiles reads it
    (tmpfiles_words), for env_path_refusal; a package's line systemd-tmpfiles skips is left out, and one of
    ours (in a file not byte-identical to a package's, PACKAGED) fails the run, naming its file and the line.
    No line of any type may reach an env path (env_path_refusal), so a line's type is not read here; which
    lines the image ships at all is tmpfiles.allow's (mkosi.finalize)."""
    out = []
    for f, line in tmpfiles_lines(boot, usr_view):
        read = tmpfiles_words(line)
        if read is None and not packaged(boot.resolve(f)[0]):
            raise SystemExit("unit rules: %s: tmpfiles.d line of ours %r: systemd-tmpfiles refuses its words (an "
                             "unknown or NUL escape, an open quote or a trailing backslash); write it plainly (#6495)"
                             % (f, line))
        if read and len(read[0]) > 1:
            out.append((f, line, tmpfiles_simplified(read[0][1])))
    return out


def tmpfiles_simplified(q):
    """Q as systemd-tmpfiles takes it before it acts (path_simplify): runs of / collapsed, . steps and a
    trailing / dropped (#6506 L3 7076358038 item 2: z /etc//agentos, /etc/./agentos, //etc/agentos and
    /etc/agentos/. all re-mode /etc/agentos). A .. step is kept, which names more, never less; systemd
    refuses such a line."""
    if not q.startswith("/"):
        return q
    return "/" + "/".join(c for c in q.split("/") if c not in ("", "."))


# #6506 Security 7076346600 item 1: PID 1 makes a host directory for a unit when it starts it, as root, with
# the unit's mode: a *Directory= (ConfigurationDirectory=agentos is /etc/agentos, chmodded to its Mode=; a:b
# links /etc/b to /etc/a), a bind mount's What= and a mount point (mkdir_p_label with DirectoryMode=), a path
# unit's watched path with MakeDirectory=, and any other setting off mkosi.finalize's PID1_READS and
# PID1_NAMES, read as unit_made_paths reads them. A namespace mount (PID1_NAMESPACE_MAKES) makes only root's
# 0755 directories on the host, which leave a chain root's. An env path at, under or above one of them, or in the same
# ENV_TREES tree, fails the run (env_made_refusal), whoever owns the unit and whichever manager runs it.
PID1_UNREAD = None  # in pid1_made: a value the lint would have to decode, so any path
# Settings whose paths PID 1 only reads, opens (OpenFile= has no O_CREAT), chdirs to or passes on, beyond mkosi.finalize's PID1_READS, which
# is kept narrow for its own rules: PID 1 never makes a host path for them (systemd 257 exec_child, chdir).
PID1_MAKES_NONE = ("WorkingDirectory", "Environment", "UnsetEnvironment", "PassEnvironment", "OpenFile",
                   # names only (#6506 L3 7076852851): a socket's or path's unit, a service's sockets, aliases
                   "Service", "Unit", "Sockets", "Alias", "DefaultInstance", "FileDescriptorName")


def pid1_made(units):
    """[(absolute path, "<key>= in <file>")] for each path PID 1 may make for a unit in UNITS. A value the
    lint would have to decode to read (a specifier, quote, escape or byte outside printable ASCII, or a '/'
    that opens no absolute path, as mkosi.finalize's unit_made_dirs and unit_made_paths refuse) gives
    PID1_UNREAD in place of a path: it may make any. A user unit's *Directory= is read at the system manager's top (rec["user"] is
    not read): link_refusals holds every top alike, so a made path reaches a writable env tree only by its
    string, and only /etc can hold one, so reading root's ~/.config as /etc refuses more, never less."""
    out = []
    for u in units:
        files = u["files"]
        read = []
        for f in files:
            try:
                read.append((f, FINALIZE.config_lines(f["text"].encode("utf-8", "surrogateescape"))))
            except FINALIZE.Unparsable:
                env_values(f)  # refuses it, naming the file
        make_dir = any(k == "MakeDirectory" and v and v.lower() not in FINALIZE.FALSE_WORDS
                       for _, lines in read for _, k, v in lines)
        for f, lines in read:
            where = f.get("path", "a unit file")
            for _, key, v in lines:
                why = "%s= in %s" % (key, where)
                if not v:
                    continue
                if key in FINALIZE.UNIT_MADE_DIRS:
                    try:
                        words = FINALIZE.made_dir_words(key, v)
                    except ValueError:
                        if "%" in v and not any(not " " < c <= "~" or c in "\"'\\*?[" for c in v.replace(" ", "")):
                            out += [(m, why) for m in specifier_dirs(FINALIZE.UNIT_MADE_DIRS[key], v)]
                            continue
                        # systemd makes a *Directory= only under its own top (an absolute path or a ..
                        # step is refused at load), so only ConfigurationDirectory='s, under /etc, may reach
                        if FINALIZE.UNIT_MADE_DIRS[key] == "etc":
                            out.append((PID1_UNREAD, why))
                        continue
                    out += [("/" + d, why) for w in words for d in w]  # a dynamic user's <top>/private form is off ENV_TREES
                    continue
                if (key in FINALIZE.PID1_READS or key in FINALIZE.PID1_NAMES
                        or key.startswith(FINALIZE.PID1_READ_PREFIXES) or key in FINALIZE.PID1_NAMESPACE_MAKES
                        or key in PID1_MAKES_NONE
                        or key in ("PathExists", "PathExistsGlob")
                        or key in FINALIZE.PATH_WATCHES and not make_dir):
                    continue
                if any(not " " <= c <= "~" and c != "\t" or c in "\"'\\" for c in v):
                    out.append((PID1_UNREAD, why))
                    continue
                if "%" not in v.replace("%%", ""):
                    words = FINALIZE.path_words(v)
                    if words is None:
                        out.append((PID1_UNREAD, why))
                    else:
                        out += [(made_plain(w), why) for w in words]
                    continue
                out += [(m, why) for m in specifier_paths(v)]
    return out


# #6506 L3 7076852851: the path-valued specifiers systemd 257 expands in a unit setting, each as every value
# either manager gives it (the system manager's and root's user manager's, as ENV trees are read for both).
PID1_PATH_SPECIFIERS = {"h": ("/root",), "t": ("/run", "/run/user/0"), "S": ("/var/lib", "/root/.local/state"),
                        "C": ("/var/cache", "/root/.cache"), "L": ("/var/log", "/root/.local/state/log"),
                        "E": ("/etc", "/root/.config"), "T": ("/tmp",), "V": ("/var/tmp",),
                        "d": ("/run/credentials",)}
# Specifiers whose value never holds a '/': unit and instance names as escaped, ids, host and user names,
# os-release ids. %I, %J, %P and %f unescape ('-' is '/', L3 7077264942 1(a)), %s, %y and %Y are paths and
# %q is free text: a word holding one of those, or an unknown letter, is unread (refused, not modelled).
PID1_NAME_SPECIFIERS = "abBgGHijlmMnNopuUvwWA"
PID1_HEX_SPECIFIERS = "mb"  # 32 hex digits: never empty, '.' or '..'


def may_vanish(c):
    """Whether path component C (%% as NUL), holding a specifier, may expand to '', '.' or '..': its fixed
    bytes are all dots and it holds no hex specifier. systemd's path_simplify drops a '' or '.' component of
    a *Directory= path after expansion (and refuses '..'); elsewhere the kernel would read it."""
    return "%" in c and not re.sub(r"%.", "", c).strip(".") and not set(re.findall(r"%(.?)", c)) & set(
        PID1_HEX_SPECIFIERS)


def specifier_word(q, dirs=False):
    """Absolute word Q (%% as NUL) holding a specifier, as a made path: PID1_UNREAD if a specifier in it may
    hold a '/' (not in PID1_NAME_SPECIFIERS), if a .. step follows the cut, or, unless DIRS (a *Directory=
    path, where systemd refuses a .. step after expansion), if a component it is in may expand to '.' or '..'
    (its fixed bytes are all dots and it holds no hex specifier); else a PrefixPath cut at the first one."""
    q = tmpfiles_simplified(q)
    if ".." in q.split("/"):  # a .. leaves the prefix, before the cut through a link (made_plain) or past it
        return PID1_UNREAD
    for c in q.split("/"):
        if "%" not in c:
            continue
        letters = re.findall(r"%(.?)", c)
        if any(x not in PID1_NAME_SPECIFIERS for x in letters):
            return PID1_UNREAD
        if not dirs and may_vanish(c):
            return PID1_UNREAD
    out = PrefixPath(q.split("%")[0].replace("\0", "%"))
    out.whole = q  # planted_ways reads the steps after the cut
    return out


def specifier_paths(v):
    """The paths PID 1 may make for setting value V that holds a specifier: each word (split at blanks, ':',
    '=' and ',', past any -+!@ prefix) that opens with '/' or a path specifier, the specifier as each of its
    PID1_PATH_SPECIFIERS values, read by specifier_word, so a path with a specifier names every path its
    fixed part begins, as a tmpfiles.d path with one is read. A word opening with a name specifier is
    relative, no path PID 1 makes; a word opening with another specifier, or relative but holding a '/',
    gives PID1_UNREAD."""
    out = []
    for w in re.split(r"[\s:=,]+", v.replace("%%", "\0")):
        w = w.lstrip("-+!@")
        if not w or "/" not in w and "%" not in w:
            continue
        bases = [""]
        if w.startswith("%"):
            c = w[1:2]
            if c in PID1_PATH_SPECIFIERS:
                bases, w = PID1_PATH_SPECIFIERS[c], w[2:]
            elif c in PID1_NAME_SPECIFIERS and "/" not in w:
                continue
            else:
                out.append(PID1_UNREAD)
                continue
        elif not w.startswith("/"):
            out.append(PID1_UNREAD)
            continue
        for b in bases:
            q = b + w
            out.append(specifier_word(q) if "%" in q else made_plain(q.replace("\0", "%")))
    return out


def specifier_dirs(top, v):
    """specifier_paths for a *Directory= value V holding a specifier, under its TOP: each field of each word
    as /<top>/<field>, its specifier read by specifier_word (an absolute field or one with a .. step is
    refused by systemd at load, so it is no path)."""
    out = []
    for w in v.replace("%%", "\0").split():
        for part in w.split(":"):
            if not part or part.startswith("/") or ".." in part.split("/"):
                continue
            q = "/%s/%s" % (top, part)
            out.append(specifier_word(q, dirs=True) if "%" in q else made_plain(q.replace("\0", "%")))
    return out


def made_plain(q):
    """Absolute path Q, with no specifier, as a made path: simplified (tmpfiles_simplified), or PID1_UNREAD
    if a .. step is left. Paths are compared as strings (env_made_refusal), and PID 1 takes .. after the
    link before it (/var/run/../etc is /etc), so a .. is refused, not read lexically."""
    q = tmpfiles_simplified(q)
    return PID1_UNREAD if ".." in q.split("/") else q


class PrefixPath(str):
    """A made path read as the string its fixed part begins (specifier_paths)."""


def env_made_refusal(p, made):
    """Why a path PID 1 may make (MADE, pid1_made) reaches env path P in a writable ENV_TREES tree, or None:
    one at or above P, or at or under P's tree (mkdir_p_label makes a path's missing parents with its mode,
    so a path below /etc/agentos may make /etc/agentos), or a value the lint does not read. Paths are
    compared as strings: no link a made path may pass through ends at /, above a writable env tree or in one
    (link_refusals), and a .. is refused (made_plain), so no string outside the tree lands in it. A PrefixPath counts by string: it reaches
    P when P's tree begins with it or it begins with P's tree. /usr is the read-only verity image, where PID
    1 makes nothing, so no path counts there."""
    top = next(t for t in ENV_TREES if p.startswith(t + "/"))
    if top in ENV_READ_ONLY:
        return None
    for m, why in made:
        if m is PID1_UNREAD:
            # #6521 UX 7078400301 item 1: a *Directory= value is plain names under its top, never absolute
            step = (FINALIZE.DIR_FIX[2:] if why.split("=", 1)[0] in FINALIZE.UNIT_MADE_DIRS
                    else "write it as a plain absolute path, or drop it")
            return ("%s holds a path PID 1 may make that the lint does not read (a specifier, quote, escape, '..' "
                    "or relative path), which may be on its way; %s" % (why, step))
        if isinstance(m, PlantedWay):
            return ("%s names %s, which steps below %s, a directory a non-root user writes at run time, where a "
                    "link planted on its way may lead PID 1 anywhere when it starts the unit; move that path out of "
                    "it, or remove that setting from that unit" % (why, m, m.under))
        if isinstance(m, PrefixPath):
            hit = top.startswith(m) or m.startswith(top + "/")  # P begins with top
        else:
            hit = p == m or p.startswith(m.rstrip("/") + "/") or m == top or m.startswith(top + "/")
        if hit:
            return ("%s names %s, a directory PID 1 may make on its way when it starts the unit; remove that "
                    "setting from that unit" % (why, m))
    return None


# #6474 re-plan (#6506 Security 7077682648, step back; #6521 arbitration 7078402683): either manager makes a
# path for a unit through every link on its way (mkdir_parents_label and setup_exec_directory follow links),
# and a made path may sit in any writable tree (a *Directory= under either manager's tops, root's user
# manager's under /root and /run/user/0, a socket, a mount point or a watched path anywhere), while a link
# in read-only /usr may lead out of it. Three rounds resolved each made path through the links on its way
# and each missed one more form. Instead every link the tree holds or a tmpfiles.d L line makes, wherever it
# sits, is held to one rule at its resolved end, so a made path is compared as a string (env_made_refusal):
# that compare counts a path at, above or under a writable ENV_TREES tree, and made_plain refuses a .., so a
# link can bring a made path into such a tree only if it ends at /, at a directory above the tree, or at or
# under the tree. Such a link fails the run, whatever its kind; every other end cannot reach the tree.
# Links into what a non-root user writes are mkosi.finalize's link_refusal's (WORLD_WRITABLE, SERVICE_DIRS,
# box mounts), and links planted at run time are planted_ways' (#6519).


def link_refusals(finals):
    """One refusal per link in FINALS ({link: its resolved end}, boot_links with every) that ends at /, or at,
    above or under a writable ENV_TREES tree, naming the link, where it ends and the step, so one run names
    every link a build must drop."""
    writable = [t for t in ENV_TREES if t not in ENV_READ_ONLY]
    out = []
    for k, f in sorted(finals.items()):  # resolve() gives each end with no trailing /
        if not any(f == "/" or f == t or f.startswith(t + "/") or t.startswith(f + "/") for t in writable):
            continue
        out.append("%s, a link ending at %s, which is %s: a path PID 1 makes for a unit through it would land "
                   "where the lint does not compare; drop it (mkosi.conf RemoveFiles=, or the tmpfiles.d line) or "
                   "point it elsewhere (#6474)"
                   % (k, f, "in " + " or ".join(writable) if any(f == t or f.startswith(t + "/") for t in writable)
                      else "above " + " and ".join(writable)))
    return out


# #6519: a link planted at run time is in no build's tree, so it is refused where it may sit: below a
# directory a non-root user writes on the box (mkosi.finalize's WORLD_WRITABLE and SERVICE_DIRS, and every
# directory a unit's *Directory= makes, whoever runs that unit). PID 1's mkdir_parents_label follows a link
# at any step between such a directory and a made path (and at some paths themselves, WAY_LEAF_KEYS), so a
# made path whose way steps below one may land anywhere. Root's user manager's runtime
# directory (/run/user/0) is root's.
ROOT_RUNTIME = "/run/user/0"
# The settings whose own path PID 1 takes through a link there: a *Directory= (setup_exec_directory) and a
# mount's What= and Where= (a mount follows a link at either); a socket binds, a FIFO opens and a Symlinks=
# link is made at the path itself, none through a link already there.
WAY_LEAF_KEYS = set(FINALIZE.UNIT_MADE_DIRS) | {"What", "Where"}


class PlantedWay(str):
    """A made path (pid1_made) whose way steps below UNDER, a directory a non-root user writes at run time."""

    def __new__(cls, made, under):
        s = str.__new__(cls, made)
        s.under = under
        return s


def canonical(p, finals):
    """Path P with each link at its head (FINALS, boot_links with every) replaced by its end, so /var/lock/x
    reads as /run/lock/x. At most 41 steps (a longer chain boot_links refuses)."""
    for _ in range(41):
        k = max((k for k in finals if p == k or p.startswith(k + "/")), key=len, default=None)
        if k is None or finals[k] == k:
            break
        p = finals[k].rstrip("/") + p[len(k):]
    return p


def way_steps(m):
    """Made path M (pid1_made) as its steps after /, each (text, open, gone): a step holding a specifier is
    open, any name its fixed text begins (a name specifier holds no '/'), and GONE if it may expand to nothing
    (may_vanish: systemd's path_simplify then drops it from a *Directory= path)."""
    whole = getattr(m, "whole", None)
    return ([(c.split("%")[0].replace("\0", "%"), "%" in c, may_vanish(c)) for c in whole.split("/")[1:]]
            if whole is not None else [(c, False, False) for c in m.split("/")[1:] if c])


def step_meets(a, b):
    """Whether steps A and B (way_steps) may name one directory entry."""
    (x, xo), (y, yo) = a, b
    return x == y if not (xo or yo) else (x.startswith(y) or y.startswith(x)) if xo and yo else \
        y.startswith(x) if xo else x.startswith(y)


def way_entries(steps, n, links):
    """The entries PID 1 may step on walking the first N of STEPS (way_steps; None, all), and every way those N may
    resolve. A specifier step is read as each thing its expansion may be (#6822 L3 rounds 1-3): nothing (a GONE
    step, which leaves the way as it was), any one entry its fixed text begins, or any link at that entry's
    path (LINKS, by depth: (its steps, its end's)), whose resolved end the walk then goes on from; a fixed
    step is its entry, or the link's end if a link is there. Each step of the walk consumes one of STEPS, so
    it ends within N."""
    seen, ways = set(), {()}
    for t, o, gone in steps[:n]:
        t = (t, o)
        nxt = set(ways) if gone else set()
        for r in ways:
            raw = r + (t,)
            seen.add(raw)
            ends = [es for ks, es in links.get(len(raw), ()) if all(map(step_meets, ks, raw))]
            if not ends or any(o for _, o in raw):
                nxt.add(raw)  # an entry no link is at, or an open one that may name another (a closed one meets
                # a link only by its path)
            seen.update(ends)
            nxt.update(ends)
        ways = nxt
    return seen, ways


def planted_ways(made, finals):
    """MADE (pid1_made) with each path whose way steps below a directory a non-root user writes at run time
    as a PlantedWay: an entry PID 1 makes or walks (the directories above it, and a WAY_LEAF_KEYS path itself),
    through every link FINALS (boot_links with every) holds, that may lie below one, a step holding a specifier
    counting as any name its fixed text begins and any link at it (way_entries)."""
    links = {}
    for k, e in finals.items():
        e = canonical(e.rstrip("/") or "/", finals)
        if e != k:
            ks = tuple((c, False) for c in k.split("/") if c)
            links.setdefault(len(ks), []).append((ks, tuple((c, False) for c in e.split("/") if c)))
    dirs = [("/" + d, steps, None) for d in FINALIZE.WORLD_WRITABLE + FINALIZE.SERVICE_DIRS
            for steps in way_entries(way_steps("/" + d), None, links)[1]]
    dirs += [(m, steps, i) for i, (m, why) in enumerate(made)
             if m is not PID1_UNREAD and why.split("=", 1)[0] in FINALIZE.UNIT_MADE_DIRS
             for steps in way_entries(way_steps(m), None, links)[1]]
    out = []
    for i, (m, why) in enumerate(made):
        if m is PID1_UNREAD:
            out.append((m, why))
            continue
        steps = way_steps(m)
        walked = len(steps) - (why.split("=", 1)[0] not in WAY_LEAF_KEYS)
        entries = sorted(way_entries(steps, walked, links)[0])
        hit = next((d for d, ds, j in dirs for x in entries
                    if j != i  # a *Directory= is not below itself
                    and len(x) > len(ds) and all(map(step_meets, x, ds))
                    # root's user manager's runtime directory is root's
                    and not (d == os.path.dirname(ROOT_RUNTIME)
                             and x[len(ds)] == (os.path.basename(ROOT_RUNTIME), False))), None)
        out.append((PlantedWay(m, hit), why) if hit else (m, why))
    return out


def env_files(view, units, packaged=lambda p: True, usr_view=None, uid=0):
    """Two {path: text} maps, by the path an EnvironmentFile= line gives, of the env files the tree holds
    at boot as a regular file. Every EnvironmentFile= value of every unit file in UNITS (ours or a
    package's, either manager), read as systemd reads it (env_values), is first held to env_path_refusal:
    one that fails it fails the run, naming the file and why (#6474 re-plan), with UID as root's (a test
    tree's owner). The first map: each a line of a file of ours names (#6002). The second (#6312): each a
    package's line names that is not byte-identical to a package's (PACKAGED), as a build step's edit to a
    package's file is; one the first holds is not repeated."""
    boot, out, pkg = BootView(view), {}, {}
    lines = tmpfiles_way_lines(boot, packaged, usr_view)
    mounts = mount_points(view)
    # #6519: every link's end, for planted_ways; a refusal boot_links raises waits for each value's own
    try:
        finals, deferred = boot_links(view, usr_view, every=True), None
    except SystemExit as e:
        finals, deferred = {}, e
    made = planted_ways(pid1_made(units), finals)
    for u in units:
        for f in u["files"]:
            for v in env_values(f):
                if v == "":
                    continue  # an empty value resets the list and names no file
                why = env_path_refusal(boot, v, lines, mounts, uid, made)
                if why:
                    # #6506 UX 7077742901: the step follows the cause; only a cause in the value itself is the
                    # reading unit's to fix, so only then does a package's unit get the mask step
                    own = why.startswith(OWN)
                    why = why[len(OWN):] if own else why
                    if own:
                        why += ("; name an env file under %s, a fixed path" % " or ".join(ENV_TREES) if f["ours"] else
                                "; the unit is a package's, so mask it (a link to /dev/null of its name in "
                                "/etc/systemd/system), replace it whole with a unit of ours of the same name, or "
                                "drop the package")
                    raise SystemExit("unit rules: %s: EnvironmentFile=%s: %s (#6474)"
                                     % (f.get("path", "a unit file"), v, why))
                p = v[1:] if v.startswith("-") else v
                if p in out or boot.kind(p) != 0o100000:
                    continue
                if f["ours"]:
                    out[p] = boot.text(p)
                    pkg.pop(p, None)
                elif p not in pkg and not packaged(p):
                    pkg[p] = boot.text(p)
    # after each value's own refusal, which names the unit; a made path's rests on this (env_made_refusal)
    if deferred:
        raise deferred
    bad = link_refusals(finals)
    if bad:
        raise SystemExit("unit rules: " + "\nunit rules: ".join(bad))
    return out, pkg


def merged(view, link):
    """Whether LINK is a merged-/usr top link as a package lays it out: one of MERGED, resolving in the
    tree to /usr/<its name> (#4779 Security R-b: /lib -> etc made our /etc files a
    package's)."""
    return link in MERGED and view.resolve(link)[0] == "/usr" + link


def dpkg_packaged(out):
    """For a view, whether a file of build OUT is byte-identical to one a package installed: dpkg's
    md5sums (mkosi.postinst's agentos.dpkg-md5sums) and the conffiles in its status file. A listed path
    counts only resolved through MERGED links alone, each to /usr/<its name> (merged()): any other link on
    it may be ours (#4779 Security 2)."""
    listed = []
    for line in (pathlib.Path(out) / "agentos.dpkg-md5sums").read_text().splitlines():
        md5, _, p = line.partition("  ")
        if md5 and p:
            listed.append(("/" + p, md5))
    conf = False
    for line in (pathlib.Path(out) / "agentos.dpkg-status").read_text().splitlines():
        if line.startswith("Conffiles:"):
            conf = True
        elif conf and line.startswith(" "):
            f = line.split()
            if len(f) >= 2 and f[0].startswith("/"):
                listed.append((f[0], f[1]))
        else:
            conf = False
    if not listed:
        raise SystemExit("unit rules: no package's files listed in %s" % out)

    def for_view(view):
        want = {}
        for p, md5 in listed:
            final, links = view.resolve(p)
            if all(merged(view, l) for l in links):
                want.setdefault(final, set()).add(md5)

        def packaged(p):
            if p not in want or view.kind(p) != 0o100000:
                return False
            return hashlib.md5(view.data(p)).hexdigest() in want[p]
        # every path a package installed, whatever its links or bytes now: as dpkg laid it out, through a
        # merged top link to /usr/<its name> only (#5072 Security round 6: a link of ours took a listed
        # path out of want, so out of listed too)
        packaged.listed = {"/usr" + p if p.split("/")[1:2] and "/" + p.split("/")[1] in MERGED
                           and merged(view, "/" + p.split("/")[1]) else p for p, _ in listed}
        return packaged
    return for_view


# The runner's user manager directories under /usr, hidden in a fixture as its system ones are (#6002).
FIXTURE_USER = ("usr/lib/systemd/user", "usr/local/lib/systemd/user", "usr/share/systemd/user",
                "usr/local/share/systemd/user", "usr/lib/systemd/user-generators",
                "usr/local/lib/systemd/user-generators")


def fixture(root, packaged_list):
    """Records of a fixture tree under the runner's systemd: ROOT/usr overlaid on the runner's /usr, with
    the runner's own unit and generator directories hidden (FIXTURE_USER's too), so only the fixture's units
    load. Of the runner's generators only systemd's fstab one runs (a package's, snapd's, writes units of
    its own)."""
    root = pathlib.Path(root)
    for sub in ("usr/lib/systemd/system", "usr/local/lib/systemd/system", "proc", "sys", "dev", "run", "tmp",
                "var/tmp", "etc/systemd/system") + FIXTURE_USER:
        if not any(os.path.islink(root / sub.rsplit("/", i)[0]) for i in range(sub.count("/") + 1)):
            (root / sub).mkdir(parents=True, exist_ok=True)
    for n in ("bin", "lib", "lib64", "sbin"):
        if not os.path.lexists(root / n):
            (root / n).symlink_to("usr/" + n)
    if not (root / "etc/machine-id").exists():
        (root / "etc/machine-id").write_text("0123456789abcdef0123456789abcdef\n")
    gen = root / "usr/lib/systemd/system-generators"
    gen.mkdir(parents=True, exist_ok=True)
    shutil.copy2(os.path.realpath("/usr/lib/systemd/system-generators/systemd-fstab-generator"),
                 gen / "systemd-fstab-generator")
    (root / "usr/local/lib/systemd/system-generators").mkdir(parents=True, exist_ok=True)
    for d in ("usr/lib/systemd/system", "usr/local/lib/systemd/system", "usr/lib/systemd/system-generators",
              "usr/local/lib/systemd/system-generators") + FIXTURE_USER:
        os.setxattr(root / d, "trusted.overlay.opaque", b"y", follow_symlinks=False)
    os.chmod(root, 0o755)
    lines = [l for l in pathlib.Path(packaged_list).read_text().splitlines() if l]
    listed = {l for l in lines if not l.startswith("listed ")}
    packaged = lambda p: p in listed  # noqa: E731
    packaged.listed = listed | {l[len("listed "):] for l in lines if l.startswith("listed ")}
    with tempfile.TemporaryDirectory() as m:
        subprocess.run(["mount", "-t", "overlay", "-o", "ro,lowerdir=%s:/usr" % (root / "usr"), "overlay", m],
                       check=True)
        try:
            return lint(root, m, "", lambda view: packaged, own_usr=True)
        finally:
            subprocess.run(["umount", m], check=False)


def main(argv):
    control = argv[:1] == ["--control"]
    if len(argv) == 3 and argv[0] == "--fixture":
        recs = fixture(argv[1], argv[2])
    elif len(argv) == 2 + control:
        out, version = argv[control:]
        root, usr, cmdline, cleanup = offline_systemd.built_tree(out, version)
        try:
            recs = lint(root, usr, cmdline, dpkg_packaged(out), CONTROL if control else None)
        finally:
            cleanup()
        recs["want"] = CONTROL_WANT if control else ""
    else:
        sys.exit(__doc__)
    json.dump(recs, sys.stdout, indent=0, sort_keys=True)


if __name__ == "__main__":
    main(sys.argv[1:])
