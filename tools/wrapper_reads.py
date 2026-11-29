#!/usr/bin/env python3
"""The dlsym reads of image/import_sweep.allow's [wrapper] libraries, as a listing a pin bump diffs (#6872).

    tools/wrapper_reads.py read ROOT [--allow FILE] [--listing FILE]   read the [wrapper] files under ROOT into the
                                                    listing in place (other pins' blocks kept)
    tools/wrapper_reads.py check [--allow FILE] [--listing FILE]   hold the committed listing to the pins

A [wrapper] entry exempts a library that imports dlsym or dlvsym from counting as a lookup, because its
calls pass only names of its own, or a caller's name only through an export LOOKUP_FUNCS counts
(image/import_sweep.py). That was read by hand at each pin (#6832). `read` repeats the read from the
library's bytes and its debug symbols, so a new pin's reading is a diff of tools/wrapper_reads.txt:

  ROOT holds the library at its place (ROOT/usr/lib/x86_64-linux-gnu/...) and its separate debug file at
  ROOT/usr/lib/debug/.build-id/XX/REST.debug, the layout `dpkg-deb -x` of the package and its -dbgsym
  package gives (deb.debian.org/debian and deb.debian.org/debian-debug, pool/main/...). Each file under
  ROOT matching a [wrapper] glob and pinned by its SHA-256 is read; a pinned file whose debug file is
  missing, or holds another build ID, is an error.

The read, per library (objdump and readelf from binutils; all addresses from the library itself, function
names and extents from the debug file's symbol table), trusts one shape and nothing else (#6877).
Scope (#6872, D-321): the read is sound for the toolchain's output of the pinned,
digest-checked build. Bytes built by hand or hostile are out of scope, since a hostile pinned library
already runs its own code in the process. Any shape the read does not recognise fails closed: it opens a
call or fails the read, so out-of-scope bytes can cause only a false red.
  1. Every call site is listed, in the function holding it, or as "(code@ADDR)" for code outside the PLT
     under no function symbol (always open). A call site is a call or jmp to dlsym's or dlvsym's PLT stub,
     or through its GOT slot. Any other reference to a sink's stub or slot (a lea or load in code, a data
     relocation) takes its address, and its holder is listed open. A transfer into the PLT other than to
     an import stub's start, or a read of the lazy resolver's reserved GOT slots, is listed open as
     "(resolver)". A direct transfer that lands inside a decoded instruction, or on bytes the disassembly
     did not decode, is listed open as "(hidden)".
  2. A call's name is fixed only when a rip-relative lea of a NUL-terminated string in read-only data,
     or a mov of a RELRO pointer to one that only a RELATIVE relocation fills (a symbol's slot can be
     rebound by the loader to another definition), with no prefix, writes %rsi in the call's basic block; each
     instruction between is a no-op, a mov from one general register to another, or a register's xor
     with itself, none of them %rsi,
     whatever its prefixes (an allow-test: any other instruction breaks the shape); no direct transfer of any kind lands after the load; and the function holds no indirect jump.
  3. Every other call is open, and passes only with a hand line tied to its pin. The read walks no
     callers and trusts no export: who enters a function, and how, is the hand read's to answer.

The listing, one block per pinned file, sorted, with no addresses (but "(code@ADDR)") so that only a
change of what the library does changes it:
  [GLOB sha256=HEX]
  call FUNCTION SINK            a function calling dlsym or dlvsym (SINK), taking its address, or
                                reaching "(resolver)" or "(hidden)" code
    name "NAME"                 a call whose name is fixed (and names no lookup function)
    open FUNCTION: WHY          a call whose name is not
  hand FUNCTION forwards EXPORT ... (#ISSUE)   written by a person, never by `read` (below)

`check` (CI, tests/test_wrapper_reads.py) needs no binaries: the listing holds one block per [wrapper]
pin and no other, and every open call has a hand line for its function in its block. A hand line is
written after reading by hand where the function's names come from, over every way it is entered (calls,
pointers, fall-through, in-library callers of the exports it names), and names each export that forwards
a caller's name (each in LOOKUP_FUNCS, which the sweep counts as a lookup of its own) or none, and the
issue of that read. `read` updates the listing in place: it replaces the block of each pin it read,
keeps the blocks of pins not under ROOT, and carries a block's hand lines only while its pin is
unchanged, so new bytes are read by hand again. A pin bump so fails until the listing is read at the new
bytes, and the diff is the review.
x86-64 code only. Standard library, readelf and
objdump only. Exit 0 on success, 1 on a failed check, 2 on bad input.
"""
import argparse
import bisect
import collections
import fnmatch
import hashlib
import importlib.util
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "image"))
import import_sweep as sweep  # noqa: E402

# By path, as premerge loads its imports: a run with `python3 -I` keeps tools/ off sys.path.
_rm = importlib.util.spec_from_file_location("record_merge", HERE / "record_merge.py")
record_merge = importlib.util.module_from_spec(_rm)
_rm.loader.exec_module(record_merge)

LISTING = HERE / "wrapper_reads.txt"
HAND_FORMAT = "hand FUNCTION forwards EXPORT ... (#ISSUE), or forwards none"
SINKS = ("dlsym", "dlvsym")
# A 64-bit register for each of its names.
REG = {}
for _r in ("ax", "bx", "cx", "dx"):
    REG.update({"r" + _r: "r" + _r, "e" + _r: "r" + _r, _r: "r" + _r, _r[0] + "l": "r" + _r})
for _r in ("si", "di", "bp", "sp"):
    REG.update({"r" + _r: "r" + _r, "e" + _r: "r" + _r, _r: "r" + _r, _r + "l": "r" + _r})
REG["rip"] = "rip"
for _n in range(8, 16):
    REG.update({"r%d%s" % (_n, s): "r%d" % _n for s in ("", "d", "w", "b")})

PREFIXES = {"notrack", "bnd", "lock", "rep", "repz", "repnz", "repe", "repne", "data16", "addr32", "cs", "ds", "es", "fs",
            "gs", "ss", "xacquire", "xrelease"}  # addr32: ld relaxes a call through a GOTPCRELX slot to "addr32 call"
REX = re.compile(r"^rex(\.[WRXB]+)?$")  # objdump prints a REX byte the instruction does not need as a word of its own
LINE = re.compile(r"^\s*([0-9a-f]+):\t(.*)$")


def fail(why):
    sys.exit("wrapper reads: " + why)


def tool(*argv):
    p = subprocess.run(argv, capture_output=True, text=True)
    if p.returncode:
        fail("%s failed: %s" % (" ".join(argv[:2]), p.stderr.strip()[:500]))
    return p.stdout


def split_ops(s):
    """The comma-separated operands of S, commas inside parentheses kept."""
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
            continue
        depth += (ch == "(") - (ch == ")")
        cur += ch
    return out + [cur.strip()] if cur.strip() else out


Insn = collections.namedtuple("Insn", "addr mnem ops ref target pre")  # PRE: the prefix words, in order


def parse_insn(addr, text):
    """The Insn of one objdump line: REF is the address a rip-relative operand names (objdump's # comment),
    TARGET the address a direct call or jump goes to."""
    text, _, comment = text.partition("#")
    words, pre = text.split(None, 1), []
    while words and (words[0] in PREFIXES or REX.match(words[0])) and len(words) > 1:
        pre.append(words[0])
        words = words[1].split(None, 1)
    if not words:
        return Insn(addr, "", [], None, None, ())
    mnem, rest = words[0], (words[1] if len(words) > 1 else "")
    ref = int(comment.split()[0], 16) if comment.strip() and re.match(r"^[0-9a-f]+$", comment.split()[0]) else None
    target = None
    m = re.search(r"(?:^|\s)([0-9a-f]+) <[^>]*>$", text.strip())
    if m:  # objdump spells a direct branch, call, loop or xbegin target as "HEX <label>", behind any prefix
        target, rest = int(m.group(1), 16), ""
    return Insn(addr, mnem, split_ops(rest) if rest else [], ref, target, tuple(pre))


def plain(i, reg):
    """Whether I, between a name's load and its call, is one of the two forms that cannot change REG or leave
    the block: a no-op, a mov from one general register to another, or a register zeroed by xor with itself
    (RTLD_DEFAULT), none of them REG."""
    if i.target is not None:
        return False
    if i.mnem in ("nop", "nopw", "nopl", "nopq"):
        return True
    regs = len(i.ops) == 2 and all(o.startswith("%") and REG.get(o[1:]) not in (None, reg, "rip") for o in i.ops)
    return regs and (i.mnem in ("mov", "movq", "movl") or i.mnem in ("xor", "xorl", "xorq") and i.ops[0] == i.ops[1])


class Library:
    """One library's code and data, as readelf and objdump read them, with names from its debug file."""

    def __init__(self, path, debug):
        self.path, self.data = path, pathlib.Path(path).read_bytes()
        self.sections = []  # (name, addr, size, offset, flags, nobits)
        for l in tool("readelf", "-W", "-S", str(path)).splitlines():
            m = re.match(r"^\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+\S+\s+([A-Za-z]*)\s", l)
            if m and int(m.group(3), 16):
                self.sections.append((m.group(1), int(m.group(3), 16), int(m.group(5), 16), int(m.group(4), 16),
                                      m.group(6), m.group(2) == "NOBITS"))
        self.relro = []
        for l in tool("readelf", "-W", "-l", str(path)).splitlines():
            t = l.split()
            if t and t[0] == "GNU_RELRO":
                self.relro.append((int(t[2], 16), int(t[2], 16) + int(t[5], 16)))
        self.relocs, self.kinds = {}, {}  # slot address -> ("addr", target) | ("sym", name); -> relocation type
        for l in tool("readelf", "-W", "-r", str(path)).splitlines():
            t = l.split()
            if len(t) < 3 or not t[2].startswith("R_X86_64_") or not re.match(r"^[0-9a-f]+$", t[0]):
                continue
            off, kind = int(t[0], 16), t[2][len("R_X86_64_"):]
            if kind == "RELATIVE":
                self.relocs[off] = ("addr", int(t[3], 16))
            elif kind in ("64", "GLOB_DAT", "JUMP_SLOT") and len(t) >= 5:
                value, name = int(t[3], 16), t[4].split("@")[0]
                add = int(t[6], 16) if len(t) >= 7 and t[5] == "+" else 0
                self.relocs[off] = ("addr", value + add) if value else ("sym", name)
                self.kinds[off] = kind
        self.funcs, self.objects = {}, []  # start -> (name, end); [(start, end, name)]
        names = collections.defaultdict(set)
        for l in tool("readelf", "-W", "-s", str(debug)).splitlines():
            t = l.split()
            if len(t) >= 8 and t[0].endswith(":") and t[6] != "UND" and t[2].isdigit() and int(t[2]):
                start, size = int(t[1], 16), int(t[2])
                if t[3] == "FUNC":
                    names[(start, size)].add(t[7])
                elif t[3] in ("OBJECT", "TLS"):
                    self.objects.append((start, start + size, t[7]))
        for (start, size), n in names.items():
            if start not in self.funcs or self.funcs[start][1] - start < size:
                self.funcs[start] = (min(n), start + size)
        self.objects.sort()
        self.starts = sorted(self.funcs)
        self._disassemble()

    def _disassemble(self):
        self.insns, self.plt, stub = [], {}, []  # [Insn] in address order; stub address -> imported name
        section = label = None
        for l in tool("objdump", "-d", "-w", "--no-show-raw-insn", str(self.path)).splitlines():
            if l.startswith("Disassembly of section "):
                section = l[len("Disassembly of section "):].rstrip(":")
                continue
            m = re.match(r"^([0-9a-f]+) <(.*)>:$", l)
            if m:
                label = m.group(2)
                if section.startswith(".plt") and label.endswith("@plt"):
                    self.plt[int(m.group(1), 16)] = label[:-len("@plt")].split("@")[0]
                continue
            m = LINE.match(l)
            if m:
                self.insns.append(parse_insn(int(m.group(1), 16), m.group(2)))
                stub.append(section.startswith(".plt"))
        self._resync(stub)
        self.at = {i.addr: n for n, i in enumerate(self.insns)}
        self.plt_starts = sorted(self.plt)
        self.unowned, run = {}, None  # insn index -> UNOWNED owner of code outside PLT under no function symbol
        for n, i in enumerate(self.insns):
            if stub[n] or self.func_at(i.addr) is not None:
                run = None
                continue
            run = run or UNOWNED % i.addr
            self.unowned[n] = run
        self.jumpers = collections.defaultdict(list)  # address -> indexes of jumps to it
        self.indirect = set()  # starts of functions holding an indirect jump (not a tail call through a GOT slot)
        for n, i in enumerate(self.insns):
            if i.target is not None:  # any direct transfer: jcc, jmp, call, loop, jrcxz, xbegin
                self.jumpers[i.target].append(n)
            if i.mnem.startswith("jmp") and i.ops and i.ops[0].startswith("*") and i.target is None \
                    and not (i.ref is not None and i.ref in self.relocs):
                f = self.func_at(i.addr)
                if f is not None:
                    self.indirect.add(f)

    def _resync(self, stub):
        """Decode each function from its own start: a linear sweep that met data in the text (an assembler's
        tables) can run on across a start, so each such function, to the next start, is decoded again."""
        addrs = [i.addr for i in self.insns]
        have, code = set(addrs), [(x[1], x[1] + x[2]) for x in self.sections if "X" in x[4]]
        top = max(b for a, b in code) if code else 0
        redo = [(s, self.starts[k + 1] if k + 1 < len(self.starts) else top) for k, s in enumerate(self.starts)
                if s not in have and any(a <= s < b for a, b in code)]
        for s, end in reversed(redo):  # from the last, so earlier indexes stand
            new = [parse_insn(int(m.group(1), 16), m.group(2)) for m in map(LINE.match, tool(
                "objdump", "-d", "-w", "--no-show-raw-insn", "--start-address=%d" % s, "--stop-address=%d" % end,
                str(self.path)).splitlines()) if m]
            lo, hi = bisect.bisect_left(addrs, s), bisect.bisect_left(addrs, end)
            self.insns[lo:hi], stub[lo:hi] = new, [False] * len(new)

    def func_at(self, addr):
        """The start of the function holding ADDR, or None."""
        k = bisect.bisect_right(self.starts, addr) - 1
        if k >= 0 and addr < self.funcs[self.starts[k]][1]:
            return self.starts[k]
        return None

    def name(self, start):
        return self.funcs[start][0] if start in self.funcs else "0x%x" % start

    def plt_kind(self, addr):
        """None outside the PLT; "import" at a stub's start for another import; the sink's name anywhere in its
        stub; else "resolver" (the lazy-binding entry, a stub's interior, a lazy slot's push-and-jump)."""
        s = self.section_of(addr)
        if not s or not s[0].startswith(".plt"):
            return None
        k = bisect.bisect_right(self.plt_starts, addr) - 1
        a = self.plt_starts[k] if k >= 0 else None
        if a is not None and self.plt[a] in SINKS and self.section_of(a) == s:
            return self.plt[a]
        return "import" if addr in self.plt else "resolver"

    def reserved(self, addr):
        """Whether ADDR is in .got.plt's three reserved slots (the dynamic section, the link map, the resolver)."""
        s = next((s for s in self.sections if s[0] == ".got.plt"), None)
        return bool(s) and s[1] <= addr < s[1] + 24

    def section_of(self, addr):
        for s in self.sections:
            if s[1] <= addr < s[1] + s[2]:
                return s
        return None

    def object_of(self, addr):
        k = bisect.bisect_right(self.objects, (addr, float("inf"), "")) - 1
        if k >= 0 and self.objects[k][0] <= addr < self.objects[k][1]:
            return self.objects[k]
        return None

    def constant(self, addr):
        """True when ADDR is in read-only or RELRO data (no code)."""
        s = self.section_of(addr)
        if not s or s[5] or "X" in s[4]:
            return False
        return "W" not in s[4] or any(a <= addr < b for a, b in self.relro)

    def string(self, addr):
        """The NUL-terminated printable string at ADDR in read-only data, or None."""
        s = self.section_of(addr)
        if not s or s[5] or "W" in s[4] or "X" in s[4]:
            return None
        off = s[3] + addr - s[1]
        end = self.data.find(b"\0", off, s[3] + s[2])
        raw = self.data[off:end] if end >= 0 else b""
        if not raw or not all(0x20 < c < 0x7f for c in raw):
            return None
        return raw.decode()

class Reader:
    """The call sites of dlsym and dlvsym in one Library, with their fixed names."""

    def __init__(self, lib):
        self.lib = L = lib
        self.sites = []  # (insn index, owner: function start or "(code@ADDR)", sink)
        self.opens = set()  # (holder: function or object start, or a string; sink or marker; why)
        slots = {off: v[1] for off, v in L.relocs.items() if v[0] == "sym" and v[1] in SINKS}
        for off, sink in slots.items():
            if L.kinds.get(off) not in ("JUMP_SLOT", "GLOB_DAT"):  # a data relocation naming it: stored
                self.opens.add((self.holder(off), sink, TAKEN % sink))
        for off, (kind, v) in L.relocs.items():
            k = L.plt_kind(v) if kind == "addr" else None
            if k not in (None, "import"):
                self.opens.add((self.holder(off), k if k != "resolver" else RESOLVER, TAKEN % k if k in SINKS
                                else OPEN_RESOLVER))
        for n, i in enumerate(L.insns):
            f = L.func_at(i.addr) or L.unowned.get(n)  # code no symbol covers is an owner of its own, always open
            if f is None:
                continue  # a PLT stub
            branch = i.mnem.startswith(("call", "jmp"))
            through = branch and bool(i.ops) and i.ops[0].startswith("*")
            if i.ref is not None:
                if through and i.ref in slots:
                    self.sites.append((n, f, slots[i.ref]))
                elif i.ref in slots:
                    self.opens.add((f, slots[i.ref], TAKEN % slots[i.ref]))
                elif L.reserved(i.ref):
                    self.opens.add((f, RESOLVER, OPEN_RESOLVER))
                k = L.plt_kind(i.ref)
                if k in SINKS:
                    self.opens.add((f, k, TAKEN % k))
                elif k == "resolver":
                    self.opens.add((f, RESOLVER, OPEN_RESOLVER))
            if i.target is not None:
                k = L.plt_kind(i.target)
                if k in SINKS and branch and i.target in L.plt:
                    self.sites.append((n, f, k))
                elif k in SINKS:  # a jcc, loop or other transfer to the stub, or into it
                    self.opens.add((f, k, TAKEN % k))
                elif k == "resolver":
                    self.opens.add((f, RESOLVER, OPEN_RESOLVER))
                elif k is None and i.target not in L.at:
                    self.opens.add((f, HIDDEN, OPEN_HIDDEN))

    def holder(self, off):
        o = self.lib.object_of(off)
        return o[0] if o else "(%s)" % (self.lib.section_of(off) or ("data",))[0]

    def fixed(self, n):
        """The name the call at instruction N is given in %rsi, when it is in the one shape read as fixed: a
        rip-relative lea of a read-only string, or a load into %rsi of a RELRO pointer to one that only a
        RELATIVE relocation (no symbol, so the loader cannot rebind it) fills, with no prefix, in the call's basic
        block, with only plain() instructions between; in a function holding no indirect jump. Else None."""
        L, f, reg = self.lib, self.lib.func_at(self.lib.insns[n].addr), "rsi"
        if f is None or f in L.indirect:
            return None
        for k in range(n - 1, max(n - 1 - WINDOW, -1), -1):
            i, after = L.insns[k], L.insns[k + 1]
            if after.addr in L.jumpers or after.addr in L.funcs or L.func_at(i.addr) != f:
                return None  # the block starts after i: another path may reach the call
            if len(i.ops) == 2 and i.ops[1] == "%" + reg and i.ops[0].endswith("(%rip)") and i.ref is not None:
                if i.pre or not re.match(r"^-?0x[0-9a-f]+\(%rip\)$", i.ops[0]):  # a segment ("%fs:") or other
                    return None  # prefix moves the address read: not the shape
                if i.mnem == "lea":
                    return L.string(i.ref)
                if i.mnem in ("mov", "movq") and L.constant(i.ref) and L.relocs.get(i.ref, ("",))[0] == "addr" \
                        and i.ref not in L.kinds:  # a RELATIVE slot: a symbol's GOT or data slot may be rebound
                    return L.string(L.relocs[i.ref][1])
                return None
            if not plain(i, reg):  # an allow-test: anything the read does not know as harmless breaks the shape
                return None
        return None

    def listing(self):
        """The listing lines of this library (no header)."""
        L, calls = self.lib, collections.defaultdict(set)
        for n, f, sink in self.sites:
            name = self.fixed(n)
            if name in LOOKUP_NAMES:  # dlsym(h, "dlsym") hands back a lookup function: its names are not fixed
                name, why = None, OPEN_LOOKUP
            elif name is None:
                why = OPEN_UNOWNED if isinstance(f, str) else OPEN_INDIRECT if f in L.indirect else OPEN_NAME
            calls[(f if isinstance(f, str) else L.name(f), sink)].add(("name", name) if name is not None else ("open", why))
        for holder, sink, why in self.opens:
            calls[(holder if isinstance(holder, str) else describe(L, holder), sink)].add(("open", why))
        lines = []
        for (fname, sink), leaves in sorted(calls.items()):
            lines.append("call %s %s" % (fname, sink))
            lines += sorted('  name "%s"' % o[1] if o[0] == "name" else "  open %s: %s" % (fname, o[1]) for o in leaves)
        return lines


def describe(L, addr):
    o = L.object_of(addr)
    if o:
        return o[2]
    if addr in L.funcs:
        return L.name(addr)
    s = L.section_of(addr)
    return s[0] if s else "an unmapped address"


def build_id(path):
    # readelf exits 1 on a debug file's empty (NOBITS) notes, after printing the build ID's.
    out = subprocess.run(["readelf", "-n", str(path)], capture_output=True, text=True).stdout
    m = re.search(r"Build ID: ([0-9a-f]+)", out)
    return m.group(1) if m else None


HAND = re.compile(r"^hand (\S+) forwards (none|\S+(?: \S+)*) \(#\d+\)$")
TAKEN = "the address of %s is taken"
RESOLVER, HIDDEN = "(resolver)", "(hidden)"
OPEN_RESOLVER = "it reaches the PLT other than at an import stub's start, or the lazy resolver's GOT slots"
OPEN_HIDDEN = "a direct transfer lands on bytes the disassembly did not decode as an instruction start"
UNOWNED = "(code@%x)"  # the owner of a run of code under no function symbol (hand assembly without .type/.size)
OPEN_NAME = "the name is not a fixed string loaded just before the call"
OPEN_LOOKUP = "the fixed name is a lookup function"
# A fixed name that resolves a lookup function, whose result takes a caller's name: the sinks, the exports
# LOOKUP_FUNCS counts, glibc's dlopen family and its private aliases of dlsym and dlvsym.
LOOKUP_NAMES = set(SINKS) | set(sweep.LOOKUP_FUNCS) | {"dlopen", "dlmopen", "__libc_dlsym", "__libc_dlvsym",
                                                        "__libc_dlopen_mode", "_dl_sym", "_dl_vsym"}
OPEN_INDIRECT = "the function holds an indirect jump"
OPEN_UNOWNED = "the call is in code under no function symbol"
WINDOW = 16  # instructions read back from a call for its name


def read(root, allow, kept=""):
    """The listing of every [wrapper] file under ROOT that its pin names. A block's hand lines are carried
    over from the listing KEPT only while its pin is the same: new bytes are read by hand again."""
    root, out, found = pathlib.Path(root), [], set()
    hands = {k: [l for l in v if l.startswith("hand ")] for k, v in blocks(kept).items()}
    entries = sweep.read_allow(allow)[3]
    for p in sorted(x for x in root.rglob("*") if x.is_file() and not x.is_symlink()):
        place = "/" + str(p.relative_to(root))
        for e in entries:
            if not fnmatch.fnmatchcase(place, e.glob):
                continue
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            if digest not in e.sha256:
                print("wrapper reads: %s is not at a pin of %s (sha256=%s); skipped" % (place, e.glob, digest),
                      file=sys.stderr)
                continue
            bid = build_id(p)
            debug = root / "usr/lib/debug/.build-id" / bid[:2] / (bid[2:] + ".debug") if bid else None
            if not bid:
                fail("%s has no build ID note, so no debug file can be matched to it" % place)
            if not debug or not debug.is_file() or build_id(debug) != bid:
                fail("%s has no debug file of its build ID %s under %s" % (place, bid, root))
            out.append("[%s sha256=%s]" % (e.glob, digest))
            out.extend(Reader(Library(p, debug)).listing())
            out.extend(hands.get((e.glob, digest), []))
            out.append("")
            found.add((e.glob, digest))
    return out, found


def read_listing(path):
    """The text of the listing at PATH, a declared list (record_merge.read_list), its lines checked (blocks)."""
    text = record_merge.read_list(path, "tools/wrapper_reads.txt")
    blocks(text, path)
    return text


def update(root, allow, path):
    """Read the [wrapper] files under ROOT into the listing at PATH in place: a block read replaces its pin's
    block, a pin not under ROOT keeps its block, and a block for no pin is dropped. Returns the pins read."""
    path = pathlib.Path(path)
    kept = read_listing(path) if path.is_file() else ""
    lines, found = read(root, allow, kept)
    new, old = blocks("\n".join(lines)), blocks(kept)
    pins = {(e.glob, h) for e in sweep.read_allow(allow)[3] for h in e.sha256}
    out = []
    for key in sorted(pins & (set(new) | set(old))):
        out += ["[%s sha256=%s]" % key] + (new[key] if key in new else old[key]) + [""]
    for g, h in sorted(set(old) - pins):
        print("wrapper reads: dropped the block of %s sha256=%s, no [wrapper] pin" % (g, h), file=sys.stderr)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text("\n".join(out) + ("\n" if out else ""))
    tmp.replace(path)
    return found


def blocks(text, path="listing"):
    """{(glob, sha256): [lines]} of a listing, or exits naming a malformed line. Lines end at "\n" only, and a
    character outside printable ASCII is refused, so no line holds a break an editor or a diff hides."""
    out, cur = {}, None
    for n, l in enumerate(text.split("\n"), 1):
        if any(not 0x20 <= ord(c) < 0x7f for c in l):
            fail("%s:%d: holds a character outside printable ASCII" % (path, n))
        m = re.match(r"^\[(\S+) sha256=([0-9a-f]{64})\]$", l)
        if m:
            if m.groups() in out:
                fail("%s:%d: %s is given twice" % (path, n, l))
            cur = out[m.groups()] = []
        elif l.strip():
            if cur is None:
                fail("%s:%d: %s is outside a block" % (path, n, l))
            cur.append(l)
    return out


def check(allow, listing_text):
    """The check's failures (an empty list when the listing holds)."""
    pins = {(e.glob, h) for e in sweep.read_allow(allow)[3] for h in e.sha256}
    got, errs = blocks(listing_text), []
    for g, h in sorted(pins - set(got)):
        errs.append("%s sha256=%s has no block: read it again (tools/wrapper_reads.py read)" % (g, h))
    for g, h in sorted(set(got) - pins):
        errs.append("%s sha256=%s is no [wrapper] pin: drop its block" % (g, h))
    for (g, h), lines in sorted(got.items()):
        if not any(l.startswith("call ") for l in lines):
            errs.append("%s: its block lists no dlsym or dlvsym call" % g)
        hand, needs, call = {}, {}, None  # function -> forwards; function -> why it needs a hand line
        for l in lines:
            t = l.split()
            if t[0] == "call":
                call = t[1]
            elif t[0] == "open" and call is not None:
                needs.setdefault(call, l.split(": ", 1)[1])
            elif t[0] == "hand":
                m = HAND.match(l)
                if not m:
                    errs.append("%s: %s is not %s" % (g, l, HAND_FORMAT))
                    continue
                hand[m.group(1)] = m.group(2).split()
        for f in sorted(set(needs) - set(hand)):
            errs.append('%s: %s: %s: read by hand where its names come from, then add the line '
                        '"hand %s forwards EXPORT ... (#ISSUE)" or "hand %s forwards none (#ISSUE)"'
                        % (g, f, needs[f], f, f))
        for f in sorted(set(hand) - set(needs)):
            errs.append("%s: hand %s names no call the block lists open: drop it" % (g, f))
        for f, es in sorted(hand.items()):
            for e in es:
                if e != "none" and e not in sweep.LOOKUP_FUNCS:
                    errs.append("%s: %s forwards a caller's name through %s and is not in LOOKUP_FUNCS" % (g, e, f))
    return errs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("read")
    r.add_argument("root")
    r.add_argument("--allow", default=str(sweep.ALLOW))
    r.add_argument("--listing", default=str(LISTING))
    c = sub.add_parser("check")
    c.add_argument("--allow", default=str(sweep.ALLOW))
    c.add_argument("--listing", default=str(LISTING))
    a = ap.parse_args(argv)
    if a.cmd == "read":
        found = update(a.root, a.allow, a.listing)
        for g, h in sorted(found):
            print("wrapper reads: read %s sha256=%s" % (g, h), file=sys.stderr)
        return 0
    errs = check(a.allow, read_listing(a.listing))
    for e in errs:
        print("wrapper reads: " + e, file=sys.stderr)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
