#!/usr/bin/env python3
"""The dlsym reads of image/import_sweep.allow's [wrapper] libraries, as a listing a pin bump diffs (#6872).

    tools/wrapper_reads.py read ROOT [--allow FILE]   print the listing of the [wrapper] files under ROOT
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
names and extents from the debug file's symbol table):
  1. dlsym's and dlvsym's PLT stubs and GOT slots, from the relocations; every call or tail jump to one,
     direct or through the slot, is a call site, in the function holding it.
  2. Each site's name argument (%rsi) is traced back over the control flow graph: through register
     moves, stack slots, loads and lea. It ends at a string in read-only data (a fixed name), a table in
     read-only or RELRO data (the strings its relocations point to), an argument of the function at its
     entry, or a value it cannot follow (a call's result, a writable object, an indirect jump's target),
     which is listed with why.
  3. An argument is followed to each direct caller of its function, and an exported function's argument
     is a name the export forwards. A function whose address is taken (lea, or a relocation in a table)
     is also called through a pointer, which is not followed: that is listed.
  4. The exports reaching a function are the first exports met walking back from it over direct calls,
     tail jumps and address takers (a table's holders, through tables of tables); `.init_array` and
     other unnamed data stand in as "(section)".

The listing, one block per pinned file, sorted, with no addresses so that only a change of what the
library does changes it:
  [GLOB sha256=HEX]
  call FUNCTION SINK            a function calling dlsym or dlvsym (SINK)
    reached EXPORT ...          the exports reaching it
    name "NAME"                 a fixed name at that site, through whatever arguments carried it
    name table OBJECT "NAME" ...  the names of a read-only table it is loaded from
    forward EXPORT arg N        EXPORT's argument N reaches the site as the name
    open FUNCTION: WHY          a name not followed further, then the exports reaching FUNCTION:
      reached EXPORT ...
  hand FUNCTION forwards EXPORT ... (#ISSUE)   written by a person, never by `read` (below)

`check` (CI, tests/test_wrapper_reads.py) needs no binaries: the listing holds one block per [wrapper]
pin and no other, and every forwarding export, and every export reaching an open name, is in
LOOKUP_FUNCS, so no export the sweep does not count passes on a name the read cannot fix. A pin bump
fails it until the listing is read again at the new bytes, and the diff is the review.

Indirect calls are where the read stops (#6877): a function whose name argument reaches a sink and whose
address is taken can be called through any indirect call, and without knowing where the pointer flows
every method call that passes a caller's argument is a candidate (1,722 exports of libcrypto 3.5.9 at
the pointer's slot offsets). So such a function fails the check, closed, until its block holds a hand
line naming every export that forwards a caller's name through the pointer, each in LOOKUP_FUNCS, and
the issue of that read. `read` never writes one: it carries a block's hand lines over from the
committed listing only while the block's pin is unchanged, so new bytes are read by hand again.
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
NAME_ARG = "rsi"  # the name is the second argument of both sinks
ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
CALLER_SAVED = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}

# A 64-bit register for each of its names.
REG = {}
for _r in ("ax", "bx", "cx", "dx"):
    REG.update({"r" + _r: "r" + _r, "e" + _r: "r" + _r, _r: "r" + _r, _r[0] + "l": "r" + _r})
for _r in ("si", "di", "bp", "sp"):
    REG.update({"r" + _r: "r" + _r, "e" + _r: "r" + _r, _r: "r" + _r, _r + "l": "r" + _r})
REG["rip"] = "rip"
for _n in range(8, 16):
    REG.update({"r%d%s" % (_n, s): "r%d" % _n for s in ("", "d", "w", "b")})

PREFIXES = {"notrack", "bnd", "lock", "rep", "repz", "repnz", "repe", "repne", "data16", "cs", "ds"}
UNCONDITIONAL = re.compile(r"^(jmp[q]?|ret[q]?|ud2|hlt)$")
NO_WRITE = re.compile(r"^(cmp[bwlq]?|test[bwlq]?|bt[wlq]?|u?comis[sd]|push[wq]?|nop[wlq]?|endbr64|j\w+|call[q]?)$")
# Instructions writing registers they do not name as their last operand.
IMPLICIT = (
    (re.compile(r"^(movs|stos|lods|cmps|scas)[bwlq]?$"), {"rsi", "rdi", "rcx", "rax"}),
    (re.compile(r"^(c[lqwd]to|c[wd]tl|cltq|i?mul[bwlq]?|i?div[bwlq]?)$"), {"rax", "rdx"}),
    (re.compile(r"^(syscall)$"), {"rax", "rcx", "r11"}),
    (re.compile(r"^(cpuid|rdtscp?)$"), {"rax", "rbx", "rcx", "rdx"}),
)
LINE = re.compile(r"^\s*([0-9a-f]+):\t(.*)$")
MEM = re.compile(r"^(-?0x[0-9a-f]+|-?\d+)?\((%\w+)?(?:,(%\w+))?(?:,(\d))?\)$")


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


Insn = collections.namedtuple("Insn", "addr mnem ops ref target")


def parse_insn(addr, text):
    """The Insn of one objdump line: REF is the address a rip-relative operand names (objdump's # comment),
    TARGET the address a direct call or jump goes to."""
    text, _, comment = text.partition("#")
    words = text.split(None, 1)
    while words and words[0] in PREFIXES and len(words) > 1:
        words = words[1].split(None, 1)
    if not words:
        return Insn(addr, "", [], None, None)
    mnem, rest = words[0], (words[1] if len(words) > 1 else "")
    ref = int(comment.split()[0], 16) if comment.strip() and re.match(r"^[0-9a-f]+$", comment.split()[0]) else None
    target = None
    m = re.match(r"^([0-9a-f]+) <", rest)
    if m and (mnem.startswith("j") or mnem.startswith("call")):
        target, rest = int(m.group(1), 16), ""
    return Insn(addr, mnem, split_ops(rest) if rest else [], ref, target)


def reg_of(op):
    return REG.get(op[1:]) if op.startswith("%") else None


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
        self.exports = collections.defaultdict(set)  # address -> export names
        for l in tool("readelf", "-W", "--dyn-syms", str(path)).splitlines():
            t = l.split()
            if len(t) >= 8 and t[0].endswith(":") and t[3] in ("FUNC", "IFUNC") and t[6] != "UND" \
                    and t[4] in ("GLOBAL", "WEAK") and t[5] in ("DEFAULT", "PROTECTED"):
                self.exports[int(t[1], 16)].add(t[7].split("@")[0])
        self.relocs = {}  # slot address -> ("addr", target) | ("sym", name)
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
        self.insns, self.plt = [], {}  # [Insn] in address order; stub address -> imported name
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
        self.at = {i.addr: n for n, i in enumerate(self.insns)}
        self.jumpers = collections.defaultdict(list)  # address -> indexes of jumps to it
        for n, i in enumerate(self.insns):
            if i.target is not None and i.mnem.startswith("j"):
                self.jumpers[i.target].append(n)

    def func_at(self, addr):
        """The start of the function holding ADDR, or None."""
        k = bisect.bisect_right(self.starts, addr) - 1
        if k >= 0 and addr < self.funcs[self.starts[k]][1]:
            return self.starts[k]
        return None

    def name(self, start):
        return self.funcs[start][0] if start in self.funcs else "0x%x" % start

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

    def callee(self, insn):
        """What a call or jump INSN goes to: ("sink", name), ("func", start), ("import", name) or None."""
        if insn.target is not None:
            if insn.target in self.plt:
                n = self.plt[insn.target]
                return self.by_name(n)
            if insn.target in self.funcs:
                return ("func", insn.target)
            return None
        if insn.ops and insn.ops[0].startswith("*") and insn.ref is not None and insn.ref in self.relocs:
            r = self.relocs[insn.ref]
            if r[0] == "sym":
                return self.by_name(r[1])
            if r[1] in self.funcs:
                return ("func", r[1])
        return None

    def by_name(self, n):
        if n in SINKS:
            return ("sink", n)
        for a, names in self.exports.items():
            if n in names and a in self.funcs:
                return ("func", a)
        return ("import", n)


class Reader:
    """The call sites, name origins and reaching exports of one Library."""

    def __init__(self, lib):
        self.lib = lib
        self.callers = collections.defaultdict(set)  # function start -> {(insn index, caller start)}
        self.takers = collections.defaultdict(set)  # function or object start -> {holder: start or "(section)"}
        self.sites = []  # (insn index, function start, sink)
        L = lib
        for n, i in enumerate(L.insns):
            f = L.func_at(i.addr)
            if i.mnem.startswith(("call", "jmp")):
                c = L.callee(i)
                if c and c[0] == "sink" and f is not None:
                    self.sites.append((n, f, c[1]))
                elif c and c[0] == "func" and c[1] != f and f is not None:
                    self.callers[c[1]].add((n, f))
                    continue
            if i.ref is not None and f is not None and not (i.ops and i.ops[0].startswith("*")):
                tgt = i.ref if i.ref in L.funcs else (L.object_of(i.ref) or (None,))[0]
                if tgt is not None and tgt != f:
                    self.takers[tgt].add(f)
        for off, (kind, v) in L.relocs.items():
            if kind != "addr":
                continue
            tgt = v if v in L.funcs else (L.object_of(v) or (None,))[0]
            if tgt is None:
                continue
            o = L.object_of(off)
            holder = o[0] if o else "(%s)" % ((L.section_of(off) or ("data",))[0])
            if holder != tgt:
                self.takers[tgt].add(holder)
        self._reached, self._before = {}, {}

    # -- reaching exports
    def reached(self, start):
        """The first exports met walking back from START (a function or object)."""
        if start in self._reached:
            return self._reached[start]
        self._reached[start] = set()
        seen, todo, out = {start}, [start], set()
        while todo:
            s = todo.pop()
            if isinstance(s, str):
                out.add(s)
                continue
            if s != start or start in self.lib.exports:
                if s in self.lib.exports:
                    out |= self.lib.exports[s]
                    continue
            for nxt in {c for _, c in self.callers.get(s, ())} | self.takers.get(s, set()):
                if nxt not in seen:
                    seen.add(nxt)
                    todo.append(nxt)
        self._reached[start] = out
        return out

    # -- name origins
    def preds(self, n):
        """Indexes of the instructions that can run just before instruction N."""
        L, out = self.lib, list(self.lib.jumpers.get(self.lib.insns[n].addr, ()))
        if n > 0:
            p = L.insns[n - 1]
            if not UNCONDITIONAL.match(p.mnem) and L.func_at(p.addr) is not None:
                out.append(n - 1)
        return out

    def is_entry(self, n):
        a = self.lib.insns[n].addr
        return a in self.lib.funcs and not self.lib.funcs[a][0].endswith(".cold") and ".cold." not in self.lib.funcs[a][0]

    def before(self, n, loc, guard=frozenset()):
        """The origins of location LOC (a register, or ("slot", base, text)) just before instruction N.
        GUARD holds the instructions whose definitions are being read already, so a loop ends."""
        key = (n, loc, guard)
        if key in self._before:
            return self._before[key]
        out, seen = set(), set()
        todo = [(n, loc)]
        while todo:
            m, loc = todo.pop()
            if (m, loc) in seen:
                continue
            seen.add((m, loc))
            f = self.lib.func_at(self.lib.insns[m].addr)
            if self.is_entry(m):
                if loc in ARGS:
                    out.add(("param", f, ARGS.index(loc) + 1))
                else:
                    out.add(("open", f, "%s at entry" % shown_loc(loc)))
                continue
            ps = self.preds(m)
            if not ps and padding(self.lib.insns[m]):
                continue  # alignment after a jump: no path runs it
            if not ps:
                out.add(("open", f, "%s on a path the code does not jump to directly" % shown_loc(loc)))
            for p in ps:
                d = self.defines(p, loc)
                if d is None:
                    todo.append((p, loc))
                elif p not in guard:
                    out |= d(guard | {p})
        self._before[key] = out
        return out

    def defines(self, p, loc):
        """None if instruction P leaves LOC as it was, else a function of SEEN giving LOC's origins after P."""
        L, i = self.lib, self.lib.insns[p]
        f = L.func_at(i.addr)
        m = i.mnem
        if isinstance(loc, tuple):  # a stack slot: written by a store to its text, lost if its base moves
            _, base, text = loc
            if i.ops and i.ops[-1] == text and not NO_WRITE.match(m):
                if m.startswith("mov") and reg_of(i.ops[0]):
                    r = reg_of(i.ops[0])
                    return lambda guard: self.before(p, r, guard)
                return lambda guard: {("open", f, "%s %s" % (m, text))}
            if base == "rsp" and (m.startswith(("push", "pop")) or (i.ops and reg_of(i.ops[-1]) == "rsp" and not NO_WRITE.match(m))):
                return lambda guard: {("open", f, "stack moved before %s" % text)}
            if i.ops and reg_of(i.ops[-1]) == base and base != "rsp" and not NO_WRITE.match(m):
                return lambda guard: {("open", f, "%s rewritten" % base)}
            return None
        if m.startswith("call"):
            if loc == "rax":
                c = L.callee(i)
                what = L.name(c[1]) if c and c[0] == "func" else (c[1] if c else "an indirect call")
                return lambda guard: {("open", f, "returned by %s" % what)}
            if loc in CALLER_SAVED:
                return lambda guard: {("open", f, "%%%s after a call" % loc)}
            return None
        for pat, regs in IMPLICIT:
            if pat.match(m) and loc in regs:
                return lambda guard: {("open", f, "%%%s written by %s" % (loc, m))}
        if m.startswith("xchg") and any(reg_of(o) == loc for o in i.ops):
            return lambda guard: {("open", f, "%%%s exchanged" % loc)}
        if m.startswith("pop") and i.ops and reg_of(i.ops[0]) == loc:
            return lambda guard: {("open", f, "%%%s popped" % loc)}
        if not i.ops or reg_of(i.ops[-1]) != loc or NO_WRITE.match(m):
            return None
        src = i.ops[0]
        if m.startswith("cmov"):
            return lambda guard: self.value(p, src, guard) | self.before(p, loc, guard)
        if m.startswith("lea"):
            return lambda guard: self.address(p, src, guard)
        if re.match(r"^mov(q|l|abs|slq|zbl|zwl|sbl|swl)?$", m) and len(i.ops) == 2:
            return lambda guard: self.value(p, src, guard)
        if re.match(r"^(add|sub|inc|dec)[bwlq]?$", m) and (len(i.ops) == 1 or src.startswith("$")):
            return lambda guard: {tabled(L, o) for o in self.before(p, loc, guard)}
        if re.match(r"^xor[lq]?$", m) and reg_of(src) == loc:
            return lambda guard: set()  # zero: no name
        return lambda guard: {("open", f, "%%%s computed by %s" % (loc, m))}

    def value(self, p, op, guard):
        """The origins of operand OP's value at instruction P."""
        L, i = self.lib, self.lib.insns[p]
        f = L.func_at(i.addr)
        if reg_of(op):
            return self.before(p, reg_of(op), guard)
        if op.startswith("$"):
            return set() if int(op[1:], 0) == 0 else {("open", f, "a constant %s" % op)}
        mm = MEM.match(op)
        if not mm:
            return {("open", f, "operand %s" % op)}
        disp, base, idx = int(mm.group(1) or "0", 0), reg_of(mm.group(2) or ""), mm.group(3)
        if base == "rip":
            return self.load(f, i.ref, exact=True)
        if base in ("rsp", "rbp") and not idx:
            return self.before(p, ("slot", base, op), guard)
        if base is None:
            return {("open", f, "operand %s" % op)}
        out = set()
        for o in self.before(p, base, guard):
            if o[0] == "addr":
                out |= self.load(f, o[1] + disp, exact=not idx)
            elif o[0] == "table":
                out.add(o)
            elif o[0] in ("param", "field"):
                out.add(("field", o[1], o[2]))
            else:
                out.add(o)
        return out

    def address(self, p, op, guard):
        """The origins of the address operand OP of lea at instruction P."""
        L, i = self.lib, self.lib.insns[p]
        f = L.func_at(i.addr)
        mm = MEM.match(op)
        if not mm:
            return {("open", f, "lea %s" % op)}
        disp, base, idx = int(mm.group(1) or "0", 0), reg_of(mm.group(2) or ""), mm.group(3)
        if base == "rip":
            return {("addr", i.ref)} if not idx else {tabled(L, ("addr", i.ref))}
        if base in ("rsp", "rbp"):
            return {("open", f, "a stack address")}
        if base is None:
            return {("open", f, "lea %s" % op)}
        out = set()
        for o in self.before(p, base, guard):
            if o[0] == "addr":
                out.add(tabled(L, ("addr", o[1] + disp)) if idx else ("addr", o[1] + disp))
            elif o[0] == "param":
                out.add(("field", o[1], o[2]))
            else:
                out.add(o)
        return out

    def load(self, f, addr, exact):
        """The origins of a pointer loaded from ADDR: exactly there, or anywhere in its table."""
        L = self.lib
        if addr is None:
            return {("open", f, "a load from an unknown address")}
        if addr in L.relocs and L.relocs[addr][0] == "sym":
            return {("open", f, "the address of %s" % L.relocs[addr][1])}
        if not L.constant(addr):
            o = L.object_of(addr)
            return {("open", f, "a load from writable %s" % (o[2] if o else (L.section_of(addr) or ("data",))[0]))}
        if exact and addr in L.relocs:
            return {("addr", L.relocs[addr][1])}
        o = L.object_of(addr)
        if not exact and o:
            return {("table", o[0])}
        return {("open", f, "a load from read-only data with no pointer")}

    def origins(self, n, reg):
        """The leaves of REG's origins just before instruction N, arguments followed to callers."""
        return self.follow(self.before(n, reg), set())

    def follow(self, found, seen):
        L, out = self.lib, set()
        for o in found:
            if o[0] in ("param", "field"):
                key = o
                if key in seen:
                    continue
                seen.add(key)
                f, k = o[1], o[2]
                if f in L.exports:
                    out |= {("forward", e, k) for e in L.exports[f]}
                if f in self.takers:
                    out.add(("open", f, "called through a pointer"))
                for n, _caller in sorted(self.callers.get(f, ())):
                    got = self.before(n, ARGS[k - 1])
                    if o[0] == "field":
                        got = {("field",) + g[1:] if g[0] == "param" else tabled(L, g) if g[0] == "addr" else g
                               for g in got}
                    out |= self.follow(got, seen)
                if not (f in L.exports or f in self.takers or self.callers.get(f)):
                    out.add(("open", f, "argument %d of a function nothing calls directly" % k))
            elif o[0] == "addr":
                s = L.string(o[1])
                out.add(("name", s) if s is not None else tabled(L, o) if L.constant(o[1]) and L.object_of(o[1])
                        else ("open", None, "a pointer to %s%s" % ("" if L.constant(o[1]) else "writable ",
                                                                    describe(L, o[1]))))
            else:
                out.add(o)
        return out

    def listing(self):
        """The listing lines of this library (no header)."""
        L, calls = self.lib, collections.defaultdict(set)
        for n, f, sink in self.sites:
            calls[(L.name(f) if f is not None else "?", f, sink)] |= self.origins(n, NAME_ARG)
        lines = []
        for (fname, f, sink), leaves in sorted(calls.items(), key=lambda kv: (kv[0][0], kv[0][2])):
            lines.append("call %s %s" % (fname, sink))
            lines.append("  reached " + (" ".join(sorted(self.reached(f))) if f is not None else "?"))
            rendered = set()
            tabled_names = {n for o in leaves if o[0] == "table" for n in self.table_strings(o[1])}
            for o in leaves:
                if o[0] == "name" and o[1] in tabled_names:
                    continue  # the table's first entry, read exactly as well
                if o[0] == "name":
                    rendered.add(('  name "%s"' % o[1],))
                elif o[0] == "table":
                    names = sorted({s for s in self.table_strings(o[1])})
                    rendered.add(("  name table %s %s" % (L.object_of(o[1])[2], " ".join('"%s"' % s for s in names)),))
                elif o[0] == "forward":
                    rendered.add(("  forward %s arg %d" % (o[1], o[2]),))
                else:
                    who = L.name(o[1]) if o[1] is not None else fname
                    reach = sorted(self.reached(o[1] if o[1] is not None else f)) if (o[1] or f) is not None else []
                    rendered.add(("  open %s: %s" % (who, o[2]), "    reached " + (" ".join(reach) or "-")))
            for r in sorted(rendered):
                lines.extend(r)
        return lines

    def table_strings(self, start):
        L = self.lib
        o = L.object_of(start)
        return [L.string(v) for off, (k, v) in L.relocs.items() if k == "addr" and o[0] <= off < o[1]
                and L.string(v) is not None]


def padding(insn):
    """True for the instructions an assembler aligns code with."""
    return bool(re.match(r"^(nop[wlq]?|int3)$", insn.mnem)) or (insn.mnem == "xchg" and insn.ops == ["%ax", "%ax"])


def tabled(L, o):
    """O as a table origin when it is an address inside a read-only object."""
    if o[0] == "addr":
        ob = L.object_of(o[1])
        if ob and L.constant(o[1]):
            return ("table", ob[0])
    return o


def describe(L, addr):
    o = L.object_of(addr)
    if o:
        return o[2]
    if addr in L.funcs:
        return L.name(addr)
    s = L.section_of(addr)
    return s[0] if s else "an unmapped address"


def shown_loc(loc):
    return "%" + loc if isinstance(loc, str) else loc[2]


def build_id(path):
    # readelf exits 1 on a debug file's empty (NOBITS) notes, after printing the build ID's.
    out = subprocess.run(["readelf", "-n", str(path)], capture_output=True, text=True).stdout
    m = re.search(r"Build ID: ([0-9a-f]+)", out)
    return m.group(1) if m else None


HAND = re.compile(r"^hand (\S+) forwards (none|\S+(?: \S+)*) \(#\d+\)$")
POINTER = "called through a pointer"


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
        pointer = {l.split()[1][:-1] for l in lines if l.startswith("  open ") and l.endswith(": " + POINTER)}
        hand = {}
        for l in lines:
            if l.startswith("hand"):
                m = HAND.match(l)
                if not m:
                    errs.append("%s: %s is not %s" % (g, l, HAND_FORMAT))
                    continue
                hand[m.group(1)] = m.group(2).split()
        for f in sorted(pointer - set(hand)):
            errs.append("%s: %s is %s, which the read does not follow: read the indirect calls that can reach it "
                        "by hand, then add a line %s" % (g, f, POINTER, HAND_FORMAT))
        for f in sorted(set(hand) - pointer):
            errs.append("%s: hand %s names no function the block lists as %s: drop it" % (g, f, POINTER))
        for f, es in sorted(hand.items()):
            for e in es:
                if e != "none" and e not in sweep.LOOKUP_FUNCS:
                    errs.append("%s: %s forwards a caller's name through %s and is not in LOOKUP_FUNCS" % (g, e, f))
        is_open = False
        for l in lines:
            t = l.split()
            if t[0] == "forward" and t[1] not in sweep.LOOKUP_FUNCS:
                errs.append("%s: %s forwards a caller's name and is not in LOOKUP_FUNCS" % (g, t[1]))
            if t[0] == "open":
                is_open = not l.endswith(": " + POINTER)  # judged by its hand line instead
            elif t[0] == "reached" and is_open:
                is_open = False
                for e in (t[1:] if t[1:] != ["-"] else []):
                    if e not in sweep.LOOKUP_FUNCS:
                        errs.append("%s: %s reaches a name the read cannot fix (%s) and is not in LOOKUP_FUNCS"
                                    % (g, e, l.strip()))
                if t[1:] == ["-"]:
                    errs.append("%s: an open name is reached by no export" % g)
    return errs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("read")
    r.add_argument("root")
    r.add_argument("--allow", default=str(sweep.ALLOW))
    c = sub.add_parser("check")
    c.add_argument("--allow", default=str(sweep.ALLOW))
    c.add_argument("--listing", default=str(LISTING))
    a = ap.parse_args(argv)
    if a.cmd == "read":
        lines, _ = read(a.root, a.allow, read_listing(LISTING) if LISTING.is_file() else "")
        sys.stdout.write("\n".join(lines) + ("\n" if lines else ""))
        return 0
    errs = check(a.allow, read_listing(a.listing))
    for e in errs:
        print("wrapper reads: " + e, file=sys.stderr)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
