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
names and extents from the debug file's symbol table), trusts one shape and nothing else (#6877):
  1. dlsym's and dlvsym's PLT stubs and GOT slots come from the relocations; every call or tail jump to
     one, direct or through the slot, is a call site, in the function holding it. Any other reference
     to a sink (a lea or load of its stub or slot, a data relocation naming it) takes its address: the
     holder is listed open, reached by "(address)". A call inside the library to one of its own
     LOOKUP_FUNCS exports (DSO_bind_func, a systemd sentinel) is a call site too, judged on the register
     that export takes its name in (LOOKUP_ARGS; the variadic sentinels' calls are always open). Code
     outside the PLT under no function symbol owns its sites as "(code@ADDR)", always open, reached by
     "(unowned)", and a call or jump from it into a function adds "(unowned)" to that function's walk.
  2. A call's name is fixed only when a rip-relative lea of a NUL-terminated string in read-only data,
     or a mov of a RELRO pointer to one that only a RELATIVE relocation fills (a symbol's slot can be
     rebound by the loader to another definition), writes the name register in the call's basic block, and the instructions
     between name no form of %rsi, write it implicitly (string instructions), branch or call, and no
     direct transfer of any kind (jump, call, loop) lands after the load; and the
     function holds no indirect jump (which could land between them). Every other call is open: a
     caller's argument, a table, a stack slot, a loop, a switch. The read models no stack, memory or
     control flow beyond that, so nothing it models can be wrong in a way that passes.
  3. The exports reaching a function are the first exports met walking back over direct calls and tail
     jumps, a transfer into another function's interior counting as a call of it; a function on that walk
     whose address (start or interior) is taken by a lea or a relocation adds "(pointer)", since its
     callers through the pointer are not read, and an export the walk stops at that is entered other than
     by a call or jmp to its start (a conditional or loop transfer, a jump into its interior, another
     function's extent covering its start, or an instruction before it, padding skipped, that can run on
     into it) adds "(entry)"; each such way in is a caller edge too.
Scope (#6872): the read is sound for the toolchain's output of the pinned, digest-checked build. Bytes
built by hand or hostile are out of scope, since a hostile pinned library already runs its own code in
the process. Any shape the read does not recognise fails closed: it opens a call, adds a mark, or fails
the read. So out-of-scope bytes can cause only a false red. Each exemption holds only in its own shape:
padding is skipped only where no transfer lands, a noreturn import only when the library defines no
symbol of that name, an instruction objdump cannot decode breaks the fixed shape, and a direct target
behind a prefix the parser does not know fails the read.

The listing, one block per pinned file, sorted, with no addresses so that only a change of what the
library does changes it:
  [GLOB sha256=HEX]
  call FUNCTION SINK            a function calling dlsym or dlvsym (SINK), or taking its address
    reached EXPORT ...          the exports reaching it, "(pointer)", "(address)", "(entry)", "(unowned)",
                                or "-" for none
    name "NAME"                 a call whose name is fixed
    open FUNCTION: WHY          a call whose name is not
  hand FUNCTION forwards EXPORT ... (#ISSUE)   written by a person, never by `read` (below)

`check` (CI, tests/test_wrapper_reads.py) needs no binaries: the listing holds one block per [wrapper]
pin and no other; an open call passes when every entry of its reached line is an export in
LOOKUP_FUNCS (the sweep counts each as a lookup of its own); any other open call fails until the block
holds a hand line for its function, written after reading by hand where its names come from, naming
each export that forwards a caller's name (each in LOOKUP_FUNCS) or none, and the issue of that read.
`read` updates the listing in place: it replaces the block of each pin it read, keeps the blocks of
pins not under ROOT, and carries a block's hand lines only while its pin is unchanged, so new bytes
are read by hand again. A pin bump so fails until the listing is read at the new bytes, and the diff
is the review.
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
# Instructions that write %rsi without naming it: the string instructions.
IMPLICIT_ARG = re.compile(r"^(movs|lods|cmps|scas|outs|stos|ins)[bwlqd]?$")
# The register each LOOKUP_FUNCS export takes its name in (#6877: a call to one inside its own library is a
# call site too); None for the variadic sentinels, whose names no register holds; "-" for an export that
# takes no name (DSO_METHOD_openssl returns its table, read as a pointer instead).
LOOKUP_ARGS = {"dlsym": "rsi", "dlvsym": "rsi", "DSO_bind_func": "rsi", "DSO_global_lookup": "rdi",
               "dlsym_many_or_warn_sentinel": None, "dlopen_many_sym_or_warn_sentinel": None, "DSO_METHOD_openssl": "-"}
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
    if m:  # objdump spells a direct branch, call, loop or xbegin target as "HEX <label>"
        target, rest = int(m.group(1), 16), ""
    elif re.search(r"\b[0-9a-f]+ <", rest):  # a target in a form not read (an unknown prefix): fail, never pass
        fail("instruction at 0x%x is in a form the read does not know: %s" % (addr, text.strip()))
    return Insn(addr, mnem, split_ops(rest) if rest else [], ref, target)


def undecoded(i):
    """Whether objdump could not decode I ("(bad)"): the bytes around it may hide any instruction."""
    return not re.match(r"^[a-z][a-z0-9.]*$", i.mnem)


def padding(i):
    """Whether I is alignment padding: a nop of any width (outside every function's extent, by the caller)."""
    return i.mnem in ("nop", "nopw", "nopl", "nopq") or (i.mnem == "xchg" and i.ops == ["%ax", "%ax"])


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
        self.defined = set()  # every name the library's dynsym defines, of any type
        for l in tool("readelf", "-W", "--dyn-syms", str(path)).splitlines():
            t = l.split()
            if len(t) >= 8 and t[0].endswith(":") and t[6] != "UND":
                self.defined.add(t[7].split("@")[0])
            if len(t) >= 8 and t[0].endswith(":") and t[3] in ("FUNC", "IFUNC") and t[6] != "UND" \
                    and t[4] in ("GLOBAL", "WEAK") and t[5] in ("DEFAULT", "PROTECTED"):
                self.exports[int(t[1], 16)].add(t[7].split("@")[0])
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
        self.at = {i.addr: n for n, i in enumerate(self.insns)}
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

    def func_at(self, addr):
        """The start of the function holding ADDR, or None."""
        k = bisect.bisect_right(self.starts, addr) - 1
        if k >= 0 and addr < self.funcs[self.starts[k]][1]:
            return self.starts[k]
        return None

    def name(self, start):
        return self.funcs[start][0] if start in self.funcs else "0x%x" % start

    def slot_func(self, off):
        """The function whose address the .got slot at OFF holds, or None. Code reads the GOT rip-relative, so the
        code loading the slot, not the slot, takes the address; a call or jmp through it is a call."""
        if off not in self.relocs or (self.section_of(off) or ("",))[0] != ".got":
            return None
        kind, v = self.relocs[off]
        c = self.by_name(v) if kind == "sym" else ("func", self.func_at(v))
        return c[1] if c[0] == "func" else None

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
    """The call sites, their fixed names and the exports reaching them, of one Library."""

    def __init__(self, lib):
        self.lib = L = lib
        self.callers = collections.defaultdict(set)  # function start -> {caller start}
        self.takers = collections.defaultdict(set)  # function or object start -> {holder: start or "(section)"}
        self.sites = []  # (insn index, function start, sink)
        self.taken = set()  # (holder: function or object start, or "(section)"; sink): a sink's address taken
        self.entered = set()  # function starts entered other than by a call or jmp to the start (jcc, loop, interior)
        slots = {off: v[1] for off, v in L.relocs.items() if v[0] == "sym" and v[1] in SINKS}
        stubs = {a: n for a, n in L.plt.items() if n in SINKS}
        for off, sink in slots.items():
            if L.kinds.get(off) not in ("JUMP_SLOT", "GLOB_DAT"):  # a data relocation naming it: stored
                o = L.object_of(off)
                self.taken.add((o[0] if o else "(%s)" % (L.section_of(off) or ("data",))[0], sink))
        for n, i in enumerate(L.insns):
            f = L.func_at(i.addr)
            if f is None:
                f = L.unowned.get(n)  # code no symbol covers is a caller of its own, always read as open
                if f is None:
                    continue  # a PLT stub
            branch = i.mnem.startswith(("call", "jmp"))
            through = branch and i.ops and i.ops[0].startswith("*")
            if (i.ref in slots or i.ref in stubs) and not through:
                self.taken.add((f, slots.get(i.ref) or stubs[i.ref]))
            if i.target in stubs and not branch:
                self.taken.add((f, stubs[i.target]))
            if branch:
                c = L.callee(i)
                if c and c[0] == "sink":
                    self.sites.append((n, f, c[1]))
                elif c and c[0] == "func" and c[1] != f:
                    self.callers[c[1]].add(f)
                    for e in sorted(L.exports.get(c[1], ())):
                        if LOOKUP_ARGS.get(e, "-") != "-":  # a lookup export called inside its own library
                            self.sites.append((n, f, e))
                    continue
            if i.target is not None:
                g = L.func_at(i.target)  # a transfer into another function's interior calls it too
                if g is not None and g != f:
                    self.callers[g].add(f)
                    self.entered.add(g)
            if i.ref is not None and not through:
                tgt = L.slot_func(i.ref) or L.func_at(i.ref) or (L.object_of(i.ref) or (None,))[0]  # a GOT load takes it
                if tgt is not None and tgt != f:
                    self.takers[tgt].add(f)
        for off, (kind, v) in L.relocs.items():
            if kind != "addr" or L.slot_func(off):  # a GOT slot holds its address only for the code loading it
                continue
            tgt = L.func_at(v) or (L.object_of(v) or (None,))[0]
            if tgt is None:
                continue
            o = L.object_of(off)
            holder = o[0] if o else "(%s)" % ((L.section_of(off) or ("data",))[0])
            if holder != tgt:
                self.takers[tgt].add(holder)
        self._fallen_into()
        self._reached = {}

    def _fallen_into(self):
        """Ways into a function that are no transfer: the last instruction before its start, padding no
        transfer reaches skipped, can run on into it (it is no ret, jmp, ud2, hlt or int3,
        nor a call to an import that never returns and that the library does not define), or another function's extent covers its start. Each is a
        caller edge from the code it comes from, and marks the function entered."""
        L, addrs, open_ = self.lib, [i.addr for i in self.lib.insns], []  # open_: (end, start) of extents begun
        for s in L.starts:
            k = L.at.get(s)
            open_ = [(e, g) for e, g in open_ if e > s]
            froms = {g for e, g in open_}  # extents covering S
            open_.append((L.funcs[s][1], s))
            if k is None:  # the start is inside an instruction the disassembly decoded across it
                froms.add(self.owner(bisect.bisect_left(addrs, s) - 1))
            else:
                k -= 1
                while k >= 0 and padding(L.insns[k]) and L.func_at(L.insns[k].addr) is None \
                        and L.insns[k].addr not in L.jumpers:  # a function's nop runs; padding a transfer reaches is code
                    k -= 1
                if k >= 0 and not self.ends(L.insns[k]):
                    froms.add(self.owner(k))
            froms.discard(s)
            if froms:
                self.entered.add(s)
                self.callers[s] |= froms

    def owner(self, k):
        """The function, or the unowned-code owner, holding instruction K."""
        L = self.lib
        if k < 0:
            return UNOWNED % 0
        return L.func_at(L.insns[k].addr) or L.unowned.get(k) or UNOWNED % L.insns[k].addr

    def ends(self, i):
        """Whether execution never runs on past instruction I."""
        if i.mnem.startswith(("ret", "jmp", "iret")) or i.mnem in ("ud0", "ud1", "ud2", "hlt", "int3"):
            return True
        c = self.lib.callee(i) if i.mnem.startswith("call") else None
        return bool(c and c[0] == "import" and c[1] in NORETURN and c[1] not in self.lib.defined)

    def reached(self, start):
        """The first exports met walking back over direct calls and tail jumps from START, plus POINTER_MARK when
        the walk meets a function whose address is taken: its callers through that pointer are not read."""
        if start in self._reached:
            return self._reached[start]
        seen, todo, out = {start}, [start], set()
        while todo:
            s = todo.pop()
            if isinstance(s, str):  # code under no function symbol: its callers are not read
                out.add(UNOWNED_MARK)
                continue
            if self.takers.get(s):
                out.add(POINTER_MARK)
            if s in self.lib.exports:  # the walk stops here only if every way in is a call or jmp to the start
                out |= self.lib.exports[s]
                if s in self.entered:
                    out.add(ENTRY_MARK)
                continue
            for nxt in self.callers.get(s, ()):
                if nxt not in seen:
                    seen.add(nxt)
                    todo.append(nxt)
        self._reached[start] = out
        return out

    def fixed(self, n, reg):
        """The name the call at instruction N is given in register REG, when it is in the one shape read as
        fixed: a rip-relative lea of a read-only string, or a load into REG of a RELRO pointer to one that only a
        RELATIVE relocation (no symbol, so the loader cannot rebind it) fills, in the call's basic block, with only
        instructions between that name no form of REG and neither branch nor call nor write it implicitly; in a
        function holding no indirect jump. Else None."""
        L, f = self.lib, self.lib.func_at(self.lib.insns[n].addr)
        if reg is None or f is None or f in L.indirect:
            return None
        for k in range(n - 1, max(n - 1 - WINDOW, -1), -1):
            i, after = L.insns[k], L.insns[k + 1]
            if after.addr in L.jumpers or after.addr in L.funcs or L.func_at(i.addr) != f:
                return None  # the block starts after i: another path may reach the call
            if len(i.ops) == 2 and i.ops[1] == "%" + reg and i.ops[0].endswith("(%rip)") and i.ref is not None:
                if i.mnem == "lea":
                    return L.string(i.ref)
                if i.mnem in ("mov", "movq") and L.constant(i.ref) and L.relocs.get(i.ref, ("",))[0] == "addr" \
                        and i.ref not in L.kinds:  # a RELATIVE slot: a symbol's GOT or data slot may be rebound
                    return L.string(L.relocs[i.ref][1])
                return None
            if i.mnem.startswith(("call", "j", "ret", "loop", "xbegin")) or IMPLICIT_ARG.match(i.mnem) or undecoded(i) \
                    or any(REG.get(r) == reg for r in re.findall(r"%(\w+)", " ".join(i.ops))):
                return None
        return None

    def listing(self):
        """The listing lines of this library (no header)."""
        L, calls = self.lib, collections.defaultdict(set)
        for n, f, sink in self.sites:
            name = self.fixed(n, LOOKUP_ARGS[sink])
            why = OPEN_UNOWNED if isinstance(f, str) else OPEN_VARIADIC if LOOKUP_ARGS[sink] is None \
                else OPEN_INDIRECT if f in L.indirect else OPEN_NAME
            calls[(f if isinstance(f, str) else L.name(f), f, sink)].add(("name", name) if name is not None else ("open", why))
        for holder, sink in self.taken:
            calls[(describe(L, holder) if not isinstance(holder, str) else holder, holder, sink)].add(
                ("open", TAKEN % sink))
        lines = []
        for (fname, f, sink), leaves in sorted(calls.items(), key=lambda kv: (kv[0][0], kv[0][2])):
            reach = {UNOWNED_MARK} if f in L.unowned.values() else set() if isinstance(f, str) else self.reached(f)
            if any(o == ("open", TAKEN % sink) for o in leaves):
                reach = reach | {TAKEN_MARK}
            lines += ["call %s %s" % (fname, sink), "  reached " + (" ".join(sorted(reach)) or "-")]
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
POINTER_MARK, TAKEN_MARK, UNOWNED_MARK, ENTRY_MARK = "(pointer)", "(address)", "(unowned)", "(entry)"  # in a reached line: callers the read cannot see
UNOWNED = "(code@%x)"  # the owner of a run of code under no function symbol (hand assembly without .type/.size)
OPEN_NAME = "the name is not a fixed string loaded just before the call"
OPEN_INDIRECT = "the function holds an indirect jump"
OPEN_VARIADIC = "the names are variadic arguments"
OPEN_UNOWNED = "the call is in code under no function symbol"
NORETURN = {"__stack_chk_fail", "__stack_chk_fail_local", "__fortify_fail", "__chk_fail", "abort", "exit", "_exit",
            "_Exit", "quick_exit", "__assert_fail", "__assert_perror_fail", "__libc_fatal", "longjmp", "_longjmp",
            "siglongjmp", "__longjmp_chk", "pthread_exit", "err", "errx", "verr", "verrx", "__cxa_throw",
            "__cxa_rethrow", "_Unwind_Resume"}  # imports that never return (glibc's and libgcc's noreturn)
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
                call, reach = t[1], []
            elif t[0] == "reached":
                reach = [e for e in t[1:] if e != "-"]
            elif t[0] == "open" and call is not None:
                if not reach or any(e not in sweep.LOOKUP_FUNCS for e in reach):
                    needs.setdefault(call, (l.split(": ", 1)[1], reach))
            elif t[0] == "hand":
                m = HAND.match(l)
                if not m:
                    errs.append("%s: %s is not %s" % (g, l, HAND_FORMAT))
                    continue
                hand[m.group(1)] = m.group(2).split()
        for f in sorted(set(needs) - set(hand)):
            why, reach = needs[f]
            errs.append('%s: %s: %s, reached by %s: read by hand where its names come from, then add the line '
                        '"hand %s forwards EXPORT ... (#ISSUE)" or "hand %s forwards none (#ISSUE)"'
                        % (g, f, why, " ".join(reach) or "no export", f, f))
        for f in sorted(set(hand) - set(needs)):
            errs.append("%s: hand %s names no call the block lists open past LOOKUP_FUNCS: drop it" % (g, f))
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
