"""VULN-wrapper-audit-script (#6872, re-planned on #6877): tools/wrapper_reads.py lists, from a [wrapper]
library's bytes and its debug symbols, each function calling dlsym or dlvsym and the names read as fixed
under the one strict shape; every other call is open, and the check holds each open call to a hand line
tied to its pin, so a pin bump of image/import_sweep.allow's [wrapper] section is a diff of
tools/wrapper_reads.txt."""
# REQ: EVL-5
import hashlib
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import wrapper_reads as wr  # noqa: E402

sweep = wr.sweep
NEEDS_TOOLS = unittest.skipUnless(all(shutil.which(t) for t in ("cc", "objdump", "readelf", "objcopy", "strip")),
                                  "needs cc and binutils")
PLACE = "/usr/lib/x86_64-linux-gnu/libfix.so.1"
NOT_FIXED = "the name is not a fixed string loaded just before the call"

# A stand-in wrapper: a fixed name loaded just before its call (fixed), and a static helper taking the name
# as its argument (libpam's _pam_dlsym, open, so read by hand) whose only exported caller is a LOOKUP_FUNCS name.
BASE = r'''
#include <dlfcn.h>
void *fix_open(void *h) { return dlsym(h, "fix_init"); }
__attribute__((noinline)) static void *look(void *h, const char *n) { void *p = dlsym(h, n); __asm__("" ::: "memory"); return p; }
void *DSO_bind_func(void *h, const char *n) { return look(h, n); }
'''
# The same library at a new version that adds an export passing its caller's name on through the helper.
NEW = BASE + r'''
void *fix_lookup(void *h, const char *n) { return look(h, n); }
'''
# A read-only table of names (libmount's verity_symbols): open, so read by hand.
TABLE = r'''
#include <dlfcn.h>
static const char *const fix_names[] = { "fix_alpha", "fix_beta", "fix_gamma" };
int fix_bind(void *h, unsigned n) {
    int k = 0;
    for (unsigned i = 0; i < n; i++) k += dlsym(h, fix_names[i % 3]) != 0;
    return k;
}
'''
# L3 on #6877: a sink reached only through a method table (libcrypto's dso_meth_dlfcn); at a new pin an export
# not in LOOKUP_FUNCS forwards its caller's name through the same pointer.
METHOD = r'''
#include <dlfcn.h>
typedef struct { void *(*bind)(void *, const char *); } METH;
__attribute__((noinline)) static void *dl_bind(void *h, const char *n) { return dlsym(h, n); }
static const METH meth = { dl_bind };
const METH *DSO_METHOD_openssl(void) { return &meth; }
void *DSO_bind_func(const METH *m, void *h, const char *n) { return m->bind(h, n); }
'''
METHOD_NEW = METHOD + r'''
typedef struct { const METH *meth; void *h; } DSO;
void *DSO_new_forwarder(DSO *d, const char *n) { return d->meth->bind(d->h, n); }
'''
HAND = "hand dl_bind forwards DSO_bind_func (#6877)"


def build(root, src):
    """ROOT/PLACE built from SRC as Debian ships it: stripped, its symbols in the -dbgsym layout."""
    lib = pathlib.Path(root + PLACE)
    lib.parent.mkdir(parents=True, exist_ok=True)
    c = pathlib.Path(root) / "fix.c"
    c.write_text(src)
    subprocess.run(["cc", "-O2", "-shared", "-fPIC", "-Wl,--build-id", "-Wl,-soname,libfix.so.1", "-o", str(lib),
                    str(c), "-ldl"], check=True)
    c.unlink()
    bid = wr.build_id(lib)
    debug = pathlib.Path(root) / "usr/lib/debug/.build-id" / bid[:2] / (bid[2:] + ".debug")
    debug.parent.mkdir(parents=True)
    subprocess.run(["objcopy", "--only-keep-debug", str(lib), str(debug)], check=True)
    subprocess.run(["strip", "--strip-all", str(lib)], check=True)
    return hashlib.sha256(lib.read_bytes()).hexdigest()


def allow(path, *digests):
    path.write_text("[wrapper]\n%s %s\n" % (PLACE, " ".join("sha256=%s pkg=- ver=- syms=-" % d for d in digests)))
    return path


def lines_of(listing, call):
    """The lines under CALL in a read's listing."""
    at = listing.index(call) + 1
    out = []
    for l in listing[at:]:
        if not l.startswith(" "):
            break
        out.append(l)
    return out


@NEEDS_TOOLS
class ReadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        t = pathlib.Path(cls.tmp.name)
        cls.old, cls.new = str(t / "old"), str(t / "new")
        cls.old_sha, cls.new_sha = build(cls.old, BASE), build(cls.new, NEW)
        cls.allow_old, cls.allow_new = allow(t / "old.allow", cls.old_sha), allow(t / "new.allow", cls.new_sha)
        cls.listing = wr.read(cls.old, cls.allow_old)[0]
        cls.text = "\n".join(cls.listing) + "\n"

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_the_callers_and_their_names_are_listed(self):
        self.assertEqual(self.listing[0], "[%s sha256=%s]" % (PLACE, self.old_sha))
        self.assertEqual(lines_of(self.listing, "call fix_open dlsym"), ['  name "fix_init"'])
        self.assertEqual(lines_of(self.listing, "call look dlsym"), ["  open look: " + NOT_FIXED])

    def test_an_open_call_needs_a_hand_line_even_behind_a_lookup_export(self):
        errs = wr.check(self.allow_old, self.text)
        self.assertEqual(len(errs), 1)
        self.assertIn("look: %s: read by hand" % NOT_FIXED, errs[0])
        self.assertEqual(wr.check(self.allow_old, self.text + "hand look forwards DSO_bind_func (#6877)\n"), [])

    def test_new_bytes_drop_the_hand_line_and_a_new_forwarder_fails(self):
        kept = self.text + "hand look forwards DSO_bind_func (#6877)\n"
        new = wr.read(self.new, self.allow_new, kept)[0]
        self.assertEqual(lines_of(new, "call look dlsym"), ["  open look: " + NOT_FIXED])
        self.assertFalse(any(l.startswith("hand ") for l in new))
        errs = wr.check(self.allow_new, "\n".join(new + ["hand look forwards DSO_bind_func fix_lookup (#6877)"]))
        self.assertEqual(errs, ["%s: fix_lookup forwards a caller's name through look and is not in LOOKUP_FUNCS" % PLACE])
        # The committed listing of the old bytes no longer answers the new pin.
        self.assertEqual(wr.check(self.allow_new, kept), [
            "%s sha256=%s has no block: read it again (tools/wrapper_reads.py read)" % (PLACE, self.new_sha),
            "%s sha256=%s is no [wrapper] pin: drop its block" % (PLACE, self.old_sha)])

    def test_bytes_off_the_pin_are_not_read(self):
        self.assertEqual(wr.read(self.new, self.allow_old)[0], [])

    def test_a_debug_file_of_another_build_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(self.old, d, dirs_exist_ok=True)
            [dbg] = pathlib.Path(d, "usr/lib/debug").rglob("*.debug")
            other = next(pathlib.Path(self.new, "usr/lib/debug").rglob("*.debug"))
            shutil.copyfile(other, dbg)
            with self.assertRaises(SystemExit) as e:
                wr.read(d, self.allow_old)
            self.assertIn("has no debug file of its build ID", str(e.exception))

    def test_a_table_of_names_is_open_until_read_by_hand(self):
        with tempfile.TemporaryDirectory() as d:
            a = allow(pathlib.Path(d, "a.allow"), build(d, TABLE))
            got = wr.read(d, a)[0]
            self.assertEqual(lines_of(got, "call fix_bind dlsym"), ["  open fix_bind: " + NOT_FIXED])
            self.assertEqual(len(wr.check(a, "\n".join(got))), 1)
            self.assertEqual(wr.check(a, "\n".join(got + ["hand fix_bind forwards none (#6877)"])), [])


@NEEDS_TOOLS
class PointerTest(unittest.TestCase):
    """L3 on #6877: a call reached through a pointer fails closed until a hand line names its forwarders, and new
    bytes drop that line."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        t = pathlib.Path(cls.tmp.name)
        cls.old, cls.new = str(t / "old"), str(t / "new")
        cls.old_sha, cls.new_sha = build(cls.old, METHOD), build(cls.new, METHOD_NEW)
        cls.allow_old, cls.allow_new = allow(t / "old.allow", cls.old_sha), allow(t / "new.allow", cls.new_sha)
        cls.read_old = wr.read(cls.old, cls.allow_old)[0]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_a_pointer_reached_call_fails_closed(self):
        self.assertEqual(lines_of(self.read_old, "call dl_bind dlsym"), ["  open dl_bind: " + NOT_FIXED])
        errs = wr.check(self.allow_old, "\n".join(self.read_old) + "\n")
        self.assertEqual(len(errs), 1)
        self.assertIn("dl_bind: %s: read by hand" % NOT_FIXED, errs[0])

    def test_a_hand_line_of_lookup_exports_holds_and_is_carried_while_the_pin_holds(self):
        listed = "\n".join(self.read_old + [HAND]) + "\n"
        self.assertEqual(wr.check(self.allow_old, listed), [])
        self.assertIn(HAND, wr.read(self.old, self.allow_old, listed)[0])

    def test_the_new_forwarder_fails_at_the_new_pin(self):
        new = wr.read(self.new, self.allow_new, "\n".join(self.read_old + [HAND]) + "\n")[0]
        self.assertNotIn(HAND, new)
        self.assertTrue(any("dl_bind: " in e for e in wr.check(self.allow_new, "\n".join(new) + "\n")))
        errs = wr.check(self.allow_new, "\n".join(new + ["hand dl_bind forwards DSO_bind_func DSO_new_forwarder (#6877)"]))
        self.assertEqual(errs, ["%s: DSO_new_forwarder forwards a caller's name through dl_bind and is not in "
                                "LOOKUP_FUNCS" % PLACE])


# fix_lookup (body %s), then DSO_bind_func (body %s), then %s.
FALL = r"""
__asm__(".text\n.globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n%s"
 ".globl DSO_bind_func\n.type DSO_bind_func,@function\nDSO_bind_func:\n%s.size DSO_bind_func,.-DSO_bind_func\n%s");
"""
BIND = r" sub $8,%rsp\n call dlsym@PLT\n add $8,%rsp\n ret\n"


# Every reviewer probe on #6877 (L3, Security, the combined lens): an export outside LOOKUP_FUNCS hands its
# caller's name to dlsym. Each must fail the check for want of a hand line on the function named.
FALSE_PASSES = {
    "a sink's address stored in a writable pointer": (r"""
#include <dlfcn.h>
void *(*volatile sym)(void *, const char *) = dlsym;
void *fix_lookup(void *h, const char *n) { return sym(h, n); }
void *fix_open(void *h) { return dlsym(h, "fix_init"); }
""", "sym"),
    "a sink's address in a read-only table": (r"""
#include <dlfcn.h>
typedef void *(*bind_fn)(void *, const char *);
static bind_fn const meth[] = { dlsym };
const bind_fn *fix_meth(void) { return meth; }
""", "meth"),
    "a sink's address loaded in code": (r"""
#include <dlfcn.h>
void *fix_lookup(void *h, const char *n) { void *(*volatile p)(void *, const char *) = dlsym; return p(h, n); }
""", "fix_lookup"),
    "a sink's address taken in a LOOKUP_FUNCS export": (r"""
#include <dlfcn.h>
void *(*fix_saved)(void *, const char *);
void DSO_global_lookup(void) { void *(*volatile p)(void *, const char *) = dlsym; fix_saved = p; }
""", "DSO_global_lookup"),
    "a jump-table target with a direct predecessor": (r"""
#include <dlfcn.h>
void *fix_open(void *h) { return dlsym(h, "fix_init"); }
__asm__(
".text\n.globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n"
"  mov %rsi,%r8\n  lea .Ls1(%rip),%rsi\n  cmp $1,%edx\n  ja .Lsink\n  mov %r8,%rsi\n"
"  lea .Ltbl(%rip),%rax\n  movslq (%rax,%rdx,4),%rdx\n  add %rax,%rdx\n  jmp *%rdx\n"
".Lc0:\n  lea .Ls2(%rip),%rsi\n.Lsink:\n  jmp dlsym@PLT\n.size fix_lookup,.-fix_lookup\n"
".section .rodata\n.align 4\n.Ltbl:\n  .long .Lc0-.Ltbl\n  .long .Lsink-.Ltbl\n"
".Ls1: .string \"fix_one\"\n.Ls2: .string \"fix_two\"\n.text\n");
""", "fix_lookup"),
    "an indirect jump the read cannot place": (r"""
#include <dlfcn.h>
__asm__(
".text\n.globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n"
"  lea .Lx(%rip),%rax\n  test %edx,%edx\n  je .Lsink\n  lea .Ls1(%rip),%rsi\n  jmp *%rax\n"
".Lx:\n  nop\n.Lsink:\n  jmp dlsym@PLT\n.size fix_lookup,.-fix_lookup\n"
".section .rodata\n.Ls1: .string \"fix_one\"\n.text\n");
""", "fix_lookup"),
    "a stack slot written through its address": (r"""
#include <dlfcn.h>
__attribute__((noinline,noipa)) void fix_put(const char **p, const char *n) { *p = n; }
void *fix_lookup(void *h, const char *n) { const char *s = "fix_one"; fix_put(&s, n); return dlsym(h, s); }
""", "fix_lookup"),
    # L3 on the re-plan: a name the loader can rebind (an exported string read through the GOT), and an export
    # outside LOOKUP_FUNCS passing its caller's name to a LOOKUP_FUNCS export of the same library.
    "an interposable name read through the GOT": (r"""
#include <dlfcn.h>
const char fix_name[] = "fix_init";
void *fix_open(void *h) { return dlsym(h, fix_name); }
""", "fix_open"),
    "an export through a LOOKUP_FUNCS export": (r"""
#include <dlfcn.h>
__attribute__((noinline)) void *DSO_bind_func(void *h, const char *n) { void *p = dlsym(h, n); __asm__("":::"memory"); return p; }
void *other_export(void *h, const char *n) { return DSO_bind_func(h, n); }
""", "DSO_bind_func"),
    # Security on the re-plan: a call or loop into the fixed block, and a jump into another function's middle.
    "a call into the fixed block": (r"""
#include <dlfcn.h>
__asm__(
".text\n.globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n"
"  sub $8,%rsp\n  call .Lmid\n  add $8,%rsp\n  ret\n"
"  lea .Ls1(%rip),%rsi\n.Lmid:\n  jmp dlsym@PLT\n.size fix_lookup,.-fix_lookup\n"
".section .rodata\n.Ls1: .string \"fix_one\"\n.text\n");
""", "fix_lookup"),
    "a jump into another function's middle": (r"""
#include <dlfcn.h>
__asm__(
".text\n.type helper,@function\nhelper:\n  nop\n.Lin:\n  jmp dlsym@PLT\n.size helper,.-helper\n"
".globl DSO_bind_func\n.type DSO_bind_func,@function\nDSO_bind_func:\n  jmp helper\n.size DSO_bind_func,.-DSO_bind_func\n"
".globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n  jmp .Lin\n.size fix_lookup,.-fix_lookup\n");
""", "helper"),
    "a loop into the fixed block": (r"""
#include <dlfcn.h>
__asm__(
".text\n.globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n"
"  mov $1,%ecx\n  loop .Lskip\n  lea .Ls1(%rip),%rsi\n.Lmid:\n  jmp dlsym@PLT\n.Lskip:\n  mov $1,%ecx\n  loop .Lmid\n  ret\n"
".size fix_lookup,.-fix_lookup\n"
".section .rodata\n.Ls1: .string \"fix_one\"\n.text\n");
""", "fix_lookup"),
    # Security delta 1: a jump-table entry outside the function, and a slot aliased across %rsp and %rbp.
    "a jump-table entry outside the function": (r"""
#include <dlfcn.h>
void *fix_open(void *h) { return dlsym(h, "fix_init"); }
__asm__(
".text\n.globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n"
"  mov %rsi,%r8\n  lea .Ls1(%rip),%rsi\n  cmp $2,%edx\n  ja .Lsink\n  mov %r8,%rsi\n  mov %edx,%eax\n"
"  lea .Ltbl(%rip),%rdx\n  movslq (%rdx,%rax,4),%rax\n  add %rdx,%rax\n  jmp *%rax\n"
".Lc0:\n  lea .Ls2(%rip),%rsi\n.Lsink:\n  jmp dlsym@PLT\n.size fix_lookup,.-fix_lookup\n"
".type fix_lookup.cold,@function\nfix_lookup.cold:\n.Lcold:\n  xor %eax,%eax\n  ret\n.size fix_lookup.cold,.-fix_lookup.cold\n"
".section .rodata\n.align 4\n.Ltbl:\n  .long .Lc0-.Ltbl\n  .long .Lcold-.Ltbl\n  .long .Lsink-.Ltbl\n"
".Ls1: .string \"fix_one\"\n.Ls2: .string \"fix_two\"\n.text\n");
""", "fix_lookup"),
    "a slot aliased across %rsp and %rbp (Security)": (r"""
#include <dlfcn.h>
void *fix_open(void *h) { return dlsym(h, "fix_init"); }
__asm__(
".text\n.globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n"
"  push %rbp\n  mov %rsp,%rbp\n  sub $16,%rsp\n  lea .Lt1(%rip),%rax\n  mov %rax,(%rsp)\n"
"  mov %rsi,-0x10(%rbp)\n  mov (%rsp),%rsi\n  call dlsym@PLT\n  leave\n  ret\n.size fix_lookup,.-fix_lookup\n"
".section .rodata\n.Lt1: .string \"fix_one\"\n.text\n");
""", "fix_lookup"),
    # L3 delta: one slot reached as both -8(%rbp) and 8(%rsp), and %rbp as a general register.
    "a slot aliased across %rsp and %rbp (L3)": (r"""
#include <dlfcn.h>
static const char fixed[] = "fix_init";
__asm__(".text\n.globl fix_fwd\n.type fix_fwd,@function\nfix_fwd:\n"
 " push %rbp\n mov %rsp,%rbp\n sub $16,%rsp\n"
 " lea fixed(%rip),%rax\n mov %rax,-8(%rbp)\n"
 " mov %rsi,8(%rsp)\n"
 " mov -8(%rbp),%rsi\n call dlsym@PLT\n leave\n ret\n.size fix_fwd,.-fix_fwd\n");
void *keep(void){ return (void*)fixed; }
""", "fix_fwd"),
    "%rbp as a general register (L3)": (r"""
#include <dlfcn.h>
static const char fixed[] = "fix_init";
__asm__(".text\n.globl fix_obj\n.type fix_obj,@function\nfix_obj:\n"
 " push %rbp\n push %rbx\n sub $8,%rsp\n"
 " mov (%rdx),%rbp\n mov (%rdx),%rax\n"
 " lea fixed(%rip),%rcx\n mov %rcx,8(%rbp)\n"
 " mov %rsi,8(%rax)\n"
 " mov 8(%rbp),%rsi\n call dlsym@PLT\n add $8,%rsp\n pop %rbx\n pop %rbp\n ret\n.size fix_obj,.-fix_obj\n");
void *keep(void){ return (void*)fixed; }
""", "fix_obj"),
    # Security delta 3: a tail jump to dlsym in code under no function symbol.
    "a dlsym call under no function symbol (Security)": (r"""
#include <dlfcn.h>
void *fix_open(void *h) { return dlsym(h, "fix_init"); }
__asm__(".text\n.globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n  jmp .Lorphan\n"
 ".size fix_lookup,.-fix_lookup\n.Lorphan:\n  jmp dlsym@PLT\n");
""", "(code@"),
    # L3 and combined on a42e655a: a LOOKUP_FUNCS export entered other than by a call or jmp to its start.
    "a LOOKUP_FUNCS export's address in a table (L3)": (r"""
#include <dlfcn.h>
__attribute__((noinline)) void *DSO_bind_func(void *h, const char *n) { void *p = dlsym(h, n); __asm__("":::"memory"); return p; }
typedef struct { void *(*bind)(void *, const char *); } OPS;
const OPS fix_ops = { DSO_bind_func };
void *fix_lookup(const OPS *o, void *h, const char *n) { return o->bind(h, n); }
""", "DSO_bind_func"),
    "a LOOKUP_FUNCS export's address loaded from the GOT": (r"""
#include <dlfcn.h>
__attribute__((noinline)) void *DSO_bind_func(void *h, const char *n) { void *p = dlsym(h, n); __asm__("":::"memory"); return p; }
void *(*volatile keep)(void *, const char *);
void fix_set(void) { keep = DSO_bind_func; }
void *fix_lookup(void *h, const char *n) { return keep(h, n); }
""", "DSO_bind_func"),
    "a conditional tail call to a LOOKUP_FUNCS export (combined)": (r"""
#include <dlfcn.h>
__attribute__((noinline)) void *DSO_bind_func(void *h, const char *n) { void *p = dlsym(h, n); __asm__("":::"memory"); return p; }
__asm__(".text\n.globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n"
 "  test %edx,%edx\n  jne DSO_bind_func\n  xor %eax,%eax\n  ret\n.size fix_lookup,.-fix_lookup\n");
""", "DSO_bind_func"),
    "a jump into a LOOKUP_FUNCS export's interior (combined)": (r"""
#include <dlfcn.h>
__asm__(".text\n.globl DSO_bind_func\n.type DSO_bind_func,@function\nDSO_bind_func:\n  nop\n.Lin:\n  jmp dlsym@PLT\n"
 ".size DSO_bind_func,.-DSO_bind_func\n"
 ".globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n  jmp .Lin\n.size fix_lookup,.-fix_lookup\n");
""", "DSO_bind_func"),
    # L3 and combined on 7038ccc4: ways into an export that are no transfer. The read covers any bytes.
    "a function with no ret running into a LOOKUP_FUNCS export (L3)": (FALL % (
        r" nop\n.size fix_lookup,.-fix_lookup\n", r" jmp dlsym@PLT\n", ""), "DSO_bind_func"),
    "a fall-through into a LOOKUP_FUNCS export (combined)": (FALL % (
        r" mov %rdx,%rsi\n.size fix_lookup,.-fix_lookup\n", BIND, ""), "DSO_bind_func"),
    "an extent covering a LOOKUP_FUNCS export (combined)": (FALL % (
        r" ret\n", BIND, r".size fix_lookup,.-fix_lookup\n"), "DSO_bind_func"),
    "a returning call, then a fall-through (combined)": (FALL % (
        r" push %rsi\n call fix_helper\n pop %rsi\n.size fix_lookup,.-fix_lookup\n", BIND,
        r".type fix_helper,@function\nfix_helper:\n ret\n.size fix_helper,.-fix_helper\n"),
     "DSO_bind_func"),
    # Combined on f9540729: a jump into the padding before an export, and a call to an import named as if it
    # never returned (the executable may define exit).
    "a jump into the padding before a LOOKUP_FUNCS export (combined)": (FALL % (
        r" mov %rdx,%rsi\n jmp .Lpad\n.size fix_lookup,.-fix_lookup\n.Lpad:\n nop\n", BIND, ""), "DSO_bind_func"),
    "a call to exit, then a fall-through (combined)": (FALL % (
        r" mov %rdx,%rsi\n call exit@PLT\n.size fix_lookup,.-fix_lookup\n", BIND, ""), "DSO_bind_func"),
    # Ways to dlsym the call-site rule must still see: a call hidden inside another instruction's bytes, and
    # the lazy resolver reached without dlsym's stub.
    "a call hidden inside an instruction": (r"""
__asm__(".text\n.globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n  jmp .Lh+2\n"
 ".Lh:\n  .byte 0x48,0xb8\n  jmp dlsym@PLT\n  .byte 0,0,0\n  ret\n.size fix_lookup,.-fix_lookup\n");
""", "fix_lookup"),
    "a jump into dlsym's PLT stub past its start": (r"""
#include <dlfcn.h>
void *fix_open(void *h) { return dlsym(h, "fix_init"); }
__asm__(".text\n.globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n  jmp dlsym@PLT+4\n.size fix_lookup,.-fix_lookup\n");
""", "fix_lookup"),
    # The other session's c31f9723: ld writes a relaxed call as "addr32 call"; a prefix must not hide a target.
    "an addr32 call to dlsym": (r"""
__asm__(".text\n.globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n  addr32 call dlsym@PLT\n  ret\n"
 ".size fix_lookup,.-fix_lookup\n");
""", "fix_lookup"),
    # Combined on c0d0dade: a fixed name that is a lookup function, handed to another export.
    "a fixed name \"dlsym\" from a getter": (r"""
#include <dlfcn.h>
typedef void *(*sym_fn)(void *, const char *);
__attribute__((noinline)) sym_fn fix_sym(void) { return (sym_fn)dlsym(RTLD_DEFAULT, "dlsym"); }
void *fix_lookup(void *h, const char *n) { return fix_sym()(h, n); }
""", "fix_sym: the fixed name is a lookup function"),
    "the lazy resolver's GOT slots": (r"""
#include <dlfcn.h>
void *fix_open(void *h) { return dlsym(h, "fix_init"); }
__asm__(".text\n.globl fix_lookup\n.type fix_lookup,@function\nfix_lookup:\n"
 "  lea _GLOBAL_OFFSET_TABLE_(%rip),%rax\n  push $0\n  jmp *16(%rax)\n.size fix_lookup,.-fix_lookup\n");
""", "fix_lookup"),
}


@NEEDS_TOOLS
class FalsePassTest(unittest.TestCase):
    def test_each_shape_the_read_does_not_model_fails(self):
        for case, (src, func) in FALSE_PASSES.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory() as d:
                a = allow(pathlib.Path(d, "a.allow"), build(d, src))
                errs = wr.check(a, "\n".join(wr.read(d, a)[0]) + "\n")
                self.assertTrue(any(e.startswith("%s: %s" % (PLACE, func)) and "read by hand" in e for e in errs), errs)

    def test_a_function_after_data_in_the_text_is_decoded_from_its_start(self):
        # libcrypto's perlasm banners sit in .text outside any symbol; a sweep that ran on across the start of
        # fix_open (local, so the stripped library names no symbol there) would miss its call.
        src = r"""
__asm__(".text\n.byte 0x48,0xb8\n.type fix_open,@function\nfix_open:\n  lea .Ls(%rip),%rsi\n"
 "  jmp dlsym@PLT\n.size fix_open,.-fix_open\n.section .rodata\n.Ls: .string \"fix_init\"\n.text\n");
"""
        with tempfile.TemporaryDirectory() as d:
            a = allow(pathlib.Path(d, "a.allow"), build(d, src))
            got = wr.read(d, a)[0]
            self.assertEqual(lines_of(got, "call fix_open dlsym"), ['  name "fix_init"'])
            self.assertEqual(wr.check(a, "\n".join(got) + "\n"), [])

    def test_the_fixed_shape_is_strict(self):
        # Mutation controls on the one shape: a fixed name passes, and each break of the shape is open.
        shapes = {
            "fixed": ("lea .Ls(%rip),%rsi\n  jmp dlsym@PLT", True),
            "a %rsi write between": ("lea .Ls(%rip),%rsi\n  mov %rdx,%rsi\n  jmp dlsym@PLT", False),
            "a call between": ("lea .Ls(%rip),%rsi\n  call fix_put\n  jmp dlsym@PLT", False),
            "a jump target between": ("lea .Ls(%rip),%rsi\n.Lin:\n  jmp dlsym@PLT\n  jmp .Lin", False),
            "an indirect jump in the function": ("lea .Lin(%rip),%rax\n  test %edx,%edx\n  jne 1f\n  jmp *%rax\n1:\n"
                                                 "  lea .Ls(%rip),%rsi\n.Lin:\n  jmp dlsym@PLT", False),
            # The combined lens on the re-plan: every direct transfer starts a block.
            "a loop lands on the call": ("mov %rsi,%r8\n  mov $1,%ecx\n  jmp 2f\n1:\n  lea .Ls(%rip),%rsi\n3:\n"
                                          "  jmp dlsym@PLT\n2:\n  mov %r8,%rsi\n  loop 1b\n  jmp 3b", False),
            "a loop direct to the call": ("mov $2,%ecx\n  jmp 2f\n1:\n  lea .Ls(%rip),%rsi\n3:\n  jmp dlsym@PLT\n2:\n"
                                           "  loop 3b\n  jmp 1b", False),
            "an xbegin abort lands on the call": ("xbegin 3f\n  lea .Ls(%rip),%rsi\n3:\n  jmp dlsym@PLT", False),
            "a call into the block": ("test %edx,%edx\n  jne 4f\n  lea .Ls(%rip),%rsi\n3:\n  jmp dlsym@PLT\n4:\n"
                                      "  call 3b\n  ret", False),
            "a writable string": ("lea fix_buf(%rip),%rsi\n  jmp dlsym@PLT", False),
            "fixed, through the GOT slot": ("lea .Ls(%rip),%rsi\n  jmp *dlsym@GOTPCREL(%rip)", True),
            "an undecodable byte between": ("lea .Ls(%rip),%rsi\n  .byte 0x06\n  jmp dlsym@PLT", False),
            # Security on c0d0dade: a call behind a REX byte objdump prints as a word of its own.
            "a REX-prefixed call between": ("lea .Ls(%rip),%rsi\n  .byte 0x48\n  call fix_put\n  jmp dlsym@PLT", False),
            "a call behind data16 data16 rex": ("lea .Ls(%rip),%rsi\n  .byte 0x66,0x66,0x48\n  call fix_put\n  jmp dlsym@PLT",
                                                False),
            "a REX-prefixed indirect call between": ("lea .Ls(%rip),%rsi\n  lea fix_buf(%rip),%rax\n  .byte 0x48\n"
                                                     "  call *%rax\n  jmp dlsym@PLT", False),
            "a lone REX word between (9afe81fc)": ("lea .Ls(%rip),%rsi\n  .byte 0x48,0x66\n  mov %edx,%eax\n  jmp dlsym@PLT",
                                                   False),
            "a zeroing xor between": ("lea .Ls(%rip),%rsi\n  xor %edi,%edi\n  jmp dlsym@PLT", True),
            "a mixed xor between": ("lea .Ls(%rip),%rsi\n  xor %edx,%edi\n  jmp dlsym@PLT", False),
            "a register mov between": ("lea .Ls(%rip),%rsi\n  mov %r15,%rdi\n  nop\n  jmp dlsym@PLT", True),
            "a memory mov between": ("lea .Ls(%rip),%rsi\n  mov (%rdx),%rdi\n  jmp dlsym@PLT", False),
            "any other instruction between": ("lea .Ls(%rip),%rsi\n  add $1,%rdi\n  jmp dlsym@PLT", False),
            "a segment prefix on the load": ("fs lea .Ls(%rip),%rsi\n  jmp dlsym@PLT", False),
        }
        for case, (body, fixed) in shapes.items():
            src = ("#include <dlfcn.h>\n__attribute__((used)) static char fix_buf[8] = \"fix_rw\";\nvoid fix_put(void) {}\n__asm__(\".text\\n.globl fix_lookup\\n"
                   ".type fix_lookup,@function\\nfix_lookup:\\n  %s\\n.size fix_lookup,.-fix_lookup\\n.section .rodata\\n"
                   ".Ls: .string \\\"fix_one\\\"\\n.text\\n\");\n" % body.replace("\n", "\\n"))
            with self.subTest(case=case), tempfile.TemporaryDirectory() as d:
                a = allow(pathlib.Path(d, "a.allow"), build(d, src))
                got = lines_of(wr.read(d, a)[0], "call fix_lookup dlsym")
                self.assertEqual('  name "fix_one"' in got, fixed, got)


@NEEDS_TOOLS
class UpdateTest(unittest.TestCase):
    """The listing is updated in place: other pins' blocks and an unchanged pin's hand lines stay."""

    def test_a_root_holding_one_library_keeps_the_others(self):
        with tempfile.TemporaryDirectory() as d:
            t = pathlib.Path(d)
            sha = build(str(t / "root"), METHOD)
            other = "[/usr/lib/x86_64-linux-gnu/libother.so.1 sha256=%s]\ncall f dlsym\n  name \"x\"\n" % ("ef" * 32)
            a = t / "a.allow"
            a.write_text("[wrapper]\n%s sha256=%s pkg=- ver=- syms=-\n/usr/lib/x86_64-linux-gnu/libother.so.1 sha256=%s pkg=- ver=- syms=-\n" % (PLACE, sha, "ef" * 32))
            listing = t / "wrapper_reads.txt"
            first = wr.read(str(t / "root"), a)[0]
            listing.write_text("\n".join(first + [HAND, ""]) + other + "[/usr/lib/x86_64-linux-gnu/libgone.so.1 sha256=%s]\n"
                               "call f dlsym\n  name \"x\"\n" % ("aa" * 32))
            self.assertEqual(wr.update(str(t / "root"), a, listing), {(PLACE, sha)})
            got = wr.blocks(listing.read_text())
            self.assertEqual(set(got), {(PLACE, sha), ("/usr/lib/x86_64-linux-gnu/libother.so.1", "ef" * 32)})
            self.assertIn(HAND, got[(PLACE, sha)])
            self.assertEqual(wr.check(a, wr.read_listing(listing)), [])


class ParseTest(unittest.TestCase):
    def test_every_lookup_name_is_read_as_open(self):
        self.assertTrue(set(sweep.LOOKUP_FUNCS) | {"dlsym", "dlvsym", "dlopen"} <= wr.LOOKUP_NAMES)

    def test_a_prefix_hides_no_target(self):
        for text in ("addr32 call 1130 <dlsym@plt>", "bnd jmp 1130 <dlsym@plt>", "fs addr32 call 1130 <x>",
                     "rex.W call 1130 <dlsym@plt>"):
            with self.subTest(text=text):
                self.assertEqual(wr.parse_insn(0x10, text).target, 0x1130)
        self.assertEqual(wr.parse_insn(0x10, "addr32 call 1130 <dlsym@plt>").mnem, "call")
        for text in ("rex.W call *%rax", "data16 data16 rex.W call 1130 <x>", "rex call 1130 <x>"):
            with self.subTest(text=text):
                self.assertEqual(wr.parse_insn(0x10, text).mnem, "call")


class CheckTest(unittest.TestCase):
    """The check over listing text alone, as CI runs it on the committed listing."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.allow = allow(pathlib.Path(self.tmp.name, "a.allow"), "ab" * 32)
        self.head = "[%s sha256=%s]\n" % (PLACE, "ab" * 32)

    def tearDown(self):
        self.tmp.cleanup()

    def test_fixed_names_hold(self):
        self.assertEqual(wr.check(self.allow, self.head + 'call f dlsym\n  name "x"\n'), [])

    def test_every_open_call_needs_a_hand_line(self):
        errs = wr.check(self.allow, self.head + "call g dlsym\n  open g: why\n")
        self.assertEqual(errs, ['%s: g: why: read by hand where its names come from, then add the line '
                                '"hand g forwards EXPORT ... (#ISSUE)" or "hand g forwards none (#ISSUE)"' % PLACE])
        for fw in ("none", "DSO_bind_func DSO_METHOD_openssl"):
            with self.subTest(forwards=fw):
                self.assertEqual(wr.check(self.allow, self.head + "call g dlsym\n  open g: why\nhand g forwards %s (#1)\n"
                                          % fw), [])

    def test_hand_lines_are_held(self):
        body = "call g dlsym\n  open g: why\n"
        self.assertEqual(wr.check(self.allow, self.head + body + "hand g forwards DSO_bind_func\n")[0],
                         "%s: hand g forwards DSO_bind_func is not %s" % (PLACE, wr.HAND_FORMAT))
        self.assertEqual(wr.check(self.allow, self.head + 'call f dlsym\n  name "x"\nhand g forwards none (#1)\n'),
                         ["%s: hand g names no call the block lists open: drop it" % PLACE])
        self.assertEqual(wr.check(self.allow, self.head + body + "hand g forwards fix_other (#1)\n"),
                         ["%s: fix_other forwards a caller's name through g and is not in LOOKUP_FUNCS" % PLACE])

    def test_a_block_with_no_call_fails(self):
        self.assertEqual(wr.check(self.allow, self.head), ["%s: its block lists no dlsym or dlvsym call" % PLACE])

    def test_a_malformed_listing_is_refused(self):
        for text in ("call f dlsym\n", self.head + self.head, self.head + "call f dlsym\r\n"):
            with self.subTest(text=text), self.assertRaises(SystemExit):
                wr.check(self.allow, text)


class CommittedTest(unittest.TestCase):
    def test_the_committed_listing_holds_the_allow_files_pins(self):
        self.assertEqual(wr.check(sweep.ALLOW, wr.read_listing(wr.LISTING)), [])
        pins = {(e.glob, h) for e in sweep.read_allow(sweep.ALLOW)[3] for h in e.sha256}
        self.assertEqual(set(wr.blocks(wr.read_listing(wr.LISTING))), pins)
        self.assertEqual(len(pins), 5)


if __name__ == "__main__":
    unittest.main()
