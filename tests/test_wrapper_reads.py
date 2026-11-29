"""VULN-wrapper-audit-script (#6872): tools/wrapper_reads.py reads, from a [wrapper] library's bytes and its
debug symbols, the functions calling dlsym or dlvsym, where each call's name comes from and the exports
reaching it, so a pin bump of image/import_sweep.allow's [wrapper] section is a diff of
tools/wrapper_reads.txt, and its check holds that listing to the pins and to LOOKUP_FUNCS."""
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

# A stand-in wrapper: a static helper taking the name as its argument (libpam's _pam_dlsym), a fixed
# name through it, a read-only table of names (libmount's verity_symbols), and an export forwarding
# its caller's name under a LOOKUP_FUNCS name (libcrypto's DSO_bind_func).
BASE = r'''
#include <dlfcn.h>
__attribute__((noinline)) static void *look(void *h, const char *n) { void *p = dlsym(h, n); __asm__("" ::: "memory"); return p; }
void *fix_open(void *h) { return look(h, "fix_init"); }
static const char *const fix_names[] = { "fix_alpha", "fix_beta", "fix_gamma" };
int fix_bind(void *h, unsigned n) {
    int k = 0;
    for (unsigned i = 0; i < n; i++) k += dlsym(h, fix_names[i % 3]) != 0;
    return k;
}
void *DSO_bind_func(void *h, const char *n) { return look(h, n); }
'''
# The same library at a new version that adds an export passing its caller's name on, and one reading
# the name from a writable buffer.
NEW = BASE + r'''
void *fix_lookup(void *h, const char *n) { return look(h, n); }
char fix_buf[32];
void *fix_dynamic(void *h) { return dlsym(h, fix_buf); }
'''


# #6877 (L3): a sink reached only through a method table, the shape of libcrypto's dso_meth_dlfcn; at a new
# pin an export not in LOOKUP_FUNCS forwards its caller's name through the same pointer.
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
    path.write_text("[wrapper]\n%s %s\n" % (PLACE, " ".join("sha256=" + d for d in digests)))
    return path


@NEEDS_TOOLS
class ReadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        t = pathlib.Path(cls.tmp.name)
        cls.old, cls.new = str(t / "old"), str(t / "new")
        cls.old_sha, cls.new_sha = build(cls.old, BASE), build(cls.new, NEW)
        cls.allow_old = allow(t / "old.allow", cls.old_sha)
        cls.allow_new = allow(t / "new.allow", cls.new_sha)
        cls.listing = wr.read(cls.old, cls.allow_old)[0]
        cls.text = "\n".join(cls.listing) + "\n"

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_the_callers_and_their_names_are_listed(self):
        self.assertEqual(self.listing[0], "[%s sha256=%s]" % (PLACE, self.old_sha))
        self.assertIn("call look dlsym", self.listing)
        self.assertIn("call fix_bind dlsym", self.listing)
        look = self.listing[self.listing.index("call look dlsym") + 1:]
        look = look[:next(n for n, l in enumerate(look) if not l.startswith(" "))]
        self.assertEqual(look, ["  reached DSO_bind_func fix_open", "  forward DSO_bind_func arg 2", '  name "fix_init"'])
        bind = self.listing[self.listing.index("call fix_bind dlsym") + 1:][:2]
        self.assertEqual(bind, ["  reached fix_bind", '  name table fix_names "fix_alpha" "fix_beta" "fix_gamma"'])

    def test_the_listing_of_its_pin_holds(self):
        self.assertEqual(wr.check(self.allow_old, self.text), [])

    def test_a_new_forwarding_export_differs_and_fails(self):
        new = wr.read(self.new, self.allow_new)[0]
        self.assertNotEqual(new[1:], self.listing[1:])
        self.assertIn("  forward fix_lookup arg 2", new)
        errs = wr.check(self.allow_new, "\n".join(new) + "\n")
        self.assertIn("%s: fix_lookup forwards a caller's name and is not in LOOKUP_FUNCS" % PLACE, errs)
        self.assertTrue(any("fix_dynamic reaches a name the read cannot fix" in e for e in errs), errs)
        # The committed listing of the old bytes no longer answers the new pin.
        self.assertEqual(wr.check(self.allow_new, self.text), [
            "%s sha256=%s has no block: read it again (tools/wrapper_reads.py read)" % (PLACE, self.new_sha),
            "%s sha256=%s is no [wrapper] pin: drop its block" % (PLACE, self.old_sha)])

    def test_a_writable_name_is_open(self):
        new = wr.read(self.new, self.allow_new)[0]
        at = new.index("call fix_dynamic dlsym")
        self.assertEqual(new[at + 1:at + 4], ["  reached fix_dynamic", "  open fix_dynamic: a pointer to writable fix_buf",
                                              "    reached fix_dynamic"])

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


@NEEDS_TOOLS
class PointerTest(unittest.TestCase):
    """#6877: a sink function reached through a pointer fails closed until a hand line names its forwarders,
    and new bytes drop that line."""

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

    def test_a_pointer_reached_sink_fails_closed(self):
        self.assertIn("  open dl_bind: called through a pointer", self.read_old)
        errs = wr.check(self.allow_old, "\n".join(self.read_old) + "\n")
        self.assertEqual(len(errs), 1)
        self.assertIn("dl_bind is called through a pointer, which the read does not follow", errs[0])

    def test_a_hand_line_of_lookup_exports_holds_and_is_carried_while_the_pin_holds(self):
        listed = "\n".join(self.read_old + [HAND]) + "\n"
        self.assertEqual(wr.check(self.allow_old, listed), [])
        self.assertIn(HAND, wr.read(self.old, self.allow_old, listed)[0])

    def test_the_new_forwarder_fails_at_the_new_pin(self):
        kept = "\n".join(self.read_old + [HAND]) + "\n"
        new = wr.read(self.new, self.allow_new, kept)[0]
        self.assertNotIn(HAND, new)
        errs = wr.check(self.allow_new, "\n".join(new) + "\n")
        self.assertTrue(any("dl_bind is called through a pointer" in e for e in errs), errs)
        # Read by hand again, the new forwarder is named, and it is not in LOOKUP_FUNCS.
        errs = wr.check(self.allow_new, "\n".join(new + ["hand dl_bind forwards DSO_bind_func DSO_new_forwarder (#6877)"]))
        self.assertEqual(errs, ["%s: DSO_new_forwarder forwards a caller's name through dl_bind and is not in "
                                "LOOKUP_FUNCS" % PLACE])


class CheckTest(unittest.TestCase):
    """The check over listing text alone, as CI runs it on the committed listing."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.allow = allow(pathlib.Path(self.tmp.name, "a.allow"), "ab" * 32)
        self.head = "[%s sha256=%s]\n" % (PLACE, "ab" * 32)

    def tearDown(self):
        self.tmp.cleanup()

    def test_fixed_names_and_lookup_forwards_hold(self):
        self.assertEqual(wr.check(self.allow, self.head + 'call f dlsym\n  reached f\n  name "x"\n'
                                  "  forward DSO_bind_func arg 2\n  open g: why\n    reached DSO_METHOD_openssl\n"), [])

    def test_an_open_name_reached_by_an_uncounted_export_fails(self):
        self.assertEqual(wr.check(self.allow, self.head + "call f dlsym\n  reached f\n  open f: why\n    reached f g\n"), [
            "%s: f reaches a name the read cannot fix (reached f g) and is not in LOOKUP_FUNCS" % PLACE,
            "%s: g reaches a name the read cannot fix (reached f g) and is not in LOOKUP_FUNCS" % PLACE])

    def test_an_open_name_no_export_reaches_fails(self):
        self.assertEqual(wr.check(self.allow, self.head + "call f dlsym\n  reached -\n  open f: why\n    reached -\n"),
                         ["%s: an open name is reached by no export" % PLACE])

    def test_hand_lines_are_held(self):
        body = "call f dlsym\n  reached f\n  open g: called through a pointer\n    reached DSO_METHOD_openssl\n"
        self.assertEqual(wr.check(self.allow, self.head + body + "hand g forwards none (#1)\n"), [])
        self.assertEqual(wr.check(self.allow, self.head + body + "hand g forwards DSO_bind_func\n"),
                         ["%s: hand g forwards DSO_bind_func is not %s" % (PLACE, wr.HAND_FORMAT),
                          "%s: g is called through a pointer, which the read does not follow: read the indirect calls "
                          "that can reach it by hand, then add a line %s" % (PLACE, wr.HAND_FORMAT)])
        self.assertEqual(wr.check(self.allow, self.head + 'call f dlsym\n  reached f\n  name "x"\nhand g forwards none (#1)\n'),
                         ["%s: hand g names no function the block lists as called through a pointer: drop it" % PLACE])

    def test_a_block_with_no_call_fails(self):
        self.assertEqual(wr.check(self.allow, self.head), ["%s: its block lists no dlsym or dlvsym call" % PLACE])

    def test_a_malformed_listing_is_refused(self):
        for text in ("call f dlsym\n", self.head + self.head):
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
