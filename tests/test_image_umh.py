"""IMG-usermode-helper-pins (#6897): every target the kernel runs as a usermode helper is pinned in the image.
The built-in sysctls (kernel.modprobe, kernel.poweroff_cmd; kernel.core_pattern in IMG-nodump) name programs
on the verified /usr, the kernel's fixed /sbin paths resolve through the merged-/usr link, and the modules
whose helper path is a root-writable parameter, and binfmt_misc, never load, and the command line refuses
every cgroup v1 mount (no release_agent). mkosi.finalize's umh_violations and bluetooth_violations check them
as systemd-sysctl and kmod read them, finish_image.py's cgroup_v1_violations checks the built entry, and
tests/test_hostcheck.py reads them on a boot."""

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_image import (ENTRY, H, HELPER_BLOCK, MK, check, clean_tree, finish, without_exec_allow,  # noqa: E402
                        write, write_b)

HELPERS = {"drbd", "nfsd", "ocfs2_stackglue", "uvesafb", "binfmt_misc"}
WHY = "so the kernel runs only the program on the verified /usr (#6897)"
SBIN_WHY = ("the kernel's fixed helper paths (/sbin/reboot, /sbin/request-key, /sbin/tomoyo-init) must "
            "resolve into the verified /usr (#6897)")


class UsermodeHelperTest(unittest.TestCase):
    # REQ: KRN-2

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        clean_tree(self.root)
        without_exec_allow(self)

    def refusal(self, key, v):
        return "99-agentos-umh.conf: %s is %s; must be %s, %s" % (key, v, dict(check.UMH_SYSCTLS)[key], WHY)

    def test_the_image_pins_each_sysctl_target_and_the_tree_check_runs_it(self):
        self.assertEqual(check.UMH_SYSCTL, "usr/lib/sysctl.d/99-agentos-umh.conf")
        self.assertEqual(check.UMH_SYSCTLS, (("kernel.modprobe", "/usr/sbin/modprobe"),
                                             ("kernel.poweroff_cmd", "/usr/sbin/poweroff")))
        self.assertEqual(check.CORE_PATTERN, "|/usr/bin/false")
        shipped = (MK / "mkosi.extra" / check.UMH_SYSCTL).read_text()
        self.assertEqual([x for x in shipped.splitlines() if not x.startswith("#")],
                         ["%s=%s" % kv for kv in check.UMH_SYSCTLS])
        self.assertEqual(check.umh_violations(self.root), [])
        self.assertEqual(check.violations(self.root), [])
        # A build that drops any one pin fails, naming it.
        for key, want in check.UMH_SYSCTLS:
            with self.subTest(key=key):
                line = "%s=%s\n" % (key, want)
                self.assertIn(line, shipped)
                write(self.root, check.UMH_SYSCTL, shipped.replace(line, ""))
                got = check.umh_violations(self.root)
                self.assertIn(self.refusal(key, None), check.violations(self.root))
                write(self.root, check.UMH_SYSCTL, shipped)
                self.assertEqual(got, [self.refusal(key, None)])

    def test_a_sysctl_that_moves_or_unsets_a_target_is_refused(self):
        for rel, text, key, v in (
                ("usr/lib/sysctl.d/99-zz.conf", "kernel.modprobe=/sbin/modprobe\n", "kernel.modprobe", "/sbin/modprobe"),
                ("etc/sysctl.d/99-agentos-umh.conf", "kernel.modprobe=/usr/sbin/modprobe\n", "kernel.poweroff_cmd", None),
                ("usr/lib/sysctl.d/99-zz.conf", "kernel/poweroff_cmd = /tmp/x\n", "kernel.poweroff_cmd", "/tmp/x"),
                ("usr/lib/sysctl.d/99-zz.conf", "-kernel.modprobe\n", "kernel.modprobe", None),
                ("usr/lib/sysctl.d/99-zz.conf", "kernel.modprobe=\n", "kernel.modprobe", "")):
            with self.subTest(rel=rel, text=text):
                f = write(self.root, rel, text)
                got = check.umh_violations(self.root)
                f.unlink()
                self.assertEqual(got, [self.refusal(key, v)])
        # An earlier file is overridden by the image's, as systemd-sysctl applies it.
        write(self.root, "usr/lib/sysctl.d/10-early.conf", "kernel.modprobe=/tmp/x\nkernel.poweroff_cmd=/tmp/y\n")
        self.assertEqual(check.umh_violations(self.root), [])

    def test_sbin_must_be_the_merged_usr_link(self):
        sbin = self.root / "sbin"
        sbin.unlink()
        self.assertEqual(check.umh_violations(self.root), ["/sbin: not a link to usr/sbin (not a link); " + SBIN_WHY])
        sbin.mkdir()
        self.assertEqual(check.umh_violations(self.root), ["/sbin: not a link to usr/sbin (not a link); " + SBIN_WHY])
        sbin.rmdir()
        sbin.symlink_to("var/sbin")
        self.assertEqual(check.umh_violations(self.root), ["/sbin: not a link to usr/sbin (var/sbin); " + SBIN_WHY])
        sbin.unlink()
        sbin.symlink_to("/usr/sbin")
        self.assertEqual(check.umh_violations(self.root), [])

    def test_each_helper_module_stays_blocked(self):
        self.assertEqual({m for m, why in check.BLOCKED_MODULES.items() if "#6897" in why}, HELPERS)
        shipped = (MK / "mkosi.extra" / HELPER_BLOCK).read_text()
        for m in sorted(HELPERS):
            with self.subTest(m=m):
                line = "install %s /bin/false\n" % m
                self.assertIn(line, shipped)
                self.assertIn("blacklist %s\n" % m, shipped)
                write(self.root, HELPER_BLOCK, shipped.replace(line, ""))
                got = check.violations(self.root)
                write(self.root, HELPER_BLOCK, shipped)
                self.assertEqual(got, ["modprobe.d: %s is not blocked (install %s /bin/false); %s"
                                       % (m, m, check.BLOCKED_MODULES[m])])
        for m in sorted(HELPERS):
            self.assertIn("softdep %s pre:\n" % m, shipped)
        # An earlier install line wins in kmod, so a drop-in sorted first undoes the block.
        f = write(self.root, "etc/modprobe.d/00-x.conf", "install nfsd /sbin/modprobe --ignore-install nfsd\n")
        self.assertIn("nfsd is not blocked", " ".join(check.violations(self.root)))
        f.unlink()
        self.assertEqual(check.violations(self.root), [])

    def test_a_softdep_that_names_a_module_unblocks_it(self):
        # kmod ignores the install line of a module whose first softdep entry names any module: nfsd's own
        # (depmod copies it into modules.softdep) loaded it past its block on a boot (hostcheck on #6903).
        shipped = (MK / "mkosi.extra" / HELPER_BLOCK).read_text()
        dep = write(self.root, "usr/lib/modules/6.12.0-x/modules.softdep",
                    "# Soft dependencies extracted from modules themselves.\nsoftdep nfsd pre: crypto-md5\n")
        self.assertEqual(check.softdep_violations(self.root), [])
        self.assertEqual(check.violations(self.root), [])
        why = lambda rel, n: ("%s: softdep nfsd names %d module(s), so kmod ignores its install line and loads it; add "
                              "\"softdep nfsd pre:\" to a modprobe.d file sorted before modules.softdep (#6897)" % (rel, n))
        write(self.root, HELPER_BLOCK, shipped.replace("softdep nfsd pre:\n", ""))
        self.assertEqual(check.softdep_violations(self.root), [why("usr/lib/modules/6.12.0-x/modules.softdep", 1)])
        self.assertIn(why("usr/lib/modules/6.12.0-x/modules.softdep", 1), check.violations(self.root))
        # kmod sorts every file by name, modules.softdep among them: an empty softdep sorted after it is too late,
        # and one sorted first that names a module unblocks it too.
        late = write(self.root, "usr/lib/modprobe.d/zz-x.conf", "softdep nfsd pre:\n")
        self.assertEqual(check.softdep_violations(self.root), [why("usr/lib/modules/6.12.0-x/modules.softdep", 1)])
        late.unlink()
        write(self.root, HELPER_BLOCK, shipped)
        early = write(self.root, "etc/modprobe.d/00-x.conf", "softdep nf*  post:  sunrpc lockd\n")
        self.assertEqual(check.softdep_violations(self.root), [why("etc/modprobe.d/00-x.conf", 2)])
        early.unlink()
        # Patterns outside KMOD_PATTERN, and kmod's line reading, are KmodPatternTest's.
        # A modules.softdep the tree check cannot read (here a link) is refused, not skipped.
        dep.unlink()
        (self.root / "usr/lib/modules/6.12.0-x/modules.softdep").symlink_to("/tmp/x")
        got = check.softdep_violations(self.root)
        self.assertEqual(len(got), 1, got)
        self.assertTrue(got[0].startswith("usr/lib/modules/6.12.0-x/modules.softdep: unreadable ("), got)


class KmodPatternTest(unittest.TestCase):
    """#6897 (Security on #6903): kmod matches install, remove and softdep names with glibc's fnmatch(pattern, name, 0),
    the check with Python's fnmatchcase. The check models only names on KMOD_PATTERN's alphabet, where the two agree,
    and refuses every other name, read exactly as kmod reads the line (escapes, continuation lines, comments, NUL)."""
    # REQ: KRN-2

    REL = "etc/modprobe.d/00-x.conf"
    # File bytes of a name kmod's reader leaves outside the alphabet: \\ leaves a real backslash, which glibc reads
    # as an escape (nf\sd matches nfsd); brackets are glibc sets and classes; the rest are bytes no module name has.
    REFUSED = (b"nf\\\\sd", b"n\\\\\\\\fsd", b"[^x]fsd", b"[!x]fsd", b"[[:alpha:]]fsd", b"nfs[d]", b"[x", b"nf.sd",
               b"nfsd\r", b"nfsd\x0b", b"nf\xc3\xa9sd", b"nf/sd")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        clean_tree(self.root)
        without_exec_allow(self)

    def run_file(self, data):
        write_b(self.root, self.REL.encode(), data)
        try:
            return check.violations(self.root)
        finally:
            (self.root / self.REL).unlink()

    def refusal(self, kind, name):
        return ("%s: %s %s: a pattern outside [A-Za-z0-9_*?-] is not modelled (glibc's fnmatch and Python's differ "
                "there); name the module" % (self.REL, kind, name.decode(errors="backslashreplace")))

    def test_the_alphabet_is_where_both_matchers_agree(self):
        self.assertEqual(check.KMOD_PATTERN.pattern, rb"[A-Za-z0-9_*?-]+")
        for name in (b"nfsd", b"nf*", b"nfs?", b"*", b"snd_*", b"bt-usb"):
            self.assertTrue(check.KMOD_PATTERN.fullmatch(name), name)
        for name in (b"nf\\sd", b"[x]", b"nf.sd", b"", b"nf sd"):
            self.assertFalse(check.KMOD_PATTERN.fullmatch(name), name)

    def test_a_name_outside_the_alphabet_is_refused_for_every_kind(self):
        for raw in self.REFUSED:
            name = check.kmod_lines(b"x " + raw)[0][2:]  # the name as kmod's reader leaves it
            for kind, line in (("softdep", b"softdep %s pre: crypto-md5\n"), ("install", b"install %s /bin/true\n"),
                               ("remove", b"remove %s /bin/true\n")):
                with self.subTest(kind=kind, raw=raw):
                    self.assertIn(self.refusal(kind, name), self.run_file(line % raw))
        # A line kmod itself drops as a syntax error ([[:alpha:]] fails its underscores()) is refused all the same.
        self.assertEqual(check.kmod_installs(b"softdep [[:alpha:]]fsd pre: x\n", (b"softdep",)), [])

    def test_kmods_line_reading_is_modelled(self):
        why = ('%s: softdep nfsd names 1 module(s), so kmod ignores its install line and loads it; add "softdep nfsd '
               'pre:" to a modprobe.d file sorted before modules.softdep (#6897)' % self.REL)
        # Read as nfsd, so modelled and caught: one backslash (kmod drops it), a continuation line, tabs, and the
        # globs both matchers read alike.
        for data in (b"softdep nf\\sd pre: crypto-md5\n", b"softdep nf\\\nsd pre: crypto-md5\n",
                     b"softdep\tnfsd\tpre:\tcrypto-md5\n", b"softdep nf* pre: crypto-md5\n",
                     b"softdep nfs? post: crypto-md5\n", b"softdep \\\n nfsd pre: crypto-md5\n"):
            with self.subTest(data=data):
                self.assertIn(why, self.run_file(data))
        # Not read, as kmod does not read them: a comment, a comment a trailing backslash continues onto the next
        # line, a NUL that ends the line before the softdeps (kmod's syntax error), and globs with no deps.
        for data in (b"# softdep nfsd pre: crypto-md5\n", b"# x \\\nsoftdep nfsd pre: crypto-md5\n",
                     b"softdep nfsd\x00 pre: crypto-md5\n", b"softdep bt* pre:\nsoftdep snd_* pre: x\nsoftdep nfs? pre:\n"):
            with self.subTest(ok=data):
                self.assertEqual(self.run_file(data), [])


class CgroupV1Test(unittest.TestCase):
    # REQ: KRN-2

    WHY = ("boot entry lacks cgroup_no_v1=all,named; a cgroup v1 mount could set a release_agent the kernel runs "
           "as root")

    def test_the_command_line_refuses_every_v1_mount_and_the_build_checks_it(self):
        self.assertEqual(finish.CGROUP_NO_V1, "cgroup_no_v1=all,named")
        self.assertIn(finish.CGROUP_NO_V1, finish.config_cmdline())
        # The entry passes every mkosi.conf word, as the built one must (#6908); cgroup_no_v1=all,named is one.
        entry = (ENTRY % H).replace("console=tty0 console=ttyS0 rw quiet", " ".join(finish.config_cmdline()))
        self.assertIn(finish.CGROUP_NO_V1, finish.cmdline_words(entry))
        self.assertEqual(finish.cgroup_v1_violations(entry), [])
        self.assertEqual(finish.cmdline_violations(entry), [])
        # A build whose entry drops it, or carries only part of it, fails.
        for bad in ("", "cgroup_no_v1=all", "cgroup_no_v1=named", "cgroup_no_v1=all,name", "xcgroup_no_v1=all,named"):
            with self.subTest(bad=bad):
                e = (ENTRY % H).replace("rw quiet", "rw quiet " + bad)
                self.assertEqual(finish.cgroup_v1_violations(e), [self.WHY])
        # It must also stay in mkosi.conf, which is what mkosi writes into the entry.
        self.assertIn("cgroup_no_v1=all,named", (MK / "mkosi.conf").read_text())


if __name__ == "__main__":
    unittest.main()
