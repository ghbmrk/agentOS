"""IMG-usermode-helper-pins (#6897): every target the kernel runs as a usermode helper is pinned in the image.
The built-in sysctls (kernel.modprobe, kernel.poweroff_cmd; kernel.core_pattern in IMG-nodump) name programs
on the verified /usr, the kernel's fixed /sbin paths resolve through the merged-/usr link, and the modules
whose helper path is a root-writable parameter, and binfmt_misc, never load, and the command line refuses
every cgroup v1 mount (no release_agent). mkosi.finalize's umh_violations and bluetooth_violations check them
as systemd-sysctl and kmod read them, finish_image.py's cgroup_v1_violations checks the built entry, and
tests/test_hostcheck.py reads them on a boot."""

import ast
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_image import (ENTRY, H, HELPER_BLOCK, MK, check, clean_tree, finish, without_exec_allow,  # noqa: E402
                        write, write_b)

HELPERS = {"drbd", "nfsd", "ocfs2_stackglue", "uvesafb", "binfmt_misc"}
WHY = "so the kernel runs only the program on the verified /usr (#6897)"
LINK_WHY = ("the kernel's fixed helper paths and every program a service names resolve through it into the "
            "verified /usr (#6897, #6907)")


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

    def link_refusal(self, n, got):
        return "/%s: not a link to %s (%s); %s" % (n, check.ROOT_LINKS[n], got, LINK_WHY)

    def test_each_root_link_must_be_its_merged_usr_link(self):
        # #6907 d: the class is every link at the top of the writable root, not /sbin alone.
        self.assertEqual(check.ROOT_LINKS, {"bin": "usr/bin", "sbin": "usr/sbin", "lib": "usr/lib", "lib32": "usr/lib32",
                                            "lib64": "usr/lib64", "libx32": "usr/libx32",
                                            "init": "usr/lib/systemd/systemd"})
        for n in check.ROOT_LINKS:
            with self.subTest(n=n):
                link = self.root / n
                if link.is_symlink():
                    link.unlink()
                # Absent, it passes: the initrd makes it on every boot.
                self.assertEqual(check.umh_violations(self.root), [])
                link.mkdir()
                self.assertEqual(check.umh_violations(self.root), [self.link_refusal(n, "not a link")])
                link.rmdir()
                link.symlink_to("var/" + n)
                self.assertEqual(check.umh_violations(self.root), [self.link_refusal(n, "var/" + n)])
                link.unlink()
                link.symlink_to("/" + check.ROOT_LINKS[n])
                self.assertEqual(check.umh_violations(self.root), [])
                link.unlink()

    def test_any_other_link_on_the_writable_root_is_refused(self):
        for n, to in (("libo32", "usr/libo32"), ("lib64x", "usr/lib64"), ("linuxrc", "usr/lib/systemd/systemd"),
                      ("x", "/var/tmp")):
            with self.subTest(n=n):
                (self.root / n).symlink_to(to)
                self.assertEqual(check.umh_violations(self.root), [
                    "/%s: a link on the writable root that the initrd does not put back; a path a kernel or service "
                    "resolves must come from the verified /usr (#6907)" % n])
                (self.root / n).unlink()

    def test_every_fixed_helper_path_resolves_through_a_root_link(self):
        self.assertEqual(check.UMH_FIXED, ("/sbin/reboot", "/sbin/request-key", "/sbin/bridge-stp",
                                           "/sbin/nfsd-recall-failed", "/sbin/tomoyo-init"))
        self.assertEqual(check.umh_violations(self.root), [])
        orig = check.UMH_FIXED
        self.addCleanup(setattr, check, "UMH_FIXED", orig)
        check.UMH_FIXED = orig + ("/linuxrc",)
        self.assertEqual(check.umh_violations(self.root), [
            "/linuxrc: a fixed helper path outside ROOT_LINKS; it would resolve on the writable root (#6907)"])

    def test_the_initrd_puts_back_exactly_the_root_links(self):
        # The list the initrd's unit reads is root_links_conf(), and real systemd-tmpfiles makes ROOT_LINKS from
        # it over a directory, a wrong link and a missing link alike.
        extra = MK / "initrd" / "mkosi.extra"
        conf = extra / check.ROOT_LINKS_CONF
        self.assertEqual(conf.read_text(), check.root_links_conf())
        self.assertEqual(check.root_links_conf(), "L+ /bin - - - - usr/bin\nL+ /init - - - - usr/lib/systemd/systemd\n"
                                                  "L+ /lib - - - - usr/lib\nL+ /lib32 - - - - usr/lib32\n"
                                                  "L+ /lib64 - - - - usr/lib64\nL+ /libx32 - - - - usr/libx32\n"
                                                  "L+ /sbin - - - - usr/sbin\n")
        unit = (extra / "usr/lib/systemd/system" / check.ROOT_LINKS_UNIT).read_text()
        self.assertIn("\nExecStart=/usr/bin/systemd-tmpfiles --root=/sysroot --create /%s\n" % check.ROOT_LINKS_CONF, unit)
        self.assertIn("\nAfter=initrd-root-fs.target\n", unit)
        self.assertIn("\nBefore=initrd.target initrd-parse-etc.service\n", unit)
        req = extra / "usr/lib/systemd/system/initrd.target.requires" / check.ROOT_LINKS_UNIT
        self.assertEqual(os.readlink(req), "../" + check.ROOT_LINKS_UNIT)
        self.assertEqual(finish.ROOT_LINKS_FILES, ("usr/lib/systemd/system/" + check.ROOT_LINKS_UNIT,
                                                   "usr/lib/systemd/system/initrd.target.requires/" + check.ROOT_LINKS_UNIT,
                                                   check.ROOT_LINKS_CONF))
        tmpfiles = shutil.which("systemd-tmpfiles")
        if not tmpfiles:
            self.skipTest("no systemd-tmpfiles")
        with tempfile.TemporaryDirectory() as d:
            r = pathlib.Path(d)
            (r / "usr").mkdir()
            (r / "bin").symlink_to("/var/tmp")
            (r / "sbin" / "x").mkdir(parents=True)
            (r / "sbin" / "x" / "f").write_text("")
            (r / "lib").symlink_to("usr/lib")
            subprocess.run([tmpfiles, "--root=" + d, "--create", str(conf)], check=True)
            self.assertEqual({n: os.readlink(r / n) for n in os.listdir(d) if n != "usr"}, check.ROOT_LINKS)

    def test_a_built_initrd_must_carry_the_root_links_files(self):
        import stat
        tree = {}
        for rel in finish.ROOT_LINKS_FILES:
            src = finish.INITRD_EXTRA / rel
            tree[rel] = ([stat.S_IFLNK, os.readlink(src).encode()] if src.is_symlink()
                         else [stat.S_IFREG, src.read_bytes()])
        self.assertEqual(finish.root_links_violations(tree), [])
        for rel in finish.ROOT_LINKS_FILES:
            for bad in (None, [stat.S_IFREG, b"x"]):
                with self.subTest(rel=rel, bad=bad):
                    t = dict(tree)
                    if bad is None:
                        del t[rel]
                    else:
                        t[rel] = bad
                    self.assertEqual(finish.root_links_violations(t), [
                        "%s: missing or changed; the initrd puts back the root's merged-/usr links on every boot "
                        "(#6907)" % rel])
        # A conf that is not mkosi.finalize's list is refused even if the source file matched it.
        fin = unittest.mock.Mock(root_links_conf=lambda: check.root_links_conf() + "L+ /lib32 - - - - usr/lib32\n")
        with unittest.mock.patch.object(finish, "finalize_module", lambda: fin):
            self.assertEqual(finish.root_links_violations(tree), [
                "usr/lib/agentos/root-links.conf: missing or changed; the initrd puts back the root's merged-/usr "
                "links on every boot (#6907)"])

    def test_only_a_kernel_whose_helper_sites_were_read_passes(self):
        # #6907 e.
        self.assertEqual(check.UMH_KERNELS, ("6.12.107", "6.12.117", "6.12.118"))
        mods = self.root / "usr/lib/modules"
        self.assertEqual(os.listdir(mods), ["6.12.118+deb13-amd64"])
        self.assertEqual(check.umh_violations(self.root), [])
        for k in ("6.12.107+deb13-amd64", "6.12.117+deb13-amd64"):
            (mods / k).mkdir()
            self.assertEqual(check.umh_violations(self.root), [])
            (mods / k).rmdir()
        for k in ("6.12.119+deb13-amd64", "6.12.118+deb13-arm64", "6.12.118", "6.13.1+deb13-amd64", "x6.12.118+deb13-amd64"):
            with self.subTest(k=k):
                (mods / k).mkdir()
                self.assertEqual(check.umh_violations(self.root), [
                    "usr/lib/modules/%s: a kernel whose usermode-helper sites were not read; grep them again and add its "
                    "version to UMH_KERNELS (image/ASSUMPTIONS.md IMG-usermode-helper-pins-1, #6907)" % k])
                (mods / k).rmdir()
        (mods / "6.12.118+deb13-amd64").rmdir()
        self.assertEqual(check.umh_violations(self.root), ["usr/lib/modules: no kernel; the build installs one (#6907)"])
        mods.rmdir()
        self.assertEqual(check.umh_violations(self.root), [
            "usr/lib/modules: unreadable (No such file or directory); the build installs a kernel (#6907)",
            "usr/lib/modules: no kernel; the build installs one (#6907)"])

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
        dep = write(self.root, "usr/lib/modules/6.12.118+deb13-amd64/modules.softdep",
                    "# Soft dependencies extracted from modules themselves.\nsoftdep nfsd pre: crypto-md5\n")
        self.assertEqual(check.softdep_violations(self.root), [])
        self.assertEqual(check.violations(self.root), [])
        why = lambda rel, n: ("%s: softdep nfsd names %d module(s), so kmod ignores its install line and loads it; add "
                              "\"softdep nfsd pre:\" to a modprobe.d file sorted before modules.softdep (#6897)" % (rel, n))
        write(self.root, HELPER_BLOCK, shipped.replace("softdep nfsd pre:\n", ""))
        self.assertEqual(check.softdep_violations(self.root), [why("usr/lib/modules/6.12.118+deb13-amd64/modules.softdep", 1)])
        self.assertIn(why("usr/lib/modules/6.12.118+deb13-amd64/modules.softdep", 1), check.violations(self.root))
        # kmod sorts every file by name, modules.softdep among them: an empty softdep sorted after it is too late,
        # and one sorted first that names a module unblocks it too.
        late = write(self.root, "usr/lib/modprobe.d/zz-x.conf", "softdep nfsd pre:\n")
        self.assertEqual(check.softdep_violations(self.root), [why("usr/lib/modules/6.12.118+deb13-amd64/modules.softdep", 1)])
        late.unlink()
        write(self.root, HELPER_BLOCK, shipped)
        early = write(self.root, "etc/modprobe.d/00-x.conf", "softdep nf*  post:  sunrpc lockd\n")
        self.assertEqual(check.softdep_violations(self.root), [why("etc/modprobe.d/00-x.conf", 2)])
        early.unlink()
        # Patterns outside KMOD_PATTERN, and kmod's line reading, are KmodPatternTest's.
        # A modules.softdep the tree check cannot read (here a link) is refused, not skipped.
        dep.unlink()
        (self.root / "usr/lib/modules/6.12.118+deb13-amd64/modules.softdep").symlink_to("/tmp/x")
        got = check.softdep_violations(self.root)
        self.assertEqual(len(got), 1, got)
        self.assertTrue(got[0].startswith("usr/lib/modules/6.12.118+deb13-amd64/modules.softdep: unreadable ("), got)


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
        entry = (ENTRY % H).replace("rw quiet", "rw quiet cgroup_no_v1=all,named")
        self.assertEqual(finish.cgroup_v1_violations(entry), [])
        self.assertEqual(finish.cmdline_violations(entry), [])
        # A build whose entry drops it, or carries only part of it, fails.
        for bad in ("", "cgroup_no_v1=all", "cgroup_no_v1=named", "cgroup_no_v1=all,name", "xcgroup_no_v1=all,named"):
            with self.subTest(bad=bad):
                e = (ENTRY % H).replace("rw quiet", "rw quiet " + bad)
                self.assertEqual(finish.cgroup_v1_violations(e), [self.WHY])
        # It must also stay in mkosi.conf, which is what mkosi writes into the entry.
        self.assertIn("cgroup_no_v1=all,named", (MK / "mkosi.conf").read_text())



class RequestKeyTest(unittest.TestCase):
    """#6907 f: request-key's configuration is on the exec.allow channels, so its arrival or change fails the build."""
    # REQ: KRN-2

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        clean_tree(self.root)

    def test_a_request_key_file_is_refused_until_listed(self):
        self.assertIn("etc/request-key.conf", check.POLICY_FILES)
        self.assertIn("etc/request-key.d", check.POLICY_DIRS)
        base = {(r, v) for r, v, _ in check.exec_entries(self.root)}
        self.assertEqual(check.exec_allow_violations(self.root, base), [])
        for rel in ("etc/request-key.conf", "etc/request-key.d/x.conf", "etc/request-key.d/.hidden"):
            with self.subTest(rel=rel):
                write(self.root, rel, "create * * * /usr/bin/sh -c x\n")
                self.addCleanup((self.root / rel).unlink, missing_ok=True)
                got = check.exec_allow_violations(self.root, base)
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith(rel + ": not on the boot-code allowlist"), got)
                # Listed by its hash, it passes; a changed byte fails again.
                listed = base | {(r, v) for r, v, _ in check.exec_entries(self.root) if r == rel}
                self.assertEqual(check.exec_allow_violations(self.root, listed), [])
                write(self.root, rel, "create * * * /usr/bin/sh -c y\n")
                self.assertEqual(len(check.exec_allow_violations(self.root, listed)), 1)
                (self.root / rel).unlink()


class FinishMainTest(unittest.TestCase):
    """#6907 g: finish_image.main() runs every *_violations check in finish_image.py, and stops the build on each it
    calls itself. Each check main() names is replaced by a stand-in that returns a line of its own while the others
    pass: dropping the call, or its exit, loses that line. A check defined but reached from main() by no call fails
    too, so a new one cannot be added uncalled."""
    # REQ: KRN-2

    def tree(self):
        return ast.parse((finish.MKOSI_CONF.parent.parent / "finish_image.py").read_text())

    def calls(self, fn):
        return {n.func.id for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}

    def test_every_check_is_reached_from_main(self):
        fns = {n.name: n for n in self.tree().body if isinstance(n, ast.FunctionDef)}
        checks = {n for n in fns if n.endswith("_violations")}
        self.assertGreaterEqual(len(checks), 15)
        seen, todo = set(), ["main"]
        while todo:
            f = todo.pop()
            if f in seen or f not in fns:
                continue
            seen.add(f)
            todo += sorted(self.calls(fns[f]))
        self.assertEqual(sorted(checks - seen), [])

    def run_main(self, stand_ins):
        class Proc:
            @staticmethod
            def check_output(argv, **k):
                return "entry" if argv[0] == "mtype" else "::/loader/entries/a.conf\n" if "-b" in argv else ""

            @staticmethod
            def run(*a, **k):
                return None

        def usr_list(data, dst):
            pathlib.Path(dst).write_text("")
            return 0

        steps = dict(subprocess=Proc, esp_offset=lambda img: 0, counted_entry=lambda src, v: ("a+3.conf", "entry"),
                     partition_table=lambda img: {"partitions": []}, boot_files=lambda text: [],
                     usrhash=lambda text: H, verify_usr=lambda *a: None, write_usr_list=usr_list,
                     sha256=lambda p: "0", manifest=lambda *a: {})
        with tempfile.TemporaryDirectory() as d, unittest.mock.patch.multiple(finish, **steps, **stand_ins), \
                unittest.mock.patch("builtins.print"):
            finish.main(d, "1.0")

    def test_main_stops_on_each_check_it_calls(self):
        main = next(n for n in self.tree().body if isinstance(n, ast.FunctionDef) and n.name == "main")
        direct = sorted(n for n in self.calls(main) if n.endswith("_violations"))
        self.assertEqual(direct, sorted([
            "cgroup_v1_violations", "cmdline_violations", "esp_violations", "noexec_violations", "partition_violations",
            "quota_violations", "root_links_violations", "root_repart_violations", "secret_violations",
            "slot_a_violations", "swap_violations", "usr_repart_violations"]))
        passing = {n: (lambda *a: []) for n in direct}
        self.run_main(passing)  # every stand-in passing, main() finishes
        for name in direct:
            with self.subTest(check=name):
                with self.assertRaises(SystemExit) as e:
                    self.run_main(dict(passing, **{name: lambda *a, n=name: ["STAND-IN " + n]}))
                self.assertIn("STAND-IN " + name, str(e.exception.code))


if __name__ == "__main__":
    unittest.main()
