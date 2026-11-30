"""IMG-core-bpf-refuse (#6826): the core image refuses bpf() after boot. kernel.unprivileged_bpf_disabled=1
refuses every process without CAP_BPF or CAP_SYS_ADMIN and cannot be set back until the next boot; the core,
which keeps CAP_SYS_ADMIN, is refused bpf() by agentosd.service's seccomp filter, inherited by every child.
mkosi.finalize's bpf_violations checks both as systemd applies them: the sysctl after every sysctl.d file,
the filter across the unit and every drop-in."""

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_image import MK, check, ini, nodump, write  # noqa: E402

UNIT = "usr/lib/systemd/system/agentosd.service"
SYSCTL_WHY = ("must be 1, so no unprivileged process loads an eBPF program and root cannot allow one again "
              "(#6826)")
UNIT_WHY = "the core keeps CAP_SYS_ADMIN, so its filter must deny bpf() to it and every child (#6826)"


class BpfTest(unittest.TestCase):
    # REQ: KRN-2

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        nodump(self.root)

    def sysctl_refusal(self, v):
        return "99-agentos-bpf.conf: kernel.unprivileged_bpf_disabled is %s; %s" % (v, SYSCTL_WHY)

    def unit_refusal(self, why):
        return "agentosd.service: %s; %s" % (why, UNIT_WHY)

    def test_the_image_ships_both_and_the_tree_check_runs_it(self):
        self.assertEqual(check.BPF_SYSCTL, "usr/lib/sysctl.d/99-agentos-bpf.conf")
        self.assertEqual(check.BPF_UNIT, "agentosd.service")
        lines = (MK / "mkosi.extra" / check.BPF_SYSCTL).read_text().splitlines()
        self.assertEqual([x for x in lines if not x.startswith("#")], ["kernel.unprivileged_bpf_disabled=1"])
        unit = ini(MK / "mkosi.extra" / UNIT)["Service"]
        self.assertEqual(unit["SystemCallFilter"], "~bpf")
        self.assertEqual(unit["SystemCallErrorNumber"], "EPERM")
        self.assertEqual(check.bpf_violations(self.root), [])
        (self.root / check.BPF_SYSCTL).unlink()
        self.assertEqual(check.bpf_violations(self.root), [self.sysctl_refusal(None)])
        self.assertIn(self.sysctl_refusal(None), check.violations(self.root))

    def test_a_sysctl_that_leaves_it_unset_or_other_than_1_is_refused(self):
        for rel, text, v in (("usr/lib/sysctl.d/99-zz.conf", "kernel.unprivileged_bpf_disabled = 2\n", "2"),
                             ("etc/sysctl.d/99-agentos-bpf.conf", "kernel.unprivileged_bpf_disabled=0\n", "0"),
                             ("etc/sysctl.d/99-agentos-bpf.conf", "# kernel.unprivileged_bpf_disabled=1\n", None),
                             ("usr/lib/sysctl.d/99-zz.conf", "kernel/unprivileged_bpf_disabled=2\n", "2"),
                             ("usr/lib/sysctl.d/99-zz.conf", "-kernel.unprivileged_bpf_disabled\n", None)):
            with self.subTest(rel=rel, text=text):
                f = write(self.root, rel, text)
                got = check.bpf_violations(self.root)
                f.unlink()
                self.assertEqual(got, [self.sysctl_refusal(v)])
        # An earlier file is overridden by the image's, as systemd-sysctl applies it.
        write(self.root, "usr/lib/sysctl.d/10-early.conf", "kernel.unprivileged_bpf_disabled=0\n")
        self.assertEqual(check.bpf_violations(self.root), [])

    def test_a_unit_or_drop_in_that_lets_the_core_call_bpf_is_refused(self):
        shipped = (self.root / UNIT).read_text()
        no_filter = shipped.replace("SystemCallFilter=~bpf\n", "")
        self.assertNotEqual(no_filter, shipped)
        for rel, text, why in (
                (UNIT, no_filter, "no SystemCallFilter=~... bpf"),
                (UNIT, shipped.replace("~bpf\n", "~bpff\n"), "no SystemCallFilter=~... bpf"),
                (UNIT, shipped.replace("~bpf\n", "bpf\n"), "allow-list SystemCallFilter=bpf"),
                ("etc/systemd/system/agentosd.service.d/zz.conf", "[Service]\nSystemCallFilter=\n",
                 "no SystemCallFilter=~... bpf"),
                ("etc/systemd/system/agentosd.service.d/zz.conf", "[Service]\nSystemCallFilter=bpf\n",
                 "allow-list SystemCallFilter=bpf"),
                ("usr/lib/systemd/system/service.d/zz.conf", "[Service]\nSystemCallFilter=@system-service\n",
                 "allow-list SystemCallFilter=@system-service"),
                ("etc/systemd/system/agentosd.service.d/zz.conf",
                 "[Service]\nSystemCallFilter=\nSystemCallFilter=~@mount\n", "no SystemCallFilter=~... bpf")):
            with self.subTest(rel=rel, text=text[-60:]):
                old = (self.root / rel).read_text() if (self.root / rel).exists() else None
                write(self.root, rel, text)
                got = check.bpf_violations(self.root)
                if old is None:
                    (self.root / rel).unlink()
                else:
                    write(self.root, rel, old)
                self.assertEqual(got, [self.unit_refusal(why)])
        self.assertEqual(check.bpf_violations(self.root), [])
        (self.root / UNIT).unlink()
        self.assertIn(self.unit_refusal("missing"), check.bpf_violations(self.root))

    def test_a_drop_in_that_keeps_bpf_denied_passes(self):
        # A later deny list adds to the core's; a reset followed by a deny list naming bpf (with an errno) holds it.
        for text in ("[Service]\nSystemCallFilter=~@mount\n",
                     "[Service]\nSystemCallFilter=\nSystemCallFilter=~@swap bpf:EACCES\n"):
            with self.subTest(text=text):
                f = write(self.root, "etc/systemd/system/agentosd.service.d/zz.conf", text)
                got = check.bpf_violations(self.root)
                f.unlink()
                self.assertEqual(got, [])


if __name__ == "__main__":
    unittest.main()
