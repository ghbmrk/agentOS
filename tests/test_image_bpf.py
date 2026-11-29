"""IMG-core-bpf-refuse (#6826), IMG-bpf-deny-by-class (#6836): the core image refuses bpf() after boot.
kernel.unprivileged_bpf_disabled=1 refuses every process without CAP_BPF or CAP_SYS_ADMIN and cannot be set
back until the next boot; every service, which may keep either, is refused bpf() by seccomp through one
type-wide drop-in. mkosi.finalize's bpf_violations checks both as systemd applies them: the sysctl after every
sysctl.d file, and each service's filter across its file and every drop-in, with no command outside it."""

import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_image import MK, check, write, nodump  # noqa: E402

UNITS = "usr/lib/systemd/system/"
# The units image/build.sh installs from their commands' directories.
SHIPPED = {"agentos-localui.service": MK.parent.parent / "broker/cmd/agentos-localui/agentos-localui.service"}
SYSCTL_WHY = ("must be 1, so no unprivileged process loads an eBPF program and root cannot allow one again "
              "(#6826)")


class BpfTest(unittest.TestCase):
    # REQ: KRN-2

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        nodump(self.root)
        self.base = check.bpf_violations(self.root)

    def sysctl_refusal(self, v):
        return "99-agentos-bpf.conf: kernel.unprivileged_bpf_disabled is %s; %s" % (v, SYSCTL_WHY)

    def unit_refusal(self, name, why, typ="service"):
        return ("%s: %s; every %s denies bpf() (%s ships SystemCallFilter=~bpf:EPERM for every service), or is "
                "listed in BPF_ALLOWED with why (#6836)" % (name, why, typ, check.BPF_DROPIN))

    def outside(self, name, line):
        return ("%s: %s runs outside the unit's seccomp filter, so it may call bpf(); drop the \"+\" or "
                "PermissionsStartOnly=, or list it in BPF_ALLOWED with why (#6836)" % (name, line))

    def got(self, *files):
        """bpf_violations with FILES ((path, text) pairs) written, beyond the clean tree's; then removed."""
        made = [write(self.root, rel, text) for rel, text in files]
        try:
            return [v for v in check.bpf_violations(self.root) if v not in self.base]
        finally:
            for f in made:
                f.unlink()

    def test_the_image_ships_the_sysctl_and_the_drop_in_and_the_tree_check_runs_it(self):
        self.assertEqual(check.BPF_SYSCTL, "usr/lib/sysctl.d/99-agentos-bpf.conf")
        self.assertEqual(check.BPF_DROPIN, "usr/lib/systemd/system/service.d/99-agentos-bpf.conf")
        lines = (MK / "mkosi.extra" / check.BPF_SYSCTL).read_text().splitlines()
        self.assertEqual([x for x in lines if not x.startswith("#")], ["kernel.unprivileged_bpf_disabled=1"])
        dropin = (MK / "mkosi.extra" / check.BPF_DROPIN).read_bytes()
        self.assertEqual(tuple(check.config_lines(dropin)), check.BPF_LINES)
        self.assertEqual(check.BPF_LINES, (("Service", "SystemCallFilter", "~bpf:EPERM"),))
        # The core holds no filter of its own: the drop-in is the one place bpf() is denied.
        core = (self.root / UNITS / "agentosd.service").read_text()
        self.assertNotIn("SystemCallFilter", core)
        self.assertEqual(self.base, [])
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
                self.assertEqual(self.got((rel, text)), [self.sysctl_refusal(v)])
        # An earlier file is overridden by the image's, as systemd-sysctl applies it.
        self.assertEqual(self.got(("usr/lib/sysctl.d/10-early.conf", "kernel.unprivileged_bpf_disabled=0\n")), [])

    def test_without_the_drop_in_every_service_without_a_filter_of_its_own_is_refused(self):
        names = check.bpf_unit_names(self.root, check.unit_dirs(str(self.root))[0])
        self.assertIn("agentosd.service", names)
        (self.root / check.BPF_DROPIN).unlink()
        got = check.bpf_violations(self.root)
        for name in ("agentosd.service", "agentos-kernel-reboot.service", "systemd-journal-flush.service"):
            self.assertIn(self.unit_refusal(name, "no SystemCallFilter="), got)
        # The vault process's own allow list (@system-service) lacks bpf, so it is denied without the drop-in.
        self.assertIn("agentos-egress.service", names)
        self.assertFalse([v for v in got if v.startswith("agentos-egress.service:")])
        self.assertIn(self.unit_refusal("agentosd.service", "no SystemCallFilter="), check.violations(self.root))

    def test_a_drop_in_or_file_that_lets_a_service_call_bpf_is_refused(self):
        unit = UNITS + "x-y.service"
        plain = "[Service]\nExecStart=/usr/bin/true\n"
        for files, why in (
                # A later drop-in resets the filter, or turns it into an allow list holding bpf.
                (((UNITS + "x-y.service.d/zz.conf", "[Service]\nSystemCallFilter=\n"),), "no SystemCallFilter="),
                (((UNITS + "x-y.service.d/zz.conf", "[Service]\nSystemCallFilter=\nSystemCallFilter=bpf\n"),),
                 "SystemCallFilter= lets bpf() through"),
                (((UNITS + "x-.service.d/zz.conf", "[Service]\nSystemCallFilter=\nSystemCallFilter=~@mount\n"),),
                 "SystemCallFilter= lets bpf() through"),
                # On the deny list, a later plain bpf takes it off again.
                (((UNITS + "x-y.service.d/zz.conf", "[Service]\nSystemCallFilter=@privileged\n"),),
                 "SystemCallFilter= lets bpf() through"),
                # What the check does not read is refused, never passed.
                (((UNITS + "x-y.service.d/zz.conf", "[Service]\nSystemCallFilter=@new-group\n"),),
                 "SystemCallFilter=@new-group names @new-group, not one of systemd 257's groups"),
                (((UNITS + "x-y.service.d/zz.conf", "[Service]\nSystemCallFilter=~bpf:EINVAL\n"),),
                 "SystemCallFilter=~bpf:EINVAL gives bpf an errno this check does not read"),
                (((UNITS + "x-y.service.d/zz.conf", "[Service]\nSystemCallFilter=b\\pf\n"),),
                 "SystemCallFilter=b\\pf holds a byte this check does not read")):
            with self.subTest(files=files):
                got = self.got((unit, plain), *files)
                self.assertIn(self.unit_refusal("x-y.service", why), got)
                self.assertEqual([v for v in got if not v.startswith("x-x.service:")],
                                 [self.unit_refusal("x-y.service", why)])
        # A higher directory's file of the same name hides the image's drop-in, from every service.
        got = self.got((unit, plain), ("etc/systemd/system/service.d/99-agentos-bpf.conf", "[Service]\n"))
        self.assertIn(self.unit_refusal("x-y.service", "no SystemCallFilter="), got)
        self.assertIn(self.unit_refusal("agentosd.service", "no SystemCallFilter="), got)
        # A drop-in that names a unit no file holds (a transient one) is held the same way.
        self.assertEqual(self.got((UNITS + "t.service.d/zz.conf", "[Service]\nSystemCallFilter=\n")),
                         [self.unit_refusal("t.service", "no SystemCallFilter=")])

    def test_a_prefix_or_type_wide_drop_in_is_held_with_no_unit_it_reaches(self):
        # A "-" prefix directory that only units the tree does not ship read (systemd-run's run-u*.service)
        # is read through a stand-in, as is the type-wide one alone (#6896 Security 2).
        reset = "[Service]\nSystemCallFilter=\n"
        self.assertEqual(self.got((UNITS + "run-.service.d/zz-reset.conf", reset)),
                         [self.unit_refusal("run-x.service", "no SystemCallFilter=")])
        self.assertEqual(self.got((UNITS + "run-u-.service.d/zz-reset.conf", reset)),
                         [self.unit_refusal("run-u-x.service", "no SystemCallFilter=")])
        self.assertIn(self.unit_refusal("x.service", "no SystemCallFilter="),
                      self.got(("etc/systemd/system/service.d/zz-reset.conf", reset)))
        self.assertEqual(self.got((UNITS + "run-.service.d/zz.conf", "[Service]\nSystemCallFilter=~@mount\n")),
                         [])

    def test_an_instance_drop_in_is_held_for_that_instance(self):
        self.assertEqual(self.got((UNITS + "a@.service", "[Service]\nExecStart=/usr/bin/true %i\n"),
                                  (UNITS + "a@b-c.service.d/zz.conf", "[Service]\nSystemCallFilter=\n")),
                         [self.unit_refusal("a@b-c.service", "no SystemCallFilter=")])
        self.assertEqual(self.got((UNITS + "a@.service", "[Service]\nExecStart=/usr/bin/true %i\n"),
                                  (UNITS + "a@b-c.service.d/zz.conf", "[Service]\nSystemCallFilter=~@mount\n")), [])

    def test_filters_that_keep_bpf_denied_pass(self):
        # A package's allow list naming bpf (networkd's), an allow list without it, a deny list, a later deny
        # list after a reset that names bpf with an errno, and a group holding bpf all end with it denied.
        for text in ("[Service]\nSystemCallFilter=@system-service bpf\nSystemCallErrorNumber=EPERM\n",
                     "[Service]\nSystemCallFilter=@system-service\n",
                     "[Service]\nSystemCallFilter=~@mount @privileged\n",
                     "[Service]\nSystemCallFilter=bpf:EPERM\n"):
            with self.subTest(text=text):
                self.assertEqual(self.got((UNITS + "x-y.service", text)), [])
        for text in ("[Service]\nSystemCallFilter=\nSystemCallFilter=~@swap bpf:EACCES\n",
                     "[Service]\nSystemCallFilter=\nSystemCallFilter=@system-service\n",
                     "[Service]\nSystemCallFilter=\nSystemCallFilter=~@known\n"):
            with self.subTest(text=text):
                self.assertEqual(self.got((UNITS + "x-y.service", "[Service]\n"),
                                          ("etc/systemd/system/x-y.service.d/zz.conf", text)), [])

    def test_the_filter_reads_as_systemd_builds_it(self):
        class F:
            def __init__(self, text):
                self.name, self.text = "f", text.encode()

            def content(self):
                return self.text
        for text, denied in (("", False), ("SystemCallFilter=~bpf", True), ("SystemCallFilter=~bpf\nSystemCallFilter=bpf", False),
                             ("SystemCallFilter=@default", True), ("SystemCallFilter=@default bpf", False),
                             ("SystemCallFilter=@default bpf\nSystemCallFilter=~bpf", True),
                             ("SystemCallFilter=@default bpf\nSystemCallFilter=~bpf:EPERM", True),
                             ("SystemCallFilter=@known", False), ("SystemCallFilter=@known\nSystemCallFilter=~@privileged", True),
                             ("SystemCallFilter=~bpf:EPERM\nSystemCallFilter=bpf:EPERM", True),
                             ("SystemCallFilter=~\nSystemCallFilter=bpf", False),
                             ("SystemCallFilter=~bpf\nSystemCallFilter=", False),
                             ("SystemCallFilter=~ \t bpf", True)):
            with self.subTest(text=text):
                self.assertEqual(check.bpf_filter_why([F("[Service]\n" + text + "\n")]) is None, denied)

    def test_a_command_outside_the_filter_is_refused_unless_listed(self):
        unit = UNITS + "x-y.service"
        for text, line in (("[Service]\nExecStartPre=+/usr/bin/true\nExecStart=/usr/bin/true\n",
                            "ExecStartPre=+/usr/bin/true"),
                           ("[Service]\nExecStopPost=-+/usr/bin/true a\n", "ExecStopPost=-+/usr/bin/true a"),
                           ("[Service]\nExecStart=/usr/bin/true ; +/usr/bin/true\n",
                            "ExecStart=/usr/bin/true ; +/usr/bin/true"),
                           ("[Service]\nPermissionsStartOnly=yes\nExecStartPre=/usr/bin/true\nExecStart=/usr/bin/true\n",
                            "ExecStartPre=/usr/bin/true")):
            with self.subTest(text=text):
                self.assertEqual(self.got((unit, text)), [self.outside("x-y.service", line)])
                with mock.patch.dict(check.BPF_ALLOWED, {"x-y.service " + line: "a test's reason"}):
                    self.assertEqual(self.got((unit, text)), [])
        # An argument that starts with "+" is not a command; nor is ExecStart= under PermissionsStartOnly=.
        self.assertEqual(self.got((unit, "[Service]\nExecStart=/usr/bin/date +%s\n")), [])
        self.assertEqual(self.got((unit, "[Service]\nPermissionsStartOnly=no\nExecStartPre=/usr/bin/true\n")), [])
        self.assertEqual(self.got((unit, "[Service]\nPermissionsStartOnly=yes\nExecStart=/usr/bin/true\n")), [])

    def test_every_listed_command_is_one_the_image_ships(self):
        # A stale entry would let a later line of the same text pass unreviewed, so each is in the tree.
        for key, why in check.BPF_ALLOWED.items():
            with self.subTest(key=key):
                name, _, line = key.partition(" ")
                k, _, v = line.partition("=")
                unit = SHIPPED.get(name, MK / "mkosi.extra" / UNITS / name)
                self.assertTrue(unit.exists(), name)
                self.assertIn(("Service", k, v), tuple(check.config_lines(unit.read_bytes())))
                self.assertTrue(why)

    def test_a_listed_unit_passes_without_a_filter(self):
        files = ((UNITS + "x-y.service", "[Service]\nExecStart=/usr/bin/true\n"),
                 (UNITS + "x-y.service.d/zz.conf", "[Service]\nSystemCallFilter=\n"))
        self.assertEqual(self.got(*files), [self.unit_refusal("x-y.service", "no SystemCallFilter=")])
        with mock.patch.dict(check.BPF_ALLOWED, {"x-y.service": "a test's reason"}):
            self.assertEqual(self.got(*files), [])

    def test_a_masked_service_is_not_held(self):
        link = self.root / "etc/systemd/system/x-y.service"
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to("/dev/null")
        self.assertEqual(self.got((UNITS + "x-y.service.d/zz.conf", "[Service]\nSystemCallFilter=\n")), [])

    def test_a_socket_with_a_command_denies_bpf_itself(self):
        sock = UNITS + "x-y.socket"
        self.assertEqual(self.got((sock, "[Socket]\nListenStream=/run/x\n")), [])
        self.assertEqual(self.got((sock, "[Socket]\nListenStream=/run/x\nExecStartPre=/usr/bin/true\n")),
                         [self.unit_refusal("x-y.socket", "no SystemCallFilter=", "socket")])
        self.assertEqual(self.got((sock, "[Socket]\nListenStream=/run/x\nExecStartPre=/usr/bin/true\n"
                                         "SystemCallFilter=~bpf\n")), [])
        # A socket's "+" command skips its sandbox too (#6896 Security 3).
        self.assertEqual(self.got((sock, "[Socket]\nListenStream=/run/x\nSystemCallFilter=~bpf:EPERM\n"
                                         "ExecStartPre=+/usr/bin/true\n")),
                         [self.outside("x-y.socket", "ExecStartPre=+/usr/bin/true")])

    def test_the_journal_flush_unit_takes_the_bpf_drop_in_and_no_other(self):
        self.assertEqual(check.journal_flush_violations(self.root), [])
        f = write(self.root, UNITS + "service.d/98-x.conf", "[Service]\nSystemCallFilter=~bpf:EPERM\nNice=1\n")
        self.assertIn("%s: a drop-in for systemd-journal-flush.service; the tree check does not model a change to "
                      "it (remove it)" % f.relative_to(self.root), check.journal_flush_violations(self.root))


if __name__ == "__main__":
    unittest.main()
