"""IMG-core-bpf-refuse (#6826), IMG-bpf-deny-by-class (#6836): the core image refuses bpf() after boot.
kernel.unprivileged_bpf_disabled=1 refuses every process without CAP_BPF or CAP_SYS_ADMIN and cannot be set
back until the next boot; every service, which may keep either, is refused bpf() by seccomp through one
type-wide drop-in. mkosi.finalize's bpf_violations checks both as systemd applies them: the sysctl after every
sysctl.d file, and each service's filter across its file and every drop-in, with no command outside it."""

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_image import MK, check, write, nodump  # noqa: E402

UNITS = "usr/lib/systemd/system/"
# The units image/build.sh installs from their commands' directories.
SHIPPED = {"agentos-localui.service": MK.parent.parent / "broker/cmd/agentos-localui/agentos-localui.service"}
# The "+" lines #6836 allowed (BPF_ALLOWED), each now its unit's root oneshot's (#6899).
ROOT_STEPS = (
    ("agentos-egress.service", "ExecStartPre=+/usr/lib/agentos/drive-id check"),
    ("agentos-egress.service", "ExecStartPre=+/usr/lib/agentos/egress-setup"),
    ("agentos-link.service", "ExecStartPre=+/usr/sbin/nft 'flush set inet agentos_inbound link; add element inet "
     "agentos_inbound link { \"agentos-link\" }'"),
    ("agentos-link.service", "ExecStopPost=+/usr/sbin/nft flush set inet agentos_inbound link"),
    ("agentos-keeper-link-capture.service", "ExecStartPre=+/usr/sbin/nft 'flush set inet agentos_inbound link; add "
     "element inet agentos_inbound link { \"agentos-link\" }'"),
    ("agentos-keeper-link-capture.service", "ExecStopPost=+/usr/bin/sh -c '[ -e /var/lib/agentos-store/store ] || "
     "exec /usr/sbin/nft flush set inet agentos_inbound link'"),
    ("agentos-localui.service", "ExecStartPre=+/usr/lib/agentos/agentos-port1 -port1-file /run/agentos-port1/port1"),
    ("agentos-localui.service", "ExecStopPost=+/usr/sbin/nft flush set inet agentos_inbound page"),
)
SYSCTL_WHY = ("must be 1, so no unprivileged process loads an eBPF program and root cannot allow one again "
              "(#6826)")


class Text:
    """A unit file's text, as bpf_unprivileged_why reads one."""

    def __init__(self, text):
        self.name, self.text = "f", text.encode()

    def content(self):
        return self.text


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

    def unit_refusal(self, name, why):
        return "%s: %s (#6836)" % (name, why)

    def none(self):
        return "no SystemCallFilter=; %s must reach it" % check.BPF_DROPIN

    def after(self, rel):
        return ("%s assigns SystemCallFilter= after the image's bpf drop-in, or hides it; its "
                "SystemCallFilter=~bpf:EPERM must be the unit's last assignment, so it only narrows the unit's own "
                "filter (move the line into a drop-in that sorts before 99-agentos-bpf.conf, or into the unit's "
                "file)" % rel)

    def outside(self, name, line):
        return ("%s: %s runs outside the unit's seccomp filter, so it may call bpf(); drop the \"+\" or "
                "PermissionsStartOnly=, and run a root step as a root unit of its own (#6899)" % (name, line))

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

    def test_without_the_drop_in_every_service_is_refused(self):
        names = check.bpf_unit_names(self.root, check.unit_dirs(str(self.root))[0])
        services = [n for n in names if n.endswith(".service")]
        self.assertIn("agentosd.service", names)
        self.assertIn("agentos-egress.service", names)
        (self.root / check.BPF_DROPIN).unlink()
        got = check.bpf_violations(self.root)
        self.assertIn(self.unit_refusal("agentosd.service", self.none()), got)
        # A unit with a filter of its own is refused too: only the drop-in, read last, is held as narrowing it.
        self.assertIn(self.unit_refusal("agentos-egress.service", self.after(UNITS + "agentos-egress.service")), got)
        self.assertEqual(sorted(v.split(":", 1)[0] for v in got), services)
        self.assertIn(self.unit_refusal("agentosd.service", self.none()), check.violations(self.root))

    def test_a_filter_assignment_after_the_drop_in_is_refused(self):
        unit = UNITS + "x-y.service"
        plain = "[Service]\nExecStart=/usr/bin/true\n"
        for rel, text in (
                # A reset, an allow list holding bpf, or a deny list after a reset.
                (UNITS + "x-y.service.d/zz.conf", "[Service]\nSystemCallFilter=\n"),
                (UNITS + "x-y.service.d/zz.conf", "[Service]\nSystemCallFilter=\nSystemCallFilter=bpf\n"),
                (UNITS + "x-.service.d/zz.conf", "[Service]\nSystemCallFilter=\nSystemCallFilter=~@mount\n"),
                # L3 on #6896: an allow list read after the drop-in, which made the filter a deny list, so
                # the allow list is lost, though bpf stays denied.
                ("etc/systemd/system/x-y.service.d/zz.conf", "[Service]\nSystemCallFilter=@system-service\n"),
                (UNITS + "x-y.service.d/zz.conf", "[Service]\nSystemCallFilter=~@mount\n")):
            with self.subTest(rel=rel, text=text):
                got = self.got((unit, plain), (rel, text))
                self.assertIn(self.unit_refusal("x-y.service", self.after(rel)), got)
                # A prefix directory is also read as a unit no file holds would see it (x-bpf0.service).
                self.assertEqual(got, [self.unit_refusal(n, self.after(rel)) for n in
                                       (["x-bpf0.service"] if "/x-.service.d/" in rel else []) + ["x-y.service"]])
        # The same lines before the drop-in are the unit's own filter, which it narrows.
        for text in ("[Service]\nSystemCallFilter=@system-service bpf\nSystemCallErrorNumber=EPERM\n",
                     "[Service]\nSystemCallFilter=\n", "[Service]\nSystemCallFilter=~@mount\n"):
            with self.subTest(text=text):
                self.assertEqual(self.got((unit, plain), (UNITS + "x-y.service.d/10-own.conf", text)), [])
                self.assertEqual(self.got((unit, plain + text.split("\n", 1)[1])), [])
        # A higher directory's file of the same name hides the image's drop-in, from every service.
        hide = "etc/systemd/system/service.d/99-agentos-bpf.conf"
        got = self.got((unit, plain), (hide, "[Service]\nSystemCallFilter=~bpf:EPERM @mount\n"))
        self.assertIn(self.unit_refusal("x-y.service", self.after(hide)), got)
        self.assertIn(self.unit_refusal("agentosd.service", self.after(hide)), got)
        self.assertIn(self.unit_refusal("x-y.service", self.none()), self.got((unit, plain), (hide, "[Service]\n")))
        # A drop-in that names a unit no file holds (a transient one) is held the same way.
        self.assertEqual(self.got((UNITS + "t.service.d/zz.conf", "[Service]\nSystemCallFilter=\n")),
                         [self.unit_refusal("t.service", self.after(UNITS + "t.service.d/zz.conf"))])

    def test_every_drop_in_directory_is_read_even_one_no_shipped_unit_reaches(self):
        # Security 2 on #6896: run-.service.d reaches every systemd-run unit, none of which the tree ships.
        for rel, name in ((UNITS + "run-.service.d/zz-reset.conf", "run-bpf0.service"),
                          ("etc/systemd/system/service.d/zz-reset.conf", "bpf0.service"),
                          (UNITS + "a-b-.service.d/zz-reset.conf", "a-b-bpf0.service")):
            with self.subTest(rel=rel):
                got = self.got((rel, "[Service]\nSystemCallFilter=\n"))
                self.assertIn(self.unit_refusal(name, self.after(rel)), got)
        self.assertEqual(self.got((UNITS + "run-.service.d/10-own.conf", "[Service]\nNice=1\n")), [])

    def test_an_alias_is_read_with_the_unit_it_names(self):
        # Debian ships udev.service -> systemd-udevd.service; etc holds dbus-org.* links with absolute targets.
        write(self.root, UNITS + "x-y.service", "[Service]\nExecStart=/usr/bin/true\n")
        for rel, target in ((UNITS + "x-z.service", "x-y.service"),
                            ("etc/systemd/system/x-w.service", "/" + UNITS + "x-y.service")):
            link = self.root / rel
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target)
        self.assertEqual(check.bpf_aliases(self.root, check.unit_dirs(str(self.root))[0]),
                         {"x-z.service": "x-y.service", "x-w.service": "x-y.service"})
        self.assertEqual(self.got(), [])
        # A drop-in under the alias's name applies to the unit, so it is held there.
        rel = UNITS + "x-z.service.d/zz.conf"
        self.assertEqual(self.got((rel, "[Service]\nSystemCallFilter=\n")),
                         [self.unit_refusal("x-y.service", self.after(rel))])
        # L3 on #6896 (fix-list 2): a link out of the search path is a linked unit, loaded under its own name,
        # so it is read under that name and refused, and so is an alias chain that ends at one.
        write(self.root, "opt/x/bar.service", "[Service]\nExecStart=/usr/bin/true\n")
        for rel, target in (("etc/systemd/system/foo.service", "/opt/x/bar.service"),
                            (UNITS + "foo-alias.service", "/etc/systemd/system/foo.service")):
            link = self.root / rel
            link.symlink_to(target)
        dirs = check.unit_dirs(str(self.root))[0]
        self.assertNotIn("foo.service", check.bpf_aliases(self.root, dirs))
        self.assertNotIn("foo-alias.service", check.bpf_aliases(self.root, dirs))
        got = self.got((UNITS + "foo.service.d/zz.conf", "[Service]\nSystemCallFilter=\n"))
        self.assertEqual(sorted(v.split(":", 1)[0] for v in got), ["foo-alias.service", "foo.service"])
        self.assertTrue(all("unreadable" in v for v in got))
        # Security on #6896: an outside link with a "+" drop-in, and a dangling link, are read under their own
        # names too (and refused as links the check cannot read).
        (self.root / UNITS / "zzlink.service").symlink_to("/opt/x/bar.service")
        (self.root / UNITS / "zzdangle.service").symlink_to("zz-missing.service")
        self.assertEqual(check.bpf_aliases(self.root, dirs), {"x-z.service": "x-y.service", "x-w.service": "x-y.service"})
        for name in ("zzlink.service", "zzdangle.service"):
            for text in ("[Service]\nSystemCallFilter=\n", "[Service]\nExecStartPre=+/usr/bin/true\n"):
                with self.subTest(name=name, text=text):
                    got = self.got((UNITS + name + ".d/zz.conf", text))
                    self.assertTrue([v for v in got if v.startswith(name + ": ")], got)

    def test_an_instance_drop_in_is_held_for_that_instance(self):
        self.assertEqual(self.got((UNITS + "a@.service", "[Service]\nExecStart=/usr/bin/true %i\n"),
                                  (UNITS + "a@b-c.service.d/zz.conf", "[Service]\nSystemCallFilter=\n")),
                         [self.unit_refusal("a@b-c.service", self.after(UNITS + "a@b-c.service.d/zz.conf"))])
        self.assertEqual(self.got((UNITS + "a@.service", "[Service]\nExecStart=/usr/bin/true %i\n"),
                                  (UNITS + "a@b-c.service.d/10.conf", "[Service]\nSystemCallFilter=~@mount\n")), [])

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

    def test_a_command_outside_the_filter_is_refused(self):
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
        # An argument that starts with "+" is not a command; nor is ExecStart= under PermissionsStartOnly=.
        self.assertEqual(self.got((unit, "[Service]\nExecStart=/usr/bin/date +%s\n")), [])
        self.assertEqual(self.got((unit, "[Service]\nPermissionsStartOnly=no\nExecStartPre=/usr/bin/true\n")), [])
        self.assertEqual(self.got((unit, "[Service]\nPermissionsStartOnly=yes\nExecStart=/usr/bin/true\n")), [])

    def test_nothing_is_exempt(self):
        # IMG-bpf-allowed-empty (#6899): the allow list is gone, so each root step #6836 listed, put back as a
        # "+" line of its unit, is refused like any other, and so is a unit whose filter a later file resets.
        self.assertFalse(hasattr(check, "BPF_ALLOWED"))
        for name, line in ROOT_STEPS:
            with self.subTest(line=line):
                text = "[Service]\nExecStart=/usr/bin/true\n" + line + "\n"
                self.assertEqual(self.got((UNITS + name, text)), [self.outside(name, line)])
        files = ((UNITS + "x-y.service", "[Service]\nExecStart=/usr/bin/true\n"),
                 (UNITS + "x-y.service.d/zz.conf", "[Service]\nSystemCallFilter=\n"))
        self.assertEqual(self.got(*files), [self.unit_refusal("x-y.service", self.after(UNITS + "x-y.service.d/zz.conf"))])

    def test_no_unit_the_image_ships_runs_a_command_outside_its_filter(self):
        # Every service and socket file of the image, as written: no "+" command and no PermissionsStartOnly=,
        # so the type-wide drop-in reaches every command (#6899).
        units = [u for u in sorted((MK / "mkosi.extra" / UNITS).iterdir()) + sorted(SHIPPED.values())
                 if u.suffix in (".service", ".socket") and u.is_file()]
        self.assertGreater(len(units), 20)
        for unit in units:
            with self.subTest(unit=unit.name):
                section = "Socket" if unit.suffix == ".socket" else "Service"
                self.assertEqual(check.bpf_unprivileged_why([Text(unit.read_text())], section), [])
        self.assertEqual(check.bpf_unprivileged_why([Text("[Service]\n" + ROOT_STEPS[0][1] + "\n")]),
                         [ROOT_STEPS[0][1]])

    def test_each_root_step_runs_in_a_root_unit_bound_to_the_unit_it_serves(self):
        # #6899: what each "+" line did, its unit's root oneshot now does, under the drop-in like any service:
        # ExecStart= before each start of the unit it serves, ExecStopPost= at every stop of it.
        steps = {}
        for name, line in ROOT_STEPS:
            k, _, v = line.partition("=")
            steps.setdefault(name, []).append(("ExecStart" if k == "ExecStartPre" else k, v[1:]))
        for name, want in steps.items():
            with self.subTest(unit=name):
                served = SHIPPED.get(name, MK / "mkosi.extra" / UNITS / name)
                root = MK / "mkosi.extra" / UNITS / name.replace(".service", "-root.service")
                lines = tuple(check.config_lines(root.read_bytes()))
                self.assertEqual([(k, v) for s, k, v in lines if s == "Service" and k.startswith("Exec")
                                  and k != "ExecPaths"], want)
                for k, v in (("Type", "oneshot"), ("RemainAfterExit", "yes"), ("BindsTo", name), ("Before", name),
                             ("Restart", "on-failure")):
                    self.assertEqual([vv for _, kk, vv in lines if kk == k], [v], k)
                self.assertEqual([kk for _, kk, _ in lines if kk in ("User", "DynamicUser")], [])
                own = tuple(check.config_lines(served.read_bytes()))
                for k in ("Requires", "After"):
                    self.assertIn(root.name, " ".join(vv for s, kk, vv in own if (s, kk) == ("Unit", k)).split(), k)
                # The served unit's own conditions hold for its root steps too.
                self.assertEqual([(k, v) for s, k, v in own if k.startswith("Condition")],
                                 [(k, v) for s, k, v in lines if k.startswith("Condition")])
                self.assertEqual(self.got((UNITS + root.name, root.read_text())), [])

    def test_a_masked_service_is_not_held(self):
        link = self.root / "etc/systemd/system/x-y.service"
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to("/dev/null")
        self.assertEqual(self.got((UNITS + "x-y.service.d/zz.conf", "[Service]\nSystemCallFilter=\n")), [])

    def test_a_socket_with_a_command_denies_bpf_itself_and_runs_none_outside_it(self):
        sock = UNITS + "x-y.socket"
        why = "; a socket's commands run under its own filter, so it denies bpf() in [Socket]"
        self.assertEqual(self.got((sock, "[Socket]\nListenStream=/run/x\n")), [])
        self.assertEqual(self.got((sock, "[Socket]\nListenStream=/run/x\nExecStartPre=/usr/bin/true\n")),
                         [self.unit_refusal("x-y.socket", "no SystemCallFilter=" + why)])
        self.assertEqual(self.got((sock, "[Socket]\nListenStream=/run/x\nExecStartPre=/usr/bin/true\n"
                                         "SystemCallFilter=~bpf\n")), [])
        self.assertEqual(self.got((sock, "[Socket]\nListenStream=/run/x\nExecStartPre=/usr/bin/true\n"
                                         "SystemCallFilter=b\\pf\n")),
                         [self.unit_refusal("x-y.socket", "SystemCallFilter=b\\pf holds a byte this check does not "
                                                          "read" + why)])
        # Security 3 on #6896: a "+" command skips the socket's filter as a service's does.
        self.assertEqual(self.got((UNITS + "zz-probe.socket", "[Socket]\nListenStream=/run/zz.sock\n"
                                                              "SystemCallFilter=~bpf:EPERM\nExecStartPre=+/usr/bin/true\n")),
                         [self.outside("zz-probe.socket", "ExecStartPre=+/usr/bin/true")])

    def test_the_journal_flush_unit_takes_the_bpf_drop_in_and_no_other(self):
        self.assertEqual(check.journal_flush_violations(self.root), [])
        f = write(self.root, UNITS + "service.d/98-x.conf", "[Service]\nSystemCallFilter=~bpf:EPERM\nNice=1\n")
        self.assertIn("%s: a drop-in for systemd-journal-flush.service; the tree check does not model a change to "
                      "it (remove it)" % f.relative_to(self.root), check.journal_flush_violations(self.root))


if __name__ == "__main__":
    unittest.main()
