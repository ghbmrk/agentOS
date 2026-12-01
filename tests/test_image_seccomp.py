"""IMG-seccomp-at-boot-fu (#6890): the image build counts the seccomp filters systemd loads into each service's
processes and writes them to /usr/lib/agentos/seccomp-units, which the hostcheck boot check
(tools/hostcheck_image/responder.sh) and agentosd's own start compare with /proc/<pid>/status. The count is
mkosi.finalize's model of systemd 257.13 on x86-64; fixtures/seccomp_counts.json holds what that systemd
loaded for real (the differential run in the PR), and the model must give the same for every unit there."""

import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_image import MK, check, write, nodump  # noqa: E402

UNITS = "usr/lib/systemd/system/"
CORPUS = pathlib.Path(__file__).resolve().parent / "fixtures" / "seccomp_counts.json"


class SeccompCountTest(unittest.TestCase):
    # REQ: KRN-2

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        nodump(self.root)

    def count(self, *lines, dropin=True):
        """The model's count for a unit holding LINES in [Service] (with the image's bpf drop-in, or none)."""
        rel = UNITS + "zz-probe.service"
        write(self.root, rel, "[Service]\nExecStart=/bin/sleep infinity\n" + "".join(ln + "\n" for ln in lines))
        files = [check.Conf(str(self.root), rel)]
        if dropin:
            files.append(check.Conf(str(self.root), check.BPF_DROPIN))
        return check.seccomp_filters(files)

    def test_the_model_matches_what_systemd_loaded(self):
        corpus = json.loads(CORPUS.read_text())["units"]
        self.assertGreater(len(corpus), 20)
        for unit in corpus:
            with self.subTest(unit=unit.get("name") or unit["unit"]):
                self.assertEqual(self.count(*unit["unit"], dropin=unit["dropin"]), unit["filters"])

    def test_each_setting_loads_one_filter_per_architecture_left(self):
        # The image's drop-in alone: SystemCallFilter= on x86, x32 and x86-64.
        self.assertEqual(self.count(), 3)
        self.assertEqual(self.count(dropin=False), 0)
        for line, more in (("ProtectHostname=yes", 3), ("RestrictAddressFamilies=AF_UNIX", 2),
                           ("RestrictAddressFamilies=none", 2), ("RestrictAddressFamilies=~AF_PACKET", 2),
                           ("MemoryDenyWriteExecute=yes", 0), ("RestrictRealtime=yes", 3), ("RestrictSUIDSGID=yes", 3),
                           ("DynamicUser=yes", 3), ("RestrictNamespaces=yes", 3), ("RestrictNamespaces=~net", 3),
                           ("RestrictNamespaces=time", 3), ("RestrictNamespaces=~time", 0), ("RestrictNamespaces=no", 0),
                           ("RestrictNamespaces=cgroup ipc net mnt pid user uts", 0), ("ProtectKernelTunables=yes", 2),
                           ("ProtectKernelModules=yes", 3), ("ProtectKernelLogs=yes", 3), ("ProtectClock=yes", 3),
                           ("PrivateDevices=yes", 3), ("LockPersonality=yes", 3), ("SystemCallLog=~bpf", 3),
                           ("SystemCallArchitectures=native", -1), ("SystemCallArchitectures=native x86", 0),
                           ("SystemCallArchitectures=x86-64 x32 x86", 0), ("SystemCallArchitectures=arm64", -1),
                           ("ProtectClock=off", 0), ("ProtectClock=True", 3)):
            with self.subTest(line):
                self.assertEqual(self.count(line), 3 + more)
        # SystemCallArchitectures= sits after the namespaces and before LockPersonality= and the filter.
        self.assertEqual(self.count("SystemCallArchitectures=native", "LockPersonality=yes", "ProtectHostname=yes",
                                    "ProtectKernelTunables=yes", "RestrictAddressFamilies=AF_UNIX"), 3 + 2 + 2 + 1 + 1 + 1)
        self.assertEqual(self.count("SystemCallArchitectures=native", "SystemCallArchitectures=x86", "PrivateDevices=yes"),
                         3 + 1 + 2)
        self.assertEqual(self.count("RestrictRealtime=yes", "SystemCallArchitectures=native", "SystemCallArchitectures="), 6)

    def test_a_reset_and_a_later_value_count_as_systemd_reads_them(self):
        self.assertEqual(self.count("RestrictAddressFamilies=AF_UNIX", "RestrictAddressFamilies="), 3)
        self.assertEqual(self.count("RestrictAddressFamilies=", "RestrictAddressFamilies=none"), 5)
        self.assertEqual(self.count("RestrictNamespaces=yes", "RestrictNamespaces="), 3)
        self.assertEqual(self.count("RestrictNamespaces=~net", "RestrictNamespaces=net"), 3)
        self.assertEqual(self.count("RestrictNamespaces=no", "RestrictNamespaces=~net"), 6)
        self.assertEqual(self.count("RestrictNamespaces=net", "RestrictNamespaces=cgroup ipc mnt pid user uts"), 3)
        self.assertEqual(self.count("ProtectClock=yes", "ProtectClock=no"), 3)
        self.assertEqual(self.count("SystemCallFilter=@system-service", "SystemCallFilter="), 3)
        self.assertEqual(self.count("SystemCallFilter=@system-service", "SystemCallFilter=", dropin=False), 0)

    def test_a_value_the_model_does_not_read_fails_the_build(self):
        for line in ("ProtectClock=", "ProtectClock=maybe", "RestrictNamespaces=bogus", "RestrictNamespaces=~",
                     "SystemCallArchitectures=sparc", "SystemCallFilter=~", "DynamicUser=sure"):
            with self.subTest(line):
                with self.assertRaisesRegex(ValueError, "#6890"):
                    self.count(line)

    def test_the_list_names_every_service_the_bpf_check_reads(self):
        write(self.root, UNITS + "agentosd.service", "[Service]\nExecStart=/x\n")
        write(self.root, UNITS + "agentos-link.service", "[Service]\nExecStart=/x\nProtectClock=yes\n")
        write(self.root, UNITS + "getty@.service", "[Service]\nExecStart=/x\nRestrictRealtime=yes\n")
        write(self.root, UNITS + "getty@tty9.service.d/50-x.conf", "[Service]\nLockPersonality=yes\n")
        write(self.root, UNITS + "agentos-.service.d/50-main-side.conf", "[Service]\nProtectKernelLogs=yes\n")
        write(self.root, UNITS + "agentos-x.socket", "[Socket]\nListenStream=/run/x\n")
        os.symlink("agentos-link.service", self.root / UNITS / "dbus-org.example.service")
        os.symlink("/dev/null", self.root / UNITS / "masked.service")
        text, bad = check.seccomp_units(self.root)
        self.assertEqual(bad, [])
        lines = text.splitlines()
        self.assertEqual(lines, sorted(lines))
        # The "-" prefix drop-in reaches agentos-link.service, not agentosd.service; an instance with drop-ins of
        # its own is listed with them; the alias, the mask, the socket and the prefix's stand-in are not.
        for line in ("agentos-link.service 9", "agentosd.service 3", "getty@.service 6", "getty@tty9.service 9"):
            self.assertIn(line, lines)
        self.assertFalse([ln for ln in lines if ln.startswith(("dbus-org.", "masked.", "agentos-x.", "agentos-bpf0"))], lines)

    def test_a_service_it_cannot_count_or_a_manager_filter_fails_the_build(self):
        write(self.root, UNITS + "agentosd.service", "[Service]\nExecStart=/x\nProtectClock=perhaps\n")
        self.assertEqual(check.seccomp_units(self.root)[1],
                         ["agentosd.service: ProtectClock=perhaps: not a boolean this model reads; %s" % check.SECCOMP_FIX])
        self.assertIn(check.seccomp_units(self.root)[1][0], check.violations(self.root))
        write(self.root, UNITS + "agentosd.service", "[Service]\nExecStart=/x\n")
        write(self.root, "etc/systemd/system.conf", "[Manager]\nSystemCallArchitectures=native\n")
        self.assertEqual(check.seccomp_units(self.root)[1],
                         ["system.conf: [Manager] SystemCallArchitectures= gives PID 1 and so every service a filter the "
                          "model does not count; %s" % check.SECCOMP_FIX])

    def test_the_build_writes_the_list_and_a_shipped_one_must_match(self):
        write(self.root, UNITS + "agentosd.service", "[Service]\nExecStart=/x\n")
        (self.root / "usr/lib/agentos").mkdir(parents=True)
        self.assertEqual(check.seccomp_violations(self.root), [])
        # One already in the tree (planted through mkosi.extra) is replaced, never followed if it is a link.
        target = self.root / "elsewhere"
        target.write_text("kept\n")
        os.symlink(target, self.root / check.SECCOMP_UNITS)
        [why] = check.seccomp_violations(self.root)
        self.assertRegex(why, r"^%s: unreadable \(%s is a link to .*; the build writes it \(#6890\)$"
                         % (check.SECCOMP_UNITS, check.SECCOMP_UNITS))
        old = os.umask(0o077)  # the mode is the box's to read, whatever the build's umask
        try:
            self.assertEqual(check.write_seccomp_units(self.root), [])
        finally:
            os.umask(old)
        self.assertEqual(target.read_text(), "kept\n")
        f = self.root / check.SECCOMP_UNITS
        text = check.seccomp_units(self.root)[0]
        self.assertIn("\nagentosd.service 3\n", "\n" + text)
        self.assertEqual((f.read_text(), f.stat().st_mode & 0o7777, f.is_symlink()), (text, 0o644, False))
        self.assertEqual(check.seccomp_violations(self.root), [])
        f.write_text(text.replace("agentosd.service 3", "agentosd.service 4"))
        self.assertEqual(check.seccomp_violations(self.root),
                         ["%s: not the list the units give; the build writes it, nothing ships it (#6890)" % check.SECCOMP_UNITS])
        # A mask reads as nothing, so it is not the list either; a directory there is not replaced.
        f.unlink()
        os.symlink("/dev/null", f)
        self.assertIn("not the list the units give", check.seccomp_violations(self.root)[0])
        f.unlink()
        f.mkdir()
        (f / "x").write_text("")
        self.assertRegex(check.write_seccomp_units(self.root)[0], r"^%s: not written \(.*\) \(#6890\)$" % check.SECCOMP_UNITS)
        (f / "x").unlink()
        f.rmdir()
        # A missing directory is made; a link on the way is not followed.
        os.rename(self.root / "usr/lib/agentos", self.root / "moved")
        self.assertEqual(check.write_seccomp_units(self.root), [])
        self.assertEqual(f.read_text(), text)
        shutil.rmtree(self.root / "usr/lib/agentos")
        os.symlink(self.root / "moved", self.root / "usr/lib/agentos")
        self.assertRegex(check.write_seccomp_units(self.root)[0], r"not written \(.*\) \(#6890\)$")
        self.assertFalse((self.root / "moved/seccomp-units").exists())
        (self.root / "usr/lib/agentos").unlink()
        os.rename(self.root / "moved", self.root / "usr/lib/agentos")
        f.write_text(text.replace("agentosd.service 3", "agentosd.service 4"))
        # A tree the model cannot count gets no list.
        write(self.root, UNITS + "agentosd.service", "[Service]\nExecStart=/x\nLockPersonality=maybe\n")
        self.assertEqual(len(check.write_seccomp_units(self.root)), 1)
        self.assertIn("agentosd.service 4\n", f.read_text())

    def test_the_image_ships_no_list_and_its_units_can_be_counted(self):
        self.assertFalse((MK / "mkosi.extra" / check.SECCOMP_UNITS).exists())
        for name in ("agentosd.service", "agentos-egress.service", "agentos-link.service"):
            write(self.root, UNITS + name, (MK / "mkosi.extra" / UNITS / name).read_text())
        for d in ("agentos-.service.d",):
            for f in (MK / "mkosi.extra" / UNITS / d).iterdir():
                write(self.root, UNITS + d + "/" + f.name, f.read_text())
        text, bad = check.seccomp_units(self.root)
        self.assertEqual(bad, [])
        # agentosd.service sets no seccomp setting but the image's drop-in's filter (#6882 L3).
        self.assertIn("agentosd.service 3\n", text)


if __name__ == "__main__":
    unittest.main()
