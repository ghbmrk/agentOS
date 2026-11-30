"""IMG-no-bus (#6970): the image runs no message bus, so dbus and expat leave it.

Nothing on the box calls the system bus. PID 1 answers root's systemctl and systemd-run (without --wait or
--pipe) on /run/systemd/private; with no bus socket, `systemctl reboot` finds no logind and starts
reboot.target there itself (systemd 257, systemctl-start-special.c). resolved and networkd open the bus with
watch-bind and run without it; logind exits without one, so mkosi.conf removes it. The weekly reboot waits on
the kernel's busy hold, a flock on its runtime directory, not on a logind inhibitor. systemd-resolved still
depends on a bus in Debian's control file, so drop.py purges dbus with --force-depends, and libexpat1 (only
dbus-daemon linked it) with it. Each refusal test is a mutant of the tree mkosi.finalize must refuse; its
control is the tree that passes."""
# REQ: EVL-5, STO-2, UPD-10
import json
import pathlib
import re
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_image import MK, ROOT, check, clean_tree, link, write  # noqa: E402

DROP = MK / "drop.py"
EXTRA = MK / "mkosi.extra"
LOGIND = ("/usr/lib/systemd/systemd-logind", "/usr/lib/systemd/system/systemd-logind.service",
          "/usr/lib/systemd/system/multi-user.target.wants/systemd-logind.service",
          "/usr/lib/systemd/system/dbus-org.freedesktop.login1.service")
BUS_PACKAGES = ("dbus", "dbus-daemon", "dbus-bin", "dbus-system-bus-common", "dbus-session-bus-common",
                "libdbus-1-3", "libexpat1")


def conf_list(text, key):
    """The words of mkosi.conf's KEY= setting (its indented continuation lines)."""
    m = re.search(r"^%s=\n((?:[ \t]+\S.*\n)+)" % key, text, re.M)
    return m.group(1).split() if m else []


class NoBusTreeTest(unittest.TestCase):
    """bus_violations: neither bus daemon, nor logind, nor a unit that would start one, ships."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = clean_tree(pathlib.Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def v(self):
        return check.bus_violations(str(self.root))

    def test_the_clean_tree_passes(self):
        self.assertEqual(self.v(), [])
        self.assertNotIn("bus", " ".join(check.violations(str(self.root))))

    def test_each_bus_daemon_is_refused(self):
        for d in check.WIFI_COMMAND_DIRS:
            for n in check.BUS_DAEMONS:
                with self.subTest(path=d + "/" + n):
                    p = write(self.root, d + "/" + n, "")
                    self.assertEqual(self.v(), ["%s/%s: a message bus daemon; the box runs no system bus "
                                                "(IMG-no-bus, #6970)" % (d, n)])
                    p.unlink()
        self.assertEqual(check.BUS_DAEMONS, ("dbus-daemon", "dbus-broker", "dbus-broker-launch"))

    def test_logind_is_refused(self):
        write(self.root, "usr/lib/systemd/systemd-logind", "")
        self.assertEqual(self.v(), ["usr/lib/systemd/systemd-logind: logind, which needs the system bus; the box "
                                    "runs no system bus (IMG-no-bus, #6970)"])

    def test_each_bus_unit_is_refused_in_every_unit_directory(self):
        for d in check.UNIT_DIRS:
            for n in check.BUS_UNITS:
                with self.subTest(path=d + "/" + n):
                    want = ["%s/%s: runs or names a system bus; the box runs no system bus (IMG-no-bus, #6970)"
                            % (d, n)]
                    p = write(self.root, d + "/" + n, "[Unit]\n")
                    self.assertEqual(self.v(), want)
                    p.unlink()
                    # A link to a unit file counts as much as the file: an alias still starts it.
                    write(self.root, "usr/share/x.service", "[Unit]\n")
                    link(self.root, d + "/" + n, "/usr/share/x.service")
                    self.assertEqual(self.v(), want)
                    p.unlink()
                    # A mask (a link to /dev/null) never starts anything, so it passes.
                    link(self.root, d + "/" + n, "/dev/null")
                    self.assertEqual(self.v(), [])
                    p.unlink()
        self.assertEqual(set(check.BUS_UNITS), {"dbus.service", "dbus.socket", "dbus-broker.service",
                                                "systemd-logind.service", "dbus-org.freedesktop.login1.service"})

    def test_the_whole_check_runs_it(self):
        write(self.root, "usr/bin/dbus-daemon", "")
        self.assertIn("usr/bin/dbus-daemon: a message bus daemon; the box runs no system bus (IMG-no-bus, #6970)",
                      check.violations(str(self.root)))


class NoBusSourceTest(unittest.TestCase):
    """What the build is told: dbus is purged with expat, logind removed, and nothing ours names the bus."""

    def test_the_bus_packages_are_purged(self):
        conf = (MK / "mkosi.conf").read_text()
        self.assertNotIn("dbus", conf_list(conf, "Packages"))
        # systemd-resolved depends on a bus, so dbus comes in with it and drop.py purges it (forced).
        self.assertIn("systemd-resolved", conf_list(conf, "Packages"))
        text = DROP.read_text()
        drop = {}
        exec(compile(text.split("# The default initrd's drops")[0], str(DROP), "exec"), drop)
        for p in BUS_PACKAGES:
            self.assertIn(p, drop["DROP"], p)
        self.assertEqual(drop["DROP"]["libexpat1"][0], "expat")
        self.assertEqual({drop["DROP"][p][0] for p in BUS_PACKAGES if p != "libexpat1"}, {"dbus"})

    def test_logind_is_removed(self):
        conf = (MK / "mkosi.conf").read_text()
        removed = conf_list(conf, "RemoveFiles")
        for p in LOGIND:
            self.assertIn(p, removed)

    def test_no_record_rests_on_the_bus(self):
        # A record matching no finding fails the scan (tests/test_image_drop.py): dbus's and expat's go.
        doc = json.loads((ROOT / "assurance/vulncheck.json").read_text())
        self.assertFalse([r["id"] for r in doc["accepted"] if r.get("package") in ("dbus", "expat")])
        self.assertNotIn("dbus-daemon", (ROOT / "assurance/vulncheck.json").read_text())

    def test_nothing_of_ours_names_the_bus(self):
        hits = [str(p.relative_to(EXTRA)) for p in EXTRA.rglob("*")
                if p.is_file() and re.search(r"/run/dbus|check-inhibitors|dbus\.socket", p.read_text(errors="replace"))]
        self.assertEqual(hits, [])
        for d in ("agentos-fallback.service.d", "agentos-reboot.service.d", "agentos-kernel-reboot.service.d",
                  "agentos-inbound.service.d"):
            self.assertFalse((EXTRA / "usr/lib/systemd/system" / d).exists(), d)

    def test_the_ci_probe_reaches_pid1_without_the_bus(self):
        sh = (ROOT / "image/ci_boot.sh").read_text()
        # --wait and --pipe connect to the bus (run.c); a oneshot's start job waits for its command instead.
        self.assertNotIn("--wait", sh)
        self.assertNotIn("--pipe", sh)
        self.assertIn("systemd-run --quiet -p Type=oneshot -p StandardOutput=truncate:$o", sh)
        self.assertNotIn("agentos-noexec-check.service~99-ci-unmask", sh)

    def test_the_weekly_reboot_waits_on_the_kernel_s_hold(self):
        sh = (EXTRA / "usr/lib/agentos/reboot-weekly").read_text()
        self.assertIn('K=$R/run/agentos-kernel\n', sh)
        self.assertIn('flock --exclusive --nonblock "$K/." systemctl reboot', sh)
        self.assertNotIn("inhibitors", sh)
        kernel = (EXTRA / "usr/lib/systemd/system/agentos-keeper-kernel.service").read_text()
        # The directory is root's to make, 0711: only root and the kernel's uid can open it to lock it.
        self.assertIn("install -d -m 0711 -o agentos-kernel -g agentos-kernel /run/agentos-kernel", kernel)


if __name__ == "__main__":
    unittest.main()
