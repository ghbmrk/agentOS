"""STO-2c slice ii-b (#2905): the keeper's units under image/, and mkosi.finalize's checks on them.

The keeper (D-154) is enrollment (agentos-keeper-enroll.service) and the unlock step that becomes the
kernel (agentos-keeper-kernel.service), in agentos-keeper.slice. Every other agentos unit is main side:
it cannot see the keeper's state, and only the keeper's units (and the old core's vault process until
it is deleted) reach the TPM. The unlock unit gets no descriptor past 2 and no privilege past its drop
(#2899), and its restarts are bounded so a crash loop cannot wear the TPM counter (#2897); a kernel
that came up and then failed reboots the box, at most twice an hour (#2998). Each test
of a refusal is a mutant of the shipped tree that mkosi.finalize must refuse. CI's boot test enrolls
on the first boot with synthetic factors (image/ci_boot.sh, agentos-keeper lines)."""
# REQ: STO-2, STO-1, HW-5a, CLK-1, UPD-10
import contextlib
import importlib.machinery
import importlib.util
import io
import itertools
import os
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile
import types
import unittest
import unittest.mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_image import MK, ROOT, check, clean_tree, exec_args, arg, ini, write  # noqa: E402
from test_image_noexec import STOCK_TMP, SYSTEM, shipped_units, stage_binaries  # noqa: E402

UNITS = MK / "mkosi.extra/usr/lib/systemd/system"
# The keeper's files beside its units, which shipped_units (agentos* regular files) leaves out.
KEEPER_FILES = tuple("usr/lib/systemd/system/" + n for n in (
    "agentos-keeper.slice", "agentos-.service.d/50-main-side.conf", "agentos-keeper-.service.d/90-keeper.conf",
    "agentos-mor.service.d/50-main-side.conf", "agentos-camdecode@.service.d/90-empty-run.conf",
    "agentos-fallback.service.d/90-bus.conf", "agentos-reboot.service.d/90-bus.conf",
    "agentos-kernel-reboot.service.d/90-bus.conf",
    "agentos-inbound.service.d/90-early-bus.conf"))
# #5818: units whose own drop-in resets the main side's mask (to lift or "-" the system bus's entry) and
# lists the keeper's paths again; the shared drop-in's edits do not reach them.
OWN_MASK = ("agentos-fallback.service", "agentos-reboot.service", "agentos-inbound.service")
# #4392: the decoder unit's empty /run, and its lift of the main side's mask there.
EMPTY_RUN = "agentos-camdecode@.service"
EMPTY_RUN_DROPIN = EMPTY_RUN + ".d/90-empty-run.conf"
ENROLL = UNITS / "agentos-keeper-enroll.service"
KERNEL = UNITS / "agentos-keeper-kernel.service"
ROTATE = UNITS / "agentos-keeper-rotate@.service"
ROTATE_SOCKET = UNITS / "agentos-keeper-rotate.socket"
MAIL = UNITS / "agentos-keeper-mail.service"
PRESET = MK / "mkosi.extra/usr/lib/systemd/system-preset/50-agentos.preset"
SYSUSERS = MK / "mkosi.extra/usr/lib/sysusers.d/agentos-setup.conf"
WITH_UIDS = MK / "mkosi.extra/usr/lib/agentos/with-uids"
TMPFILES = MK / "mkosi.extra/usr/lib/tmpfiles.d/agentos.conf"
BOOT_REPORT = MK / "mkosi.extra/usr/lib/agentos/boot-report"
CI_BOOT = ROOT / "image/ci_boot.sh"


def exec_lines(path, key):
    # Every KEY= line of PATH, in order: ini() keeps only the last of a repeated key.
    return re.findall(r"(?m)^%s=(.*)$" % key, path.read_text())


def go_flags(cmd):
    """The flag names cmd's main.go defines (fs.StringVar(&x, "name", ...) and the like)."""
    src = (ROOT / "broker/cmd" / cmd / "main.go").read_text()
    return set(re.findall(r'fs\.(?:String|Bool|Int|Duration|Uint)?(?:Var)?\((?:[^,]+, )?"([a-z-]+)"', src))


def unlock_refusal(key, val, why, where=SYSTEM + "agentos-keeper-kernel.service"):
    """#4667: an unlock unit's refusal names the file that set the value and what the key may be."""
    allowed = {"FileDescriptorStoreMax": "FileDescriptorStoreMax=0"}.get(
        key, key + "=none" if key.endswith("Action") else "no %s= at all" % key)
    return "agentos-keeper-kernel.service: %s=%s in %s; %s; allowed: %s" % (key, val, where, why, allowed)


def owned_dirs(*units):
    """#5167: the directories the tree check counts as a service user's (SERVICE_DIRS and unit_made_dirs) in
    a tree holding UNITS."""
    with tempfile.TemporaryDirectory() as t:
        for u in units:
            write(pathlib.Path(t), SYSTEM + u.name, u.read_text())
        return set(check.SERVICE_DIRS) | set(check.unit_made_dirs(t)[0])


class KeeperTreeTest(unittest.TestCase):
    """mkosi.finalize's keeper check on a tree holding the image's own units."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = clean_tree(pathlib.Path(self.tmp.name))
        for rel, src in shipped_units().items():
            write(self.root, rel, src.read_text())
        for rel in KEEPER_FILES:
            write(self.root, rel, (MK / "mkosi.extra" / rel).read_text())
        write(self.root, SYSTEM + "tmp.mount", STOCK_TMP)
        write(self.root, "usr/lib/sysusers.d/agentos-setup.conf", SYSUSERS.read_text())
        stage_binaries(self.root)

    def v(self):
        return check.keeper_violations(self.root)

    def unit(self, name):
        return self.root / SYSTEM / name

    def edit(self, name, old, new):
        f = self.unit(name)
        s = f.read_text()
        self.assertIn(old, s)
        f.write_text(s.replace(old, new, 1))

    def add(self, name, section, line):
        self.edit(name, "[%s]\n" % section, "[%s]\n%s\n" % (section, line))

    def test_the_image_passes(self):
        self.assertEqual(self.v(), [])
        self.assertEqual(check.violations(self.root), [])

    def test_the_keeper_is_listed_once(self):
        self.assertEqual(check.KEEPER_UNITS, ("agentos-keeper-enroll.service", "agentos-keeper-kernel.service",
                                              "agentos-keeper-rotate@.service", "agentos-keeper-pageca.service",
                                              "agentos-keeper-setup@.service", "agentos-keeper-mail.service",
                                              "agentos-keeper-link-capture.service", "agentos-keeper-camera.service",
                                              "agentos-keeper-homekit.service", "agentos-keeper-wipe.service"))
        self.assertEqual(check.UNLOCK_UNITS, ("agentos-keeper-kernel.service",))
        # The recovery-key rotation, the page authority's staging and the card's hand-off are the
        # keeper's but open no TPM (MIG-4-recovery-r2, OWN-card-flow).
        self.assertEqual(check.TPM_UNITS, check.KEEPER_UNITS[:2] + ("agentos-egress.service",))
        for rel in KEEPER_FILES + tuple(SYSTEM + n for n in check.KEEPER_UNITS):
            self.assertTrue((MK / "mkosi.extra" / rel).is_file(), rel)
        drop = ini(UNITS / "agentos-keeper-.service.d/90-keeper.conf")["Service"]
        self.assertEqual(drop["Slice"], check.KEEPER_SLICE)
        # The keeper's reset re-adds only the system bus's mask (#5818, tests/test_image_dbus_reach.py).
        self.assertEqual(drop["InaccessiblePaths"], check.BUS_DIR)
        main = ini(UNITS / "agentos-.service.d/50-main-side.conf")["Service"]["InaccessiblePaths"].split()
        self.assertEqual(main, list(check.KEEPER_PATHS) + [check.BUS_DIR])
        # The main side's mask sorts before the keeper's reset, so the reset wins for the keeper only.
        self.assertLess("50-main-side.conf", "90-keeper.conf")

    # The keeper boundary (D-154).

    def test_every_main_side_unit_is_masked_from_the_keeper(self):
        names = sorted(n for n in (p.name for p in (self.root / SYSTEM).iterdir())
                       if check.NOEXEC_UNITS.match(n) and n not in check.KEEPER_UNITS + check.NOEXEC_EXEMPT
                       + check.EMPTY_ROOT_UNITS + (check.MOR_UNIT,) + OWN_MASK)
        self.assertIn("agentos-localui.service", names)
        (self.root / SYSTEM / "agentos-.service.d/50-main-side.conf").unlink()
        (self.root / SYSTEM / EMPTY_RUN_DROPIN).unlink()
        # #4392: the decoder unit's empty /run leaves the keeper's /run paths out of its view.
        want = ["%s: InaccessiblePaths does not hold %s; the main side never sees the keeper's state (D-154)" % (n, p)
                for n in names for p in check.KEEPER_PATHS if n != EMPTY_RUN or not p.startswith("/run/")]
        # The system bus's mask goes too; tests/test_image_dbus_reach.py weighs its lines (#5818).
        self.assertEqual([l for l in self.v() if not l.endswith("(#5818)")], want)

    def test_a_unit_that_lifts_the_mask_is_refused(self):
        write(self.root, SYSTEM + "agentos-localui.service.d/99-x.conf", "[Service]\nInaccessiblePaths=\n")
        # The keeper's paths and the system bus's directory (#5818).
        self.assertEqual(len(self.v()), len(check.KEEPER_PATHS) + 1)
        self.assertTrue(all(l.startswith("agentos-localui.service: InaccessiblePaths does not hold") for l in self.v()))

    def test_a_mount_from_the_keeper_s_state_is_refused(self):
        for key, w in (("BindReadOnlyPaths", "/var/lib/agentos-kernel/log:/tmp/log"),
                       ("BindPaths", "-/var/lib/agentos-store"), ("ReadWritePaths", "/var/lib/agentos-kernel"),
                       ("BindReadOnlyPaths", "/var/lib/agentos/../agentos-store:/x")):
            with self.subTest(key):
                good = self.unit("agentos-modem.service").read_text()
                self.add("agentos-modem.service", "Service", "%s=%s" % (key, w))
                self.assertIn("agentos-modem.service: %s=%s reaches the keeper's state (D-154)" % (key, w), self.v())
                self.unit("agentos-modem.service").write_text(good)
        # Each assignment adds to the list: a later one does not hide an earlier one (#2981).
        write(self.root, SYSTEM + "agentos-modem.service.d/99-x.conf",
              "[Service]\nBindPaths=/var/lib/agentos-store:/x\nBindPaths=/srv/y\n")
        self.assertEqual(self.v(), ["agentos-modem.service: BindPaths=/var/lib/agentos-store:/x reaches the keeper's "
                                    "state (D-154)"])

    def test_a_path_is_judged_as_the_image_resolves_it(self):
        # #5119 (Security on #5117): systemd unquotes and expands a path setting, then resolves it when it
        # applies it, so /var/run/x is /run/x; a /proc path, or a /dev link into /proc, is a process's view
        # of the host's tree, past the mask.
        # The box's /var/run and /var/lock count before the tree holds them: tmpfiles makes them at boot.
        (self.root / "srv").mkdir(exist_ok=True)
        (self.root / "srv/vr").symlink_to("/var/run")
        for line in ("ReadOnlyPaths=/var/run/agentos-setup", "BindPaths=/var/run:/x", "ReadOnlyPaths=/srv/vr/agentos-setup"):
            with self.subTest(line):
                d = write(self.root, SYSTEM + "agentos-boot-report.service.d/99-probe.conf", "[Service]\n%s\n" % line)
                key, val = line.split("=", 1)
                self.assertEqual(self.v(), ["agentos-boot-report.service: %s=%s reaches the keeper's state (D-154)"
                                            % (key, val)])
                d.unlink()
        (self.root / "var").mkdir(exist_ok=True)
        (self.root / "var/run").symlink_to("../run")
        # systemd takes ReadOnlyPaths=, ReadWritePaths=, ExecPaths= and NoExecPaths= whole, ':' and all.
        (self.root / "srv/c:").symlink_to("/")
        (self.root / "srv/loop").symlink_to("loop")
        (self.root / "srv/a").mkdir()
        (self.root / "srv/pr").symlink_to("/proc/self/root")
        reach = ("BindReadOnlyPaths=/var/run/agentos-setup:/mnt", "BindPaths=-/var/run:/srv/run",
                 "ReadWritePaths=/var/run/agentos-link-capture", "OpenFile=/var/run/agentos-setup/passphrase",
                 "ReadOnlyPaths=/srv/c:/run/agentos-setup", "ExecPaths=/srv/c:/var/lib/agentos-store",
                 "ReadWritePaths=-/srv/c:/var/lib/agentos-kernel", "NoExecPaths=+/srv/c:/var/lib/agentos-mail",
                 "TemporaryFileSystem=/var/lib/agentos-store:ro", "MountImages=-/var/lib/agentos-kernel:/x",
                 # A '..' is judged as written: /srv/a/.. resolves to /srv, but systemd resolves it on the box.
                 "BindPaths=/srv/a/..:/x")
        view = {"BindReadOnlyPaths=/proc/self/root/run/agentos-setup:/mnt": "/proc/self/root/run/agentos-setup",
                "BindPaths=-/proc/1/root/var/lib/agentos-store": "/proc/1/root/var/lib/agentos-store",
                "BindReadOnlyPaths=/proc:/srv/p": "/proc", "ReadOnlyPaths=/proc/sys": "/proc/sys",
                "BindReadOnlyPaths=/srv/pr/run:/x": "/proc/self/root/run",
                "EnvironmentFile=/proc/self/root/var/lib/agentos-kernel/env": "/proc/self/root/var/lib/agentos-kernel/env",
                "BindReadOnlyPaths=/dev:/x": "/dev", "BindReadOnlyPaths=/dev/sda:/x": "/dev/sda",
                "TTYPath=/dev/tty1": "/dev/tty1", "BindReadOnlyPaths=/dev/nullx:/x": "/dev/nullx",
                "BindReadOnlyPaths=/dev/null/x:/x": "/dev/null/x", "OpenFile=/dev/urandom/x": "/dev/urandom/x"}
        for d in ("/dev/fd/3", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/core"):
            view["BindReadOnlyPaths=%s:/x" % d] = d
        unmodelled = ("ReadOnlyPaths=%t/agentos-setup", 'ReadOnlyPaths="/var/run/agentos-setup"',
                      "BindReadOnlyPaths=%S/agentos-store:/x", "BindReadOnlyPaths='/var/lib/agentos-kernel':/x",
                      "ReadWritePaths=/var/lib/agentos\\x2dstore")
        want = {l: " reaches the keeper's state" for l in reach}
        # The box's /etc/mtab is a /proc view before the tree holds it (#5154 (c)).
        view["BindReadOnlyPaths=/etc/mtab:/x"] = "/proc/self/mounts"
        want.update({l: ": %s is under /proc or /dev, which the tree check does not model (only /dev/null, "
                        "/dev/zero, /dev/random, /dev/urandom pass)" % g for l, g in view.items()})
        want.update({l: ": the tree check does not model it" for l in unmodelled})
        want["BindReadOnlyPaths=/srv/loop:/x"] = ": the image cannot resolve it (too many levels of links)"
        for line, why in want.items():
            with self.subTest(line):
                d = write(self.root, SYSTEM + "agentos-boot-report.service.d/99-probe.conf", "[Service]\n%s\n" % line)
                key, val = line.split("=", 1)
                self.assertEqual(self.v(), ["agentos-boot-report.service: %s=%s%s (D-154)" % (key, val, why)])
                d.unlink()
        # An ordinary source outside the keeper's state, linked or not, and DEV_SAFE, are still allowed.
        for line in ("BindReadOnlyPaths=/var/run/agentos-e2e/share:/x", "BindReadOnlyPaths=/srv/a:/x",
                     "BindPaths=/srv/a/missing:/x", "ReadWritePaths=-/sys/class/leds/x", "OpenFile=/var/run/agentos-e2e/f",
                     "BindReadOnlyPaths=/dev/null:/x", "StandardInput=file:/dev/null", "BindReadOnlyPaths=/dev/urandom:/x",
                     "BindReadOnlyPaths=/dev/zero:/x", "BindReadOnlyPaths=/dev/random:/x",
                     "TemporaryFileSystem=/srv/a:ro", "ReadOnlyPaths=/srv/a:b", "BindReadOnlyPaths=/srv/a:/run/agentos-setup"):
            with self.subTest(line):
                d = write(self.root, SYSTEM + "agentos-boot-report.service.d/99-probe.conf", "[Service]\n%s\n" % line)
                self.assertEqual(self.v(), [])
                d.unlink()

    def probe(self, line):
        d = write(self.root, SYSTEM + "agentos-boot-report.service.d/99-probe.conf", "[Service]\n%s\n" % line)
        try:
            return self.v()
        finally:
            d.unlink()

    def test_a_path_through_a_directory_a_service_can_write_is_refused(self):
        # #5154: systemd resolves a path setting when the unit starts, so whoever can write a directory on
        # its way can plant a link there at runtime (x -> /var/lib/agentos-store) that the build never saw.
        self.assertEqual(self.probe("BindReadOnlyPaths=/var/lib/agentos-localui/x:/y"), [
            "agentos-boot-report.service: BindReadOnlyPaths=/var/lib/agentos-localui/x:/y, which the box resolves "
            "when the unit starts, so a link to it is held to the link rules (#5154): a link to "
            "/var/lib/agentos-localui/x, inside /var/lib/agentos-localui, a directory systemd makes for a unit at "
            "runtime (StateDirectory= in usr/lib/systemd/system/agentos-localui.service); that unit's user would "
            "decide what it reads (#5167) (D-154)"])
        (self.root / "srv").mkdir(exist_ok=True)
        (self.root / "srv/l").symlink_to("/var/lib/agentos-localui")
        (self.root / "srv/open").mkdir(mode=0o777)
        (self.root / "srv/open").chmod(0o777)
        (self.root / "var/lib/agentos-egress").mkdir(parents=True)
        (self.root / "var/lib/agentos-egress/k").symlink_to("/usr/lib")
        (self.root / "srv/via").symlink_to("/var/lib/agentos-egress/k")
        (self.root / "srv/re").mkdir()
        (self.root / "srv/re/k").symlink_to("/usr/lib")
        write(self.root, "usr/lib/tmpfiles.d/zz-probe.conf", "d /srv/made 1777 root root -\nd /srv/re 1777 root root -\n"
              "L /srv/lk - - - - /usr/lib\nL /var/run - - - - ../run\n")
        (self.root / "srv/lk").symlink_to("/usr/lib")
        # Each line's way runs through the directory named, as written, through an image link, or after one.
        refused = {"BindPaths=/var/lib/agentos-localui/x": "/var/lib/agentos-localui",
                   "ReadOnlyPaths=/tmp/x": "/tmp", "ExecPaths=/var/tmp/x": "/var/tmp",
                   "BindReadOnlyPaths=/home/u/x:/y": "/home", "ReadWritePaths=-/run/user/1000/x": "/run/user",
                   "BindReadOnlyPaths=/run/agentos-localui/x:/y": "/run/agentos-localui",
                   "NoExecPaths=/var/run/agentos-localui/x": "/run/agentos-localui",
                   # #5167: a unit-made directory's dynamic user form; /var/lib/private itself is root's 0700.
                   "BindReadOnlyPaths=/var/lib/private/agentos-localui/x:/y": "/var/lib/private/agentos-localui",
                   "TemporaryFileSystem=/var/lib/agentos-localui/x:ro": "/var/lib/agentos-localui",
                   "MountImages=/run/agentos-mail/i:/y": "/run/agentos-mail",
                   "EnvironmentFile=-/var/lib/agentos-egress/env": "/var/lib/agentos-egress",
                   "OpenFile=/run/agentos-egress/f": "/run/agentos-egress",
                   "LoadCredential=c:/run/agentos-homekit/c": "/run/agentos-homekit",
                   "StandardInput=file:/run/agentos-link/f": "/run/agentos-link",
                   "StateDirectory=agentos-localui/s": "/var/lib/agentos-localui",
                   "BindReadOnlyPaths=/srv/l/x:/y": "/var/lib/agentos-localui",
                   "BindReadOnlyPaths=/srv/via/x:/y": "/var/lib/agentos-egress",
                   # The last link the image follows sits in a directory the egress user can write.
                   "BindReadOnlyPaths=/srv/via:/y": "/var/lib/agentos-egress",
                   "BindReadOnlyPaths=/srv/open/x:/y": "/srv/open",
                   # A step before the link, which a tmpfiles.d line remakes for anyone to write.
                   "BindReadOnlyPaths=/srv/re/k/x:/y": "/srv/re"}
        for line, d in refused.items():
            with self.subTest(line):
                got = self.probe(line)
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith("agentos-boot-report.service: %s, which the box resolves when the "
                                                  "unit starts, so a link to it is held to the link rules (#5154): "
                                                  % line), got)
                self.assertIn(" /%s, " % d.lstrip("/"), got[0])
        # A step the tree lacks is weighed by the tmpfiles.d line that makes it.
        got = self.probe("BindReadOnlyPaths=/srv/made/x:/y")
        self.assertEqual(len(got), 1, got)
        self.assertIn("through /srv/made, which the tree lacks and usr/lib/tmpfiles.d/zz-probe.conf line 1 makes", got[0])
        # The box's /var/run is judged as /run even where the tree's link leads elsewhere (tmpfiles' L+).
        (self.root / "var/run").symlink_to("/srv/a")
        (self.root / "srv/a").mkdir()
        self.assertEqual(self.probe("ReadOnlyPaths=/var/run/agentos-setup"), [
            "agentos-boot-report.service: ReadOnlyPaths=/var/run/agentos-setup reaches the keeper's state (D-154)"])
        (self.root / "var/run").unlink()
        # The directory itself is not on its way: only its parent, root's, holds its name. So is a root-owned way,
        # and a box path whose directories are root's.
        for line in ("BindReadOnlyPaths=/var/lib/agentos-localui:/y", "ReadWritePaths=/var/lib/agentos-egress",
                     "BindReadOnlyPaths=/usr/lib/agentos/agentos-imapconn", "BindReadOnlyPaths=/usr/lib/x/y:/z",
                     "ReadOnlyPaths=/tmp", "BindReadOnlyPaths=/srv/open:/y",
                     "BindReadOnlyPaths=/run/agentos-e2e/share:/x", "StateDirectory=agentos-localui",
                     # Under a box mount a step is held to the named directories and tmpfiles.d's makers only,
                     # as a link's is (#5191): trixie's own L /var/run line names /var/run, not /run.
                     "RuntimeDirectory=agentos-x",
                     # A link the tree holds is followed, not taken as a step, though a tmpfiles.d line keeps it.
                     "BindReadOnlyPaths=/srv/lk/x:/y"):
            with self.subTest(line):
                self.assertEqual(self.probe(line), [])

    def test_a_path_through_a_directory_tmpfiles_makes_under_a_box_mount_is_refused(self):
        # #5191: under a box mount the box makes every step at boot, so a tmpfiles.d line that makes one for a user
        # other than root, gives it a group, or makes it a link decides who can plant a link in it at runtime
        # (y -> /var/lib/agentos-store), as a unit's own directory would; trixie's L /var/run line names no /run step.
        stock = "L /var/run - - - - ../run\nd /run/r 0755 root root -\n"
        write(self.root, "usr/lib/tmpfiles.d/zz-probe.conf", stock + "d /run/svc 0755 svc svc -\n"
              "d /run/grp 0775 root svc -\nL /run/lnk - - - - /srv\nd /var/run/old 0700 svc - -\n")
        tmpf = "usr/lib/tmpfiles.d/zz-probe.conf"
        refused = {"BindReadOnlyPaths=/run/svc/y:/z": ("/run/svc", 3, "mode 0755 for svc:svc"),
                   "ReadOnlyPaths=/var/run/svc/y": ("/run/svc", 3, "mode 0755 for svc:svc"),
                   "BindReadOnlyPaths=/run/grp/y:/z": ("/run/grp", 4, "mode 0775 for root:svc"),
                   "EnvironmentFile=/run/lnk/y": ("/run/lnk", 5, "a link"),
                   "ReadOnlyPaths=/run/old/y": ("/run/old", 6, "mode 0700 for svc:-")}
        for line, (d, n, what) in refused.items():
            with self.subTest(line):
                got = self.probe(line)
                self.assertEqual(len(got), 1, got)
                path = line.split("=", 1)[1].split(":")[0]
                self.assertEqual(got[0], "agentos-boot-report.service: %s, which the box resolves when the unit starts, "
                                 "so a link to it is held to the link rules (#5154): a link to %s, through %s, under a "
                                 "box mount, which %s line %d makes %s on the box; the line decides who can write it "
                                 "(#5191) (D-154)" % (line, path, d, tmpf, n, what))
        # A tree link through such a directory is held the same way.
        (self.root / "srv").mkdir(exist_ok=True)
        (self.root / "srv/t").symlink_to("/run/svc/y")
        self.assertIn("srv/t: a link to /run/svc/y, through /run/svc, under a box mount, which %s line 3 makes mode "
                      "0755 for svc:svc on the box; the line decides who can write it (#5191)" % tmpf,
                      "\n".join(check.violations(self.root)))
        (self.root / "srv/t").unlink()
        # Security on #5584: a specifier the check does not expand (%u is root, %U 0, %o debian, %a the architecture;
        # %A and %B are empty on trixie and drop a component) is refused whole, under a box mount or in the tree,
        # and so is one in a link's target; the machine and boot IDs are a glob component.
        for line, spec in (("d /run/%u 0755 svc svc -", "%u"), ("d /run/%U 0755 svc svc -", "%U"),
                           ("d /run/%o 0755 svc svc -", "%o"), ("d /run/%a 0755 svc svc -", "%a"),
                           ("d /run/%A/q 0755 svc svc -", "%A"), ("d /run/q%B 0755 svc svc -", "%B"),
                           ("d /srv/%u 0755 svc svc -", "%u"), ("d /run/q%%%u 0755 root root -", "%u"),
                           ("d /run/q% 0755 root root -", "%"), ("d /run/\\x25u 0755 svc svc -", "%u"),
                           ("L /run/lk2 - - - - /srv/%u", "%u"), ("z /srv/%g 0755 root root -", "%g")):
            with self.subTest(line):
                write(self.root, "usr/lib/tmpfiles.d/zz-probe.conf", stock + line + "\n")
                self.assertIn("usr/lib/tmpfiles.d/zz-probe.conf: line 3: %s; a specifier the tree check does not "
                              "expand (%s), so it cannot tell what the line names; write the path without it (#5191)"
                              % (line, spec), check.violations(self.root))
        write(self.root, "usr/lib/tmpfiles.d/zz-probe.conf", stock + "d /run/%m 0755 svc svc -\nd /run/q%%u 0755 root root -\n")
        self.assertEqual([v for v in check.violations(self.root) if "#5191" in v and "tmpfiles.allow" not in v], [])
        got = self.probe("BindReadOnlyPaths=/run/0123abcd/y:/z")
        self.assertEqual(len(got), 1, got)
        self.assertIn("through /run/0123abcd, under a box mount, which %s line 3 makes mode 0755 for svc:svc" % tmpf,
                      got[0])
        # L3 on #5584: a link a tmpfiles.d L line makes under a box mount is not a step of its own way, so the tree's
        # copy of it (Debian's run/shm, once tmpfiles has run) is not refused by its own line.
        write(self.root, "usr/lib/tmpfiles.d/zz-probe.conf", stock + "L /run/a - - - - /dev/b\n")
        (self.root / "run").mkdir(exist_ok=True)
        (self.root / "run/a").symlink_to("/dev/b")
        self.assertEqual([v for v in check.violations(self.root) if "#5191" in v], [])
        (self.root / "run/a").unlink()
        # A root-owned line, and the stock L /var/run line, leave /run's steps root's.
        write(self.root, "usr/lib/tmpfiles.d/zz-probe.conf", stock)
        for line in ("BindReadOnlyPaths=/run/r/y:/z", "ReadOnlyPaths=/var/run/r/y", "BindReadOnlyPaths=/run/svc/y:/z"):
            with self.subTest(line):
                self.assertEqual(self.probe(line), [])
        # (The probe file itself is off tmpfiles.allow; nothing else is refused.)
        self.assertEqual([v for v in check.violations(self.root) if "tmpfiles.allow" not in v], [])

    def test_a_path_through_a_stock_service_users_directory_is_refused(self):
        # #5167: systemd makes each *Directory= a unit file names, stock or ours, so systemd-resolved's user can
        # plant a link in /run/systemd/resolve, which /etc/resolv.conf names, and the binding unit reads where
        # it leads on its next start.
        probes = {"BindReadOnlyPaths=/etc/resolv.conf:/x": "/run/systemd/resolve",
                  "BindReadOnlyPaths=/run/systemd/netif/x:/y": "/run/systemd/netif",
                  "EnvironmentFile=/var/run/systemd/resolve/x": "/run/systemd/resolve",
                  "ReadOnlyPaths=/var/lib/systemd/timesync/x": "/var/lib/systemd/timesync",
                  "LoadCredential=c:/run/systemd/timesync/c": "/run/systemd/timesync"}
        for line in probes:
            with self.subTest(line):
                self.assertEqual(self.probe(line), [])
        write(self.root, SYSTEM + "systemd-resolved.service",
              "[Service]\nRuntimeDirectory=systemd/resolve\nRuntimeDirectoryPreserve=yes\nUser=systemd-resolve\n")
        write(self.root, SYSTEM + "systemd-networkd.service", "[Service]\nRuntimeDirectory=systemd/netif\nUser=systemd-network\n")
        write(self.root, SYSTEM + "systemd-timesyncd.service",
              "[Service]\nRuntimeDirectory=systemd/timesync\nStateDirectory=systemd/timesync\nUser=systemd-timesync\n")
        self.assertEqual(self.probe("BindReadOnlyPaths=/etc/resolv.conf:/x"), [
            "agentos-boot-report.service: BindReadOnlyPaths=/etc/resolv.conf:/x, which the box resolves when the unit "
            "starts, so a link to it is held to the link rules (#5154): a link to /etc/resolv.conf, inside "
            "/run/systemd/resolve, a directory systemd makes for a unit at runtime (RuntimeDirectory= in "
            "usr/lib/systemd/system/systemd-resolved.service); that unit's user would decide what it reads (#5167) "
            "(D-154)"])
        for line, d in probes.items():
            with self.subTest(line):
                got = self.probe(line)
                self.assertEqual(len(got), 1, got)
                self.assertIn(", inside %s, a directory systemd makes for a unit at runtime (" % d, got[0])
        # The directory itself, and root's /run/systemd above it, are not on the way; the stock tree passes.
        for line in ("BindReadOnlyPaths=/run/systemd/resolve:/x", "BindReadOnlyPaths=/run/systemd/notify:/x"):
            with self.subTest(line):
                self.assertEqual(self.probe(line), [])
        self.assertEqual(check.violations(self.root), [])

    def place(self, files):
        """Write FILES ({tree path: text, or ("link", target)}) and give back what removes them again."""
        made = []
        for rel, what in files.items():
            if isinstance(what, tuple):
                (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
                (self.root / rel).symlink_to(what[1])
                made.append(self.root / rel)
            else:
                made.append(write(self.root, rel, what))

        def remove():
            for f in reversed(made):
                f.unlink()
        return remove

    def test_gpt_auto_mounts_are_judged_by_the_partition_types(self):
        # #5474: systemd-gpt-auto-generator mounts from the disk's partition types, and no unit or fstab line names
        # the mount. A repart definition (the build's mkosi.repart or the tree's repart.d) whose Type= would mount
        # on, over or under a protected or box-mount path is refused; so is a Type= the table cannot place.
        repart = "usr/lib/repart.d/"

        def definition(t, name="60-x.conf"):
            return {repart + name: "[Partition]\nType=%s\n" % t}
        self.assertEqual(check.gpt_auto_violations(self.root), [])
        self.assertEqual(sorted(check.gpt_auto_mounts(self.root)[0]), [("boot",), ("efi",)])
        for t in ("home", "var", "tmp", "HOME"):
            with self.subTest(t=t):
                remove = self.place(definition(t))
                try:
                    got = check.gpt_auto_violations(self.root)
                    self.assertEqual(len(got), 1, got)
                    self.assertTrue(got[0].startswith("60-x.conf: Type=%s: systemd-gpt-auto-generator mounts it at /" % t)
                                    and got[0].endswith("(#5474)"), got)
                finally:
                    remove()
        # A path on the box's own mounts: no real type reaches one, so plant the table entries.
        for m, hit in (("run", "run"), ("tmp", "tmp"), ("dev", "dev"), ("proc/x", "proc"), ("run/lock", "run"),
                       ("home/u", "home")):
            with self.subTest(m=m), unittest.mock.patch.dict(check.GPT_AUTO_MOUNTS, {"zz": (m,)}):
                remove = self.place(definition("zz"))
                try:
                    got = check.gpt_auto_violations(self.root)
                    self.assertEqual(len(got), 1, got)
                    self.assertIn("at /%s, which holds or covers /%s," % (m, hit), got[0])
                    self.assertIn("drop the partition", got[0])
                finally:
                    remove()
        # Beside the protected paths, and the types the image ships, pass; a type or spelling the table lacks does not.
        for t in ("srv", "xbootldr", "esp", "usr", "root", "usr-verity", "root-verity", "usr-verity-sig", "root-verity-sig"):
            with self.subTest(t=t):
                remove = self.place(definition(t))
                try:
                    self.assertEqual(check.gpt_auto_violations(self.root), [])
                finally:
                    remove()
        for body, text in (("[Partition]\nType=linux-generic\n", "Type=linux-generic is not one gpt-auto-generator's mounts"),
                           ("[Partition]\nType=933ac7e1-2eb4-4f13-b844-0e14e2aef915\n", "is not one gpt-auto-generator's mounts"),
                           ("[Partition]\nLabel=x\n", "60-x.conf: has no Type= line;"),
                           ("[Partition]\nType=home\nType=root\n", "60-x.conf: has 2 Type= lines;")):
            with self.subTest(body=body):
                remove = self.place({repart + "60-x.conf": body})
                try:
                    got = check.gpt_auto_violations(self.root)
                    self.assertEqual(len(got), 1, got)
                    self.assertIn(text, got[0])
                    self.assertNotIn("Type=None", got[0])
                finally:
                    remove()
        # A file the check cannot read names that, not a Type=.
        remove = self.place(definition("root"))
        try:
            with unittest.mock.patch.object(check.Conf, "content", side_effect=OSError(13, "Permission denied")):
                got = check.gpt_auto_violations(self.root)
            self.assertTrue(got and all("could not be read (Permission denied), so the mounts" in g and "Type=" not in g
                                        for g in got), got)
        finally:
            remove()
        # systemd-repart reads each of the tree's definition directories, and each type has its own mount points.
        for d in ("etc/repart.d/", "usr/local/lib/repart.d/", "usr/lib/repart.d/"):
            with self.subTest(d=d):
                remove = self.place({d + "60-x.conf": "[Partition]\nType=home\n"})
                try:
                    self.assertEqual(len(check.gpt_auto_violations(self.root)), 1)
                finally:
                    remove()
        with unittest.mock.patch.object(check, "repart_build", return_value=None):
            for t, want in (("xbootldr", {("boot",): ["60-x.conf"]}), ("srv", {("srv",): ["60-x.conf"]}),
                            ("esp", {("boot",): ["60-x.conf"], ("efi",): ["60-x.conf"]}), ("usr", {}),
                            ("root", {}), ("usr-verity", {}), ("usr-verity-sig", {}), ("root-verity", {}),
                            ("root-verity-sig", {})):
                with self.subTest(t=t):
                    remove = self.place(definition(t))
                    try:
                        self.assertEqual(check.gpt_auto_mounts(self.root)[0], want)
                    finally:
                        remove()
        self.assertEqual(sorted(check.GPT_AUTO_MOUNTS), sorted(
            ["esp", "xbootldr", "home", "srv", "var", "tmp", "usr", "root", "root-verity", "root-verity-sig",
             "usr-verity", "usr-verity-sig"]))
        # The build's own definitions count too, and violations() carries the refusal.
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "mkosi.repart").mkdir()
            (pathlib.Path(d) / "mkosi.repart/10-v.conf").write_text("[Partition]\nType=var\n")
            with unittest.mock.patch.object(check, "repart_build", return_value=str(pathlib.Path(d) / "mkosi.repart")):
                self.assertEqual(len(check.gpt_auto_violations(self.root)), 1)
                self.assertTrue([v for v in check.violations(self.root) if "(#5474)" in v])
        # mkosi v24.3 runs the script alone at /work/finalize with the configuration at $SRCDIR: the build's definitions
        # are found there, and a build with none beside the script or under $SRCDIR is refused, not read as empty.
        with tempfile.TemporaryDirectory() as d:
            lone = pathlib.Path(d) / "work"
            lone.mkdir()
            script = lone / "finalize"
            script.write_bytes((MK / "mkosi.finalize").read_bytes())
            loader = importlib.machinery.SourceFileLoader("lone_finalize", str(script))
            lonely = importlib.util.module_from_spec(importlib.util.spec_from_loader("lone_finalize", loader))
            loader.exec_module(lonely)
            lonely.TREE_OWNER, lonely.TREE_GROUP = os.geteuid(), os.getegid()
            with unittest.mock.patch.dict(os.environ):
                os.environ.pop("SRCDIR", None)
                self.assertIsNone(lonely.repart_build())
                got = lonely.gpt_auto_violations(self.root)
                self.assertEqual(len(got), 1, got)
                self.assertIn("mkosi.repart: not beside this script or under $SRCDIR", got[0])
                self.assertEqual(lonely.gpt_auto_mounts(self.root)[0], {})
                os.environ["SRCDIR"] = str(MK)
                self.assertEqual(lonely.repart_build(), str(MK / "mkosi.repart"))
                self.assertEqual(lonely.gpt_auto_violations(self.root), [])
                self.assertEqual(sorted(lonely.gpt_auto_mounts(self.root)[0]), [("boot",), ("efi",)])
        # The build's mkosi.repart is the checkout, not the tree: CI's checkout root is owned by another uid than 0, so
        # holding it to the tree's rules refused every stock definition as unreadable (the first build of #5495). It is
        # read as it is, and only the tree goes through conf_files.
        roots = []
        real = check.conf_files
        with unittest.mock.patch.object(check, "conf_files", side_effect=lambda r, *a, **k: roots.append(r) or real(r, *a, **k)):
            self.assertEqual(check.gpt_auto_violations(self.root), [])
            self.assertEqual(sorted(check.gpt_auto_mounts(self.root)[0]), [("boot",), ("efi",)])
        self.assertEqual({str(r) for r in roots}, {str(self.root)})
        # The build's directory: only *.conf files count (systemd-repart's own suffix), and a directory that cannot be
        # listed is a refusal, not an empty set (Potency bc2e7257).
        with tempfile.TemporaryDirectory() as d:
            build = pathlib.Path(d) / "mkosi.repart"
            build.mkdir()
            (build / "10-esp.conf").write_text("[Partition]\nType=esp\n")
            (build / "20-home.conf.bak").write_text("[Partition]\nType=home\n")
            (build / "30-home.txt").write_text("[Partition]\nType=home\n")
            with unittest.mock.patch.object(check, "repart_build", return_value=str(build)):
                self.assertEqual(check.gpt_auto_violations(self.root), [])
                self.assertEqual(sorted(check.gpt_auto_mounts(self.root)[0]), [("boot",), ("efi",)])
                (build / "20-home.conf").write_text("[Partition]\nType=home\n")
                got = check.gpt_auto_violations(self.root)
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith("20-home.conf: Type=home: "), got)
                real_listdir = os.listdir

                def listdir(p="."):
                    if str(p) == str(build):
                        raise OSError(13, "Permission denied")
                    return real_listdir(p)
                with unittest.mock.patch.object(os, "listdir", listdir):
                    got = check.gpt_auto_violations(self.root)
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith("mkosi.repart: could not be read (Permission denied)"), got)
        # A definition systemd fails to parse (a bad section header) is refused as unreadable, in the tree or the build.
        remove = self.place({"usr/lib/repart.d/60-x.conf": "[Partition\nType=root\n"})
        try:
            got = check.gpt_auto_violations(self.root)
            self.assertEqual(len(got), 1, got)
            self.assertTrue(got[0].startswith("60-x.conf: could not be read ("), got)
        finally:
            remove()
        with tempfile.TemporaryDirectory() as d:
            build = pathlib.Path(d) / "mkosi.repart"
            build.mkdir()
            (build / "10-bad.conf").write_text("[Partition\nType=root\n")
            with unittest.mock.patch.object(check, "repart_build", return_value=str(build)):
                got = check.gpt_auto_violations(self.root)
                self.assertEqual(len(got), 1, got)
                self.assertTrue(got[0].startswith("10-bad.conf: could not be read ("), got)
        # systemd-repart also reads /run/repart.d, which the box mounts: a tree entry there is refused.
        remove = self.place({"run/repart.d/60-x.conf": "[Partition]\nType=home\n"})
        try:
            got = check.gpt_auto_violations(self.root)
            self.assertEqual(len(got), 1, got)
            self.assertTrue(got[0].startswith("run/repart.d: systemd-repart reads definitions here"), got)
        finally:
            remove()
        # A mount the tree check does not read hides the tree below it, so a unit's path there is refused as for a
        # unit's own mount (#5400); the /usr slot is this tree, so a path below /usr is not.
        sock = lambda path: {SYSTEM + "s.socket": "[Socket]\nListenStream=%s\n" % path}
        where = "ListenStream= in %ss.socket" % SYSTEM
        for t, path, hidden in (("srv", "/srv/s", "srv"), ("esp", "/boot/s", "boot"), ("esp", "/efi/s", "efi"),
                                ("usr", "/usr/s", None), ("srv", "/srv2/s", None), ("srv", "/srv", None)):
            with self.subTest(t=t, path=path):
                remove = self.place(dict(definition(t), **sock(path)))
                try:
                    got = [g for g in check.inside_refusals(self.root) if g.startswith(where)]
                    if hidden is None:
                        self.assertEqual(got, [])
                    else:
                        self.assertEqual(len(got), 1, got)
                        self.assertIn("is below /%s, where a unit, etc/fstab or gpt-auto mounts" % hidden, got[0])
                finally:
                    remove()

    def test_every_directory_a_unit_file_names_counts(self):
        # #5167 re-plan: every file in the unit directories, and every link's target, counts whatever names,
        # aliases, precedence or users systemd resolves, so each repro of #5192's four fix-lists is refused
        # under one rule, with no User= line needed.
        etc = "etc/systemd/system/"
        if not (self.root / "lib").is_symlink():
            (self.root / "lib").symlink_to("usr/lib")
        cases = {
            # Security 1 and L3 1 (round 1): drop-ins split across a unit and its alias, or a template alias.
            "alias split": ({SYSTEM + "a.service": "[Service]\nExecStart=/x\n",
                             etc + "b.service": ("link", "/usr/lib/systemd/system/a.service"),
                             etc + "b.service.d/d.conf": "[Service]\nRuntimeDirectory=adir\n"}, "run/adir"),
            "template alias": ({SYSTEM + "t@.service": "[Service]\nExecStart=/x\n", etc + "v@.service": ("link", "/usr/lib/systemd/system/t@.service"),
                                etc + "v@.service.d/d.conf": "[Service]\nStateDirectory=vdir\n"}, "var/lib/vdir"),
            # Security 2 (round 1): a root unit whose mode lets anyone write.
            "root 0777": ({SYSTEM + "w.service": "[Service]\nRuntimeDirectory=wdir\nRuntimeDirectoryMode=0777\n"}, "run/wdir"),
            "root 1777": ({SYSTEM + "w2.service": "[Service]\nStateDirectory=w2dir\nStateDirectoryMode=1777\n"},
                          "var/lib/w2dir"),
            # Rounds 2 and 3: /etc shadowing the alias's target, and a /lib linked unit.
            "etc shadow": ({SYSTEM + "o.service": "[Service]\nExecStart=/x\n", etc + "o.service": "[Service]\nExecStart=/x\n",
                            etc + "ob.service": ("link", "/usr/lib/systemd/system/o.service"),
                            etc + "ob.service.d/d.conf": "[Service]\nRuntimeDirectory=odir\n"}, "run/odir"),
            "lib linked": ({SYSTEM + "la.service": "[Service]\nRuntimeDirectory=libdir\n",
                            etc + "la.service": "[Service]\nExecStart=/x\n",
                            etc + "lb.service": ("link", "/lib/systemd/system/la.service")}, "run/libdir"),
            # Round 3: links systemd rejects as aliases, so it runs the name's next file.
            "plain to template": ({SYSTEM + "x.service": "[Service]\nRuntimeDirectory=xdir\n",
                                   SYSTEM + "y@.service": "[Service]\nExecStart=/x\n",
                                   etc + "x.service": ("link", "/usr/lib/systemd/system/y@.service")}, "run/xdir"),
            "plain to instance": ({SYSTEM + "x2.service": "[Service]\nStateDirectory=x2dir\n",
                                   SYSTEM + "y@.service": "[Service]\nExecStart=/x\n", SYSTEM + "y@i.service": ("link", "y@.service"),
                                   etc + "x2.service": ("link", "/usr/lib/systemd/system/y@i.service")}, "var/lib/x2dir"),
            "template to instance": ({SYSTEM + "z@.service": "[Service]\nStateDirectory=zdir\n",
                                      SYSTEM + "y@.service": "[Service]\nExecStart=/x\n",
                                      SYSTEM + "y@i.service": ("link", "y@.service"),
                                      etc + "z@.service": ("link", "/usr/lib/systemd/system/y@i.service")}, "var/lib/zdir"),
            "mismatched instances": ({SYSTEM + "m@.service": "[Service]\nCacheDirectory=mdir\n",
                                      SYSTEM + "y@.service": "[Service]\nExecStart=/x\n",
                                      SYSTEM + "y@b.service": ("link", "y@.service"),
                                      etc + "m@a.service": ("link", "/usr/lib/systemd/system/y@b.service")}, "var/cache/mdir"),
            "hidden": ({SYSTEM + ".h.service": "[Service]\nLogsDirectory=hdir\n"}, "var/log/hdir"),
            "backup": ({SYSTEM + "h.service~": "[Service]\nLogsDirectory=bdir\n"}, "var/log/bdir"),
            # Monotone: a shadowed file, a masked unit's file, a drop-in with no fragment, another section, a reset.
            "shadowed": ({SYSTEM + "s.service": "[Service]\nRuntimeDirectory=sdir\n", etc + "s.service": "[Service]\nExecStart=/x\n"},
                         "run/sdir"),
            "masked": ({SYSTEM + "mk.service": "[Service]\nStateDirectory=mkdir\n", etc + "mk.service": ("link", "/dev/null")},
                       "var/lib/mkdir"),
            "no fragment": ({etc + "nf.service.d/d.conf": "[Service]\nRuntimeDirectory=nfdir\n"}, "run/nfdir"),
            "unit section": ({SYSTEM + "un.service": "[Unit]\nRuntimeDirectory=undir\n"}, "run/undir"),
            "reset": ({SYSTEM + "rs.service": "[Service]\nRuntimeDirectory=rdir\nRuntimeDirectory=\n"}, "run/rdir"),
            "wants link": ({SYSTEM + "multi-user.target.wants/q.service": ("link", "/srv/q.service"),
                            "srv/q.service": "[Service]\nRuntimeDirectory=qdir\n"}, "run/qdir"),
            "configuration": ({SYSTEM + "cf.service": "[Service]\nConfigurationDirectory=cdir\n"}, "etc/cdir"),
            # Parse: each word, both sides of a:b, nested paths, a tab.
            "colon": ({SYSTEM + "c1.service": "[Service]\nStateDirectory=c1 c1b:c1link\n"}, "var/lib/c1link"),
            "nested": ({SYSTEM + "c2.service": "[Service]\nCacheDirectory=./c2//n/\n"}, "var/cache/c2/n"),
            "tab": ({SYSTEM + "sp.service": "[Service]\nRuntimeDirectory=sp1\tsp2\n"}, "run/sp2"),
        }
        base, err = check.unit_made_dirs(self.root)
        self.assertEqual(err, [])
        for name, (files, d) in cases.items():
            with self.subTest(name):
                self.assertNotIn(d, base)
                remove = self.place(files)
                try:
                    got, err = check.unit_made_dirs(self.root)
                    self.assertEqual(err, [])
                    self.assertIn(d, got)
                    seen = d
                    probe = self.probe("ReadOnlyPaths=/%s/x" % seen)
                    self.assertEqual(len(probe), 1, probe)
                    self.assertIn(", inside /%s, a directory systemd makes for a unit at runtime (" % seen, probe[0])
                    # Its dynamic user form counts too, whoever runs the unit; <top>/private itself does not.
                    top = next(t for t in ("var/lib", "var/cache", "var/log", "run", "etc") if seen.startswith(t + "/"))
                    private = "%s/private/%s" % (top, seen[len(top) + 1:])
                    self.assertEqual(check.service_dir(self.root, private), got[d])
                    self.assertIsNone(check.service_dir(self.root, top + "/private"))
                    self.assertIsNone(check.service_dir(self.root, seen + "/deeper"))
                finally:
                    remove()
        # Nothing names a dynamic user's private/ roots on their own.
        for d in ("var/lib/private", "var/cache/private", "var/log/private", "run/private"):
            self.assertNotIn(d, check.SERVICE_DIRS)
        self.assertEqual(check.SERVICE_DIRS, ("home", "run/user", "var/lib/agentos-mail", "var/lib/agentos-camera",
                                              "var/lib/agentos-homekit"))
        # Monotone: with every case in the tree at once, removing any one file or link leaves a subset.
        removes = [self.place({k: v for k, v in files.items() if not (self.root / k).exists()
                               and not (self.root / k).is_symlink()}) for files, _ in cases.values()]
        try:
            full = set(check.unit_made_dirs(self.root)[0])
            self.assertTrue({d for _, d in cases.values()} <= full)
            for f in sorted(p for p in (self.root / "etc/systemd/system").rglob("*") if p.is_symlink() or p.is_file()):
                with self.subTest(remove=str(f)):
                    keep = f.readlink() if f.is_symlink() else f.read_bytes()
                    f.unlink()
                    try:
                        self.assertTrue(set(check.unit_made_dirs(self.root)[0]) <= full)
                    finally:
                        f.symlink_to(keep) if isinstance(keep, pathlib.Path) else f.write_bytes(keep)
        finally:
            for r in reversed(removes):
                r()

    def test_what_a_unit_file_names_that_the_check_cannot_read_is_refused(self):
        # #5167: a link that ends nowhere the tree holds, and a value the check does not model, fail the build.
        etc = "etc/systemd/system/"
        (self.root / "srv").mkdir(exist_ok=True)
        (self.root / "var/tmp").mkdir(parents=True, exist_ok=True)
        write(self.root, "var/tmp/t.service", "[Service]\nRuntimeDirectory=t\n")
        for target in ("/usr/lib/systemd/system/missing.service", "l2.service", "/run/x.service", "/var/tmp/t.service"):
            with self.subTest(target):
                remove = self.place({etc + "l1.service": ("link", target), etc + "l2.service": ("link", "l1.service")})
                try:
                    err = check.unit_made_dirs(self.root)[1]
                    self.assertTrue(err and all(e.startswith(etc) and ": a link to " in e for e in err), err)
                    self.assertIn(err[0], check.violations(self.root))
                finally:
                    remove()
        # A mask is skipped.
        remove = self.place({etc + "mm.service": ("link", "/dev/null")})
        self.assertEqual(check.unit_made_dirs(self.root)[1], [])
        remove()
        # Security 6760938141: a specifier is refused wherever it sits, never expanded (%i may be "", %j ".").
        for text in ("StateDirectory=%i", "StateDirectory=./%i/x", "StateDirectory=a/%i/b", "StateDirectory=a/%I",
                     "RuntimeDirectory=a/%t", "StateDirectory=a/x%%", "StateDirectory=caps/c-%i", "StateDirectory=qc/%i",
                     "LogsDirectory=journal/%m.%i", "RuntimeDirectory=systemd/journal.%j", "CacheDirectory=a*", "CacheDirectory=a/b?",
                     "LogsDirectory=a/[b]", "RuntimeDirectory=\"q\"", "LogsDirectory=a/../b",
                     "CacheDirectory=a\\b", "StateDirectory=/abs", "StateDirectory=ok x:/abs",
                     "RuntimeDirectory=n\u00a0d", "RuntimeDirectory=n\x0bd", "RuntimeDirectory=n\u0085d"):
            with self.subTest(text):
                d = write(self.root, SYSTEM + "x.service", "[Service]\n%s\n" % text)
                try:
                    key, val = text.split("=", 1)
                    self.assertEqual(check.unit_made_dirs(self.root)[1], [
                        "%sx.service: %s=%s: the tree check does not model it; the tree check never passes a unit file "
                        "whose directories it cannot read (#5167); write it as plain directory names under its top (no "
                        "specifier, quote, escape, glob, '..' or leading '/')"
                        % (SYSTEM, key, val if val.isprintable() else repr(val))])
                    self.assertIn(check.unit_made_dirs(self.root)[1][0], check.violations(self.root))
                finally:
                    d.unlink()
        # A value PID 1 acts on that holds a specifier, a quote, a backslash or a byte it does not model is
        # refused whole, wherever it sits in a word (Security 6760938141: %i, %R and %B may expand to "", and
        # systemd unquotes and unescapes words before it makes the path).
        # #5557, #5191: a key off v257's unit file table is told the way onto NAME_ONLY_KEYS, with its parser and the
        # code that uses the value as proof; a key on the table, path keys among them, is not.
        onto = (", or, if %s= never names a host path, add %s to NAME_ONLY_KEYS, quoting as proof its parser in "
                "systemd v257's load-fragment-gperf.gperf.in and the code that uses the value")
        for text in ("ListenStream=%t/x.sock", "Symlinks=/run/a /run/b%i", "Where=/var/lib/'q'",
                     "StandardError=truncate:%S/x", "Symlinks=%i/run/sy", "Symlinks=%R/run/sy", "Symlinks=%B/run/sy",
                     "ListenFIFO=%i/run/sy", 'Symlinks="/run/sy"', "Symlinks='/run/sy'", "Symlinks=\\/run/sy",
                     "Symlinks=/run/s\\x79", "Symlinks=%%%i/run/sy", "ListenStream=/run/a%%b", "Options=size=1%",
                     "Symlinks=%t", "Symlinks=/run/a\x0b/run/sy", "StandardOutput=file:%i/var/lib/so",
                     "StandardOutput=file:%R/var/lib/so",
                     # Security 6762243927, L3 6762274629: a '/' that opens no absolute path is a relative path PID 1
                     # makes from / (What=, overlay dirs), or text the check does not read; a '..' step is not followed.
                     "What=var/lib/w/src", "What=./var/lib/w/src", "What=~/x",
                     "Options=lowerdir=/usr,upperdir=var/lib/w/up,workdir=var/lib/w/wk", "What=/var/lib/a=b/src",
                     "Symlinks=/run/a/../b", "StandardOutput=file:x/var/lib/so"):
            with self.subTest(text):
                d = write(self.root, SYSTEM + "x.socket", "[Socket]\n%s\n" % text)
                try:
                    key, val = text.split("=", 1)
                    got = check.unit_made_paths(self.root)[2]
                    self.assertEqual(len(got), 1, got)
                    self.assertTrue(got[0].startswith("%sx.socket: %s=" % (SYSTEM, key)), got)
                    # #5253: each refusal ends saying what the builder changes. #5547: these keys name host paths,
                    # so the fix offered is a plain path, never PID1_NAMES; #5191 (Lens R1 on #5566): and never the
                    # way onto NAME_ONLY_KEYS, since v257's table holds each with its path parser.
                    self.assertIn(key, check.UNIT_KEYS)
                    self.assertTrue(got[0].endswith(
                        ": the tree check does not model it; the tree check never passes a unit file whose paths it "
                        "cannot read (#5167); write %s= with no specifier, quote, escape or '..' (as plain absolute paths, where it "
                        "names one)"
                        % key), got)
                    self.assertNotIn("PID1_NAMES", got[0])
                    self.assertNotIn("NAME_ONLY_KEYS", got[0])
                    self.assertIn(got[0], check.violations(self.root))
                finally:
                    d.unlink()
        # #5552: the PID1_NAMES remedy is an allow-list. The v257 path keys the old deny-list missed and an invented
        # key get the plain-path fix alone; a name-only key keeps the remedy with its proof bar.
        self.assertEqual(check.NAME_ONLY_KEYS & set(check.PID1_NAMES), set())
        self.assertEqual(check.NAME_ONLY_KEYS & set(check.PID1_READS), set())
        # #5191: the table holds every key the check names, so it was read whole.
        self.assertEqual(len(check.UNIT_KEYS), 484)
        self.assertLessEqual(check.NAME_ONLY_KEYS | set(check.PID1_NAMES) | set(check.PID1_READS)
                             | set(check.UNIT_MADE_DIRS) | set(check.PID1_NAMESPACE_MAKES), check.UNIT_KEYS)
        bar = ("(#5167); write %s= with no specifier, quote, escape or '..' (as plain absolute paths, where it names "
               "one), or, if %s= "
               "never names a host path, add %s to PID1_NAMES, quoting in the change as proof the systemd "
               "source line that shows it (its parser in load-fragment-gperf.gperf.in and the code that uses "
               "the value), not an assertion")
        # #5191: a key on v257's table but off NAME_ONLY_KEYS (the path keys, and Nice=, whose parser
        # config_parse_exec_nice is on the table to be read) gets the plain-path fix alone; only a key off the table
        # gets the way onto NAME_ONLY_KEYS.
        for text, remedy in (("IPIngressFilterPath=%i/x", None), ("IPEgressFilterPath=%i/x", None),
                             ("BPFProgram=%i:/x", None), ("RootHash=%i", None), ("RootHashSignature=%i", None),
                             ("InventedKeyV999=%i", False), ("Nice=%i", None), ("Environment=A=%i", True),
                             ("LogExtraFields=K=%n", True), ("Environment=A=/run/x/../y", True),
                             ("SetCredential=c:a/b", True)):
            with self.subTest(text):
                d = write(self.root, SYSTEM + "x.service", "[Service]\n%s\n" % text)
                try:
                    key = text.split("=", 1)[0]
                    got = check.unit_made_paths(self.root)[2]
                    self.assertEqual(len(got), 1, got)
                    if remedy:
                        self.assertTrue(got[0].endswith(bar % (key, key, key)), got)
                    else:
                        self.assertTrue(got[0].endswith(
                            "(#5167); write %s= with no specifier, quote, escape or '..' (as plain absolute paths, "
                            "where it names one)%s"
                            % (key, "" if remedy is None else onto % (key, key))), got)
                        self.assertNotIn("PID1_NAMES", got[0])
                        self.assertEqual("NAME_ONLY_KEYS" in got[0], remedy is False, got)
                    self.assertIn(got[0], check.violations(self.root))
                finally:
                    d.unlink()
        # Names and numbers (PID1_NAMES) are not read for paths, nor is a literal %% outside a path word
        # (stock tmp.mount's size=50%%); PID 1 only opens a TTYPath=.
        d = write(self.root, SYSTEM + "x@.service", "[Service]\nUser=camdec-%I\nAfter=%i.mount %n.socket\n"
                                                    "TTYPath=/dev/%I\nUtmpIdentifier=%I\nWants=%I\nSlice=user-%i.slice\n"
                                                    "TasksMax=33%\nCPUQuota=25%\nMemoryHigh=80%\nIPAddressAllow=10.0.0.0/8 fc00::/7\n"
                                                    "DeviceAllow=char-/dev/console rw\nWantedBy=sys-subsystem-net-devices-a\\x2db.device\n"
                                                    "[Mount]\nOptions=mode=1777,size=50%%\n")
        try:
            self.assertEqual(check.unit_made_paths(self.root)[2], [])
        finally:
            d.unlink()

    def test_an_install_key_refusal_says_what_it_names(self):
        # #5588 (Security on #5584): the [Install] keys are parsed by systemd v257's install.c (unit_file_load's
        # items[]), not by load-fragment-gperf.gperf.in, which holds them with a NULL parser. Each is pinned with
        # what it names; a refusal on one says that and never offers the way onto NAME_ONLY_KEYS.
        # REQ: DEV-2, HW-1
        # #5596: each description is pinned as a literal here, so a swapped or replaced one fails.
        self.assertEqual(check.INSTALL_KEYS, {
            "Alias": "another name for this unit (systemd also takes a <unit>.wants/ or <unit>.requires/ link, which "
                     "the tree check does not read)",
            "WantedBy": "units whose .wants/ directory systemctl enable links this unit into",
            "RequiredBy": "units whose .requires/ directory systemctl enable links this unit into",
            "UpheldBy": "units whose .upholds/ directory systemctl enable links this unit into",
            "DefaultInstance": "the instance name systemctl enable gives this template",
            "Also": "units systemctl enable enables with this one",
        })
        self.assertLessEqual(set(check.INSTALL_KEYS), check.UNIT_KEYS)
        self.assertEqual(set(check.INSTALL_KEYS) & check.NAME_ONLY_KEYS, set())
        for key, names in check.INSTALL_KEYS.items():
            with self.subTest(key):
                self.assertEqual(check.value_fix(key), "; write %s= as plain names, with no specifier, quote, escape "
                                 "or '/': it names %s, never a host path (systemd v257's install.c; PID 1 ignores "
                                 "it)" % (key, names))
                self.assertNotIn("NAME_ONLY_KEYS", check.value_fix(key))
                self.assertNotIn("PID1_NAMES", check.value_fix(key))
        # #5596: the Alias= text says why its slash form is refused rather than describing it as allowed.
        self.assertTrue(check.value_fix("Alias").startswith(
            "; write Alias= as plain names, with no specifier, quote, escape or '/': it names another name for this "
            "unit (systemd also takes a <unit>.wants/ or <unit>.requires/ link, which the tree check does not read), "
            "never a host path"))
        # End to end: the keys PID 1 does not take as names are refused when the check cannot read them, with
        # that text, wherever in [Install] they sit.
        for text in ("Alias=%p-x.service", "Alias=x.wants/y.service", "Alias='y.service'",
                     "DefaultInstance=%H", "DefaultInstance=a\\x2db"):
            with self.subTest(text):
                d = write(self.root, SYSTEM + "x@.service", "[Service]\nExecStart=/bin/true\n[Install]\n%s\n" % text)
                try:
                    key = text.split("=", 1)[0]
                    got = check.unit_made_paths(self.root)[2]
                    self.assertEqual(len(got), 1, got)
                    self.assertTrue(got[0].endswith(check.value_fix(key)), got)
                    self.assertIn(check.INSTALL_KEYS[key], got[0])
                    self.assertNotIn("NAME_ONLY_KEYS", got[0])
                    self.assertIn(got[0], check.violations(self.root))
                finally:
                    d.unlink()
        # A key on neither table still gets the route.
        self.assertIn("add InventedKeyV999 to NAME_ONLY_KEYS", check.value_fix("InventedKeyV999"))

    def test_a_unit_made_directorys_way_is_roots_alone(self):
        # #5167 re-plan 2: systemd 257's setup_exec_directory makes the missing steps, then chmods and chowns
        # what it finds at the last step to the unit's user, following a link at any step, the last included.
        # So each step, in both forms, is held to the link rules: the tree holds a directory or nothing there,
        # no tmpfiles.d line may leave anything but a directory at the last step, and no one but root may
        # write or remake a step above it. Each case is one unit (User=nobody unless set) and its tree.
        tmpf = "usr/lib/tmpfiles.d/zz.conf"
        (self.root / "srv/qq").mkdir(parents=True, exist_ok=True)
        # Two tree steps another uid owns, as tree_lstat reports them (CI does not run as root).
        (self.root / "var/lib/owned").mkdir(parents=True, exist_ok=True)
        (self.root / "var/cache/private/dz").mkdir(parents=True, exist_ok=True)
        other, real = check.TREE_OWNER + 1000, check.tree_lstat

        def lstat(root, rel):
            st = real(root, rel)
            if rel not in ("var/lib/owned", "var/cache/private/dz") or st is None:
                return st
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, other) + tuple(st)[5:])
        patcher = unittest.mock.patch.object(check, "tree_lstat", lstat)
        patcher.start()
        self.addCleanup(patcher.stop)
        refused = (
            # Security 6758176175: a tmpfiles.d link at the directory itself, in each form and under /run.
            ("StateDirectory=qq", {tmpf: "L /var/lib/qq - - - - /srv/qq\n"}, "/var/lib/qq", "where " + tmpf),
            ("StateDirectory=dq\nDynamicUser=yes", {tmpf: "L /var/lib/private/dq - - - - /srv/qq\n"},
             "/var/lib/private/dq", "where " + tmpf),
            ("RuntimeDirectory=rq", {tmpf: "L /run/rq - - - - /srv/qq\n"}, "/run/rq", "where " + tmpf),
            # Anything else that is not a directory: a device node, a copy, a file; a specifier the box expands;
            # a template's directory.
            ("StateDirectory=cq", {tmpf: "c /var/lib/cq 0600 - - - 8:0\n"}, "/var/lib/cq", "where " + tmpf),
            ("StateDirectory=cq", {tmpf: "b /var/lib/cq 0600 - - - 8:0\n"}, "/var/lib/cq", "where " + tmpf),
            ("StateDirectory=cq", {tmpf: "p /var/lib/cq 0600 - - -\n"}, "/var/lib/cq", "where " + tmpf),
            # A line that reaches the directory through a link the tree holds.
            ("StateDirectory=cq", {"srv/al": ("link", "/var/lib"), tmpf: "f /srv/al/cq 0644 - - -\n"}, "/var/lib/cq",
             "where " + tmpf),
            ("StateDirectory=cq", {tmpf: "C /var/lib/cq - - - - /srv/qq\n"}, "/var/lib/cq", "where " + tmpf),
            ("StateDirectory=cq", {tmpf: "f /var/lib/cq 0644 - - -\n"}, "/var/lib/cq", "where " + tmpf),
            ("StateDirectory=cq", {tmpf: "L /var/lib/c%Hq - - - - /srv/qq\n"}, "/var/lib/cq", "where " + tmpf),
            # A step above: a tmpfiles.d link, or a /run step made for another user.
            ("StateDirectory=pq/b", {tmpf: "L /var/lib/pq - - - - /srv/qq\n"}, "/var/lib/pq/b", "makes a link"),
            ("RuntimeDirectory=sq/x", {tmpf: "L /run/sq - - - - /srv/qq\n"}, "/run/sq/x", "makes a link"),
            ("RuntimeDirectory=sq/x", {tmpf: "d /run/sq 0755 nobody - -\n"}, "/run/sq/x", "for nobody:-"),
            # The tree: a link or a file at the last step or above, in either form.
            ("StateDirectory=foo", {"var/lib/foo": ("link", "/srv/qq")}, "/var/lib/foo", "in the tree (/var/lib/foo)"),
            ("StateDirectory=foo", {"var/lib/foo": ""}, "/var/lib/foo", "in the tree (/var/lib/foo)"),
            ("StateDirectory=pa/b", {"var/lib/pa": ("link", "/srv/qq")}, "/var/lib/pa/b", "a link or a file in the tree"),
            ("CacheDirectory=foo", {"var/cache/private/foo": ("link", "/srv/qq")}, "/var/cache/private/foo",
             "in the tree (/var/cache/private/foo)"),
            ("RuntimeDirectory=r/s", {"run/private/r": ("link", "/srv/qq")}, "/run/private/r/s", "in the tree"),
            # A step another user can write: a tree step another uid owns (also below <top>/private), a
            # world-writable step, a service directory, another unit's directory.
            ("StateDirectory=owned/x", {}, "/var/lib/owned/x", "through /var/lib/owned, which uid %d owns" % other),
            ("CacheDirectory=dz/x", {}, "/var/cache/private/dz/x",
             "through /var/cache/private/dz, which uid %d owns" % other),
            ("RuntimeDirectory=lock/x", {}, "/run/lock/x", "inside /run/lock, which anyone"),
            ("StateDirectory=agentos-mail/x", {}, "/var/lib/agentos-mail/x", "inside /var/lib/agentos-mail, which anyone"),
            ("StateDirectory=na/b", {SYSTEM + "na.service": "[Service]\nStateDirectory=na\nUser=ua\n"}, "/var/lib/na/b",
             "inside /var/lib/na, a directory systemd makes for a unit at runtime (StateDirectory= in %sna.service)" % SYSTEM),
            # Security 6759084501: what PID 1 itself makes for other settings (umask 0): a path unit's directory
            # at a step, a socket's parents with a loose DirectoryMode=, a socket or its Symlinks= at the
            # directory, a mount point at a step (with DirectoryMode=0777), and a mount below the directory.
            ("RuntimeDirectory=pp/x", {SYSTEM + "p.path": "[Path]\nDirectoryNotEmpty=/run/pp\nMakeDirectory=yes\n"
                                                         "DirectoryMode=0777\n"}, "/run/pp/x", "where PID 1 may make, link or mount /run/pp"),
            ("RuntimeDirectory=ss/b", {SYSTEM + "s.socket": "[Socket]\nListenStream=/run/ss/a/sock\nDirectoryMode=0777\n"},
             "/run/ss/b", "below a step PID 1 may make for anyone to write (for /run/ss/a/sock, ListenStream= in %ss.socket" % SYSTEM),
            # The same under /run with the tree holding the step: the box's tmpfs hides it, so PID 1 makes it.
            ("RuntimeDirectory=ss/b", {"run/ss/keep": "", SYSTEM + "s.socket": "[Socket]\nListenStream=/run/ss/a/sock\n"
                                                                              "DirectoryMode=0777\n"},
             "/run/ss/b", "below a step PID 1 may make for anyone to write (for /run/ss/a/sock, ListenStream= in %ss.socket" % SYSTEM),
            ("RuntimeDirectory=sy", {SYSTEM + "s.socket": "[Socket]\nListenStream=/run/x.sock\nSymlinks=/run/sy\n"},
             "/run/sy", "where PID 1 may make, link or mount /run/sy (Symlinks= in %ss.socket)" % SYSTEM),
            ("RuntimeDirectory=sy", {SYSTEM + "s.socket": "[Socket]\nListenFIFO=/run/sy\n"}, "/run/sy",
             "where PID 1 may make, link or mount /run/sy (ListenFIFO="),
            ("StateDirectory=mm/x", {SYSTEM + "var-lib-mm.mount": "[Mount]\nWhat=tmpfs\nDirectoryMode=0777\n"},
             "/var/lib/mm/x", "where PID 1 may make, link or mount /var/lib/mm (the name of %svar-lib-mm.mount)" % SYSTEM),
            ("StateDirectory=mq/e", {SYSTEM + "m.mount": "[Mount]\nWhat=tmpfs\nWhere=/var/lib/mq/d\nDirectoryMode=0777\n"},
             "/var/lib/mq/e", "below a step PID 1 may make for anyone to write (for /var/lib/mq/d, Where= in %sm.mount" % SYSTEM),
            ("StateDirectory=mb", {SYSTEM + "m.mount": "[Mount]\nWhat=/dev/sda\nWhere=/var/lib/mb/in\n"}, "/var/lib/mb",
             "above /var/lib/mb/in, which is mounted (Where= in %sm.mount) and the chown descends into" % SYSTEM),
            # Security 6759651094: a loose DirectoryMode= counts from any unit file (systemd merges drop-ins: the
            # unit's own, and the type-wide socket.d/ and path.d/), and any setting off PID1_READS counts by
            # default, StandardOutput=file: among them.
            ("StateDirectory=sd/x", {SYSTEM + "sd.socket": "[Socket]\nListenStream=/var/lib/sd/sock\n",
                                     SYSTEM + "sd.socket.d/m.conf": "[Socket]\nDirectoryMode=0777\n"},
             "/var/lib/sd/x", "below a step PID 1 may make for anyone to write (for /var/lib/sd/sock, ListenStream="),
            ("StateDirectory=sd/x", {SYSTEM + "sd.socket": "[Socket]\nListenStream=/var/lib/sd/sock\n",
                                     "etc/systemd/system/socket.d/m.conf": "[Socket]\nDirectoryMode=0777\n"},
             "/var/lib/sd/x", "below a step PID 1 may make for anyone to write (for /var/lib/sd/sock, ListenStream="),
            # A mode the check cannot read counts as one others can write.
            ("StateDirectory=sd/x", {SYSTEM + "sd.socket": "[Socket]\nListenStream=/var/lib/sd/sock\nDirectoryMode=0o770\n"},
             "/var/lib/sd/x", "below a step PID 1 may make for anyone to write (for /var/lib/sd/sock, ListenStream="),
            ("StateDirectory=pp/x", {SYSTEM + "pp.path": "[Path]\nDirectoryNotEmpty=/var/lib/pp/w\nMakeDirectory=yes\n",
                                     SYSTEM + "pp.path.d/m.conf": "[Path]\nDirectoryMode=0777\n"},
             "/var/lib/pp/x", "below a step PID 1 may make for anyone to write (for /var/lib/pp/w, DirectoryNotEmpty="),
            # L3 6761389633: PID 1 makes a bind mount's source with the unit's DirectoryMode= (mount_enter_mounting).
            ("StateDirectory=w/x", {SYSTEM + "srv-m.mount": "[Mount]\nWhat=/var/lib/w/src\nWhere=/srv/m\nOptions=bind\n"
                                                            "DirectoryMode=0777\n"},
             "/var/lib/w/x", "below a step PID 1 may make for anyone to write (for /var/lib/w/src, What= in %ssrv-m.mount"
             % SYSTEM),
            # An overlay's upperdir= is made too; a word holding ',' counts cut there (mount options).
            ("StateDirectory=ov", {SYSTEM + "srv-o.mount": "[Mount]\nWhat=overlay\n"
                                                           "Options=lowerdir=/usr,upperdir=/var/lib/ov,workdir=/srv/w\n"},
             "/var/lib/ov", "where PID 1 may make, link or mount /var/lib/ov (Options= in %ssrv-o.mount)" % SYSTEM),
            # What= is not split at '=' or ':', so a path word also counts run on to the next whitespace.
            ("StateDirectory=eq=x", {SYSTEM + "srv-e.mount": "[Mount]\nWhat=/var/lib/eq=x\nWhere=/srv/e\nOptions=bind\n"},
             "/var/lib/eq=x", "where PID 1 may make, link or mount /var/lib/eq=x (What= in %ssrv-e.mount)" % SYSTEM),
            # PID 1 follows a link on the way it makes (mkdir_p_label), so a path counts as the tree resolves it too.
            ("StateDirectory=w/x", {"srv/l": ("link", "/var/lib"),
                                    SYSTEM + "srv-m.mount": "[Mount]\nWhat=/srv/l/w/src\nWhere=/srv/m\nOptions=bind\n"
                                                            "DirectoryMode=0777\n"},
             "/var/lib/w/x", "below a step PID 1 may make for anyone to write (for /var/lib/w/src, What= in %ssrv-m.mount"
             % SYSTEM),
            ("StateDirectory=so", {SYSTEM + "so.service": "[Service]\nStandardOutput=file:/var/lib/so\n"}, "/var/lib/so",
             "where PID 1 may make, link or mount /var/lib/so (StandardOutput= in %sso.service)" % SYSTEM),
            # A namespace mount point is made only by root, 0755, so it may sit above the directory, not at it.
            ("StateDirectory=bp", {SYSTEM + "b.service": "[Service]\nBindReadOnlyPaths=/etc/hostname:/var/lib/bp\n"},
             "/var/lib/bp", "where PID 1 may make, link or mount /var/lib/bp (BindReadOnlyPaths= in %sb.service)" % SYSTEM),
            # tmpfiles.d gives stock /var/log/journal a group (why mkosi.conf removes journald@'s units).
            ("LogsDirectory=journal/x", {tmpf: "z /var/log/journal 2755 root systemd-journal - -\n"},
             "/var/log/journal/x", "for root:systemd-journal"),
        )
        wired = ("where " + tmpf, "in the tree (/var/lib/foo)", "makes a link",
                 "where PID 1 may make, link or mount /run/sy (Symlinks= in %ss.socket)" % SYSTEM)
        for unit, files, made, why in refused:
            with self.subTest(unit=unit, files=files):
                name = "q.service"
                remove = self.place(dict(files, **{SYSTEM + name: "[Service]\n%s\n%s" % (
                    unit, "" if "User" in unit else "User=nobody\n")}))
                try:
                    # A specifier the box expands (%H) may name any unit's directory, so only this unit's is compared.
                    got = [g for g in check.unit_made_refusals(self.root) if "%" not in files.get(tmpf, "")
                           or g.startswith("%s= in %s%s:" % (unit.split("=")[0], SYSTEM, name))]
                    self.assertEqual(len(got), 1, got)
                    self.assertTrue(got[0].startswith("%s= in %s%s: %s, which systemd makes and hands to the unit's "
                                                      "user following any link on its way, " % (
                                                          unit.split("=")[0], SYSTEM, name, made)), got)
                    self.assertIn(why, got[0])
                    self.assertTrue(got[0].endswith(" (#5167)"), got)
                    if why in wired:  # one case per clause through the whole check; the rest by the rule alone
                        self.assertIn(got[0], check.violations(self.root))
                finally:
                    remove()
        passing = (
            # Siblings, one unit's nested steps of its own top, and root's tree steps.
            ("StateDirectory=s1 s2 deep/er\nRuntimeDirectory=r", {}),
            # A root directory line above; another user's directory line at the directory itself (systemd hands
            # it to the unit's user anyway); attribute and ACL lines there; and lines below it.
            ("StateDirectory=rp/x", {tmpf: "d /var/lib/rp 0755 root root -\n"}),
            ("RuntimeDirectory=nd", {tmpf: "d$ /run/nd 0755 nobody nobody -\nd$ /run/nd/links 0755 nobody nobody -\n"}),
            ("StateDirectory=ac", {tmpf: "a+ /var/lib/ac - - - - group:adm:r-x\nh /var/lib/ac - - - - +C\n"
                                         "L /var/lib/ac/x - - - - /srv/qq\n"}),
            # Stock networkd's shape: its own tmpfiles.d lines, under root's /run/systemd.
            ("RuntimeDirectory=systemd/netif",
             {tmpf: "d$ /run/systemd/netif 0755 systemd-network systemd-network -\n"
                    "d$ /run/systemd/netif/links 0755 systemd-network systemd-network -\n"}),
            # A tree directory there.
            ("StateDirectory=foo", {"var/lib/foo/keep": ""}),
            # /run is the box's own mount: the tree's run/ and the stock /var/run link line naming it (by
            # systemd-tmpfiles' /var/run rewrite) do not count against a directory under it.
            ("RuntimeDirectory=systemd/resolve", {"run/keep": "", tmpf: "L /var/run - - - - ../run\n"}),
            # PID 1's own paths below the directory, or beside it with a mode only root can write: stock journald's
            # sockets in /run/systemd/journal, and the shipped sockets' DirectoryMode=0755.
            ("RuntimeDirectory=systemd/journal", {SYSTEM + "j.socket": "[Socket]\nListenStream=/run/systemd/journal/stdout\n"
                                                                       "DirectoryMode=0755\n"}),
            ("RuntimeDirectory=ok", {SYSTEM + "s.socket": "[Socket]\nListenStream=/run/ok2/sock\nDirectoryMode=0777\n"}),
            # A mode only root and the group can write leaves PID 1's parents root's (they are root:root).
            ("RuntimeDirectory=ss/b", {SYSTEM + "s.socket": "[Socket]\nListenStream=/run/ss/a/sock\nDirectoryMode=0775\n"}),
            # Every setting PID 1 only reads (PID1_READS, the Condition/Assert/Exec prefixes) or that holds only
            # names (PID1_NAMES) may name the directory or a step of its way.
            ("StateDirectory=rd", {SYSTEM + "r.service": "[Unit]\nDescription=/var/lib/rd\nDocumentation=file:/var/lib/rd\n"
                                   "RequiresMountsFor=/var/lib/rd\nWantsMountsFor=/var/lib/rd\nConditionPathExists=/var/lib\n"
                                   "AssertPathExists=/var/lib/rd\n[Service]\nEnvironmentFile=-/var/lib/rd\n"
                                   "ReadOnlyPaths=/var/lib/rd\nReadWritePaths=/var/lib\nInaccessiblePaths=/var/lib/rd\n"
                                   "ExecPaths=/var/lib/rd\nNoExecPaths=/var/lib/rd\nTTYPath=/var/lib/rd\n"
                                   "UtmpIdentifier=/var/lib/rd\nExecStart=/var/lib/rd\nExecStartPre=/var/lib/rd\n"
                                   + "".join("%s=/var/lib/rd\n" % k for k in (
                                       "After", "Before", "Wants", "Requires", "Requisite", "BindsTo", "PartOf", "Upholds",
                                       "Conflicts", "OnFailure", "OnSuccess", "PropagatesReloadTo", "ReloadPropagatedFrom",
                                       "PropagatesStopTo", "StopPropagatedFrom", "JoinsNamespaceOf", "WantedBy",
                                       "RequiredBy", "UpheldBy", "Also", "Slice", "User", "Group", "SupplementaryGroups",
                                       "SyslogIdentifier", "ImportCredential", "TasksMax", "CPUQuota", "MemoryMin",
                                       "MemoryLow", "MemoryHigh", "MemoryMax", "MemorySwapMax", "MemoryZSwapMax",
                                       "ManagedOOMMemoryPressureLimit"))}),
            ("StateDirectory=bq/x", {SYSTEM + "b.service": "[Service]\nTemporaryFileSystem=/var/lib/bq:ro\n"
                                                           "BindPaths=/var/lib/bq/x /srv/s:/var/lib/bq/x/y\n"}),
        )
        for unit, files in passing:
            with self.subTest(unit=unit, files=files):
                remove = self.place(dict(files, **{SYSTEM + "q.service": "[Service]\n%s\nUser=nobody\n" % unit}))
                try:
                    self.assertEqual(check.unit_made_refusals(self.root), [])
                finally:
                    remove()
        # Security 6759651094 (c): an etc/fstab mount point below the directory (systemd-fstab-generator).
        fstab = self.root / "etc/fstab"
        kept = fstab.read_text()
        remove = self.place({SYSTEM + "q.service": "[Service]\nStateDirectory=fq\nUser=nobody\n"})
        try:
            fstab.write_text(kept + "tmpfs /var/lib/fq/m tmpfs mode=0755,noexec,nosuid,nodev 0 0\n")
            self.assertEqual(check.unit_made_refusals(self.root), [
                "StateDirectory= in %sq.service: /var/lib/fq, which systemd makes and hands to the unit's user following "
                "any link on its way, above /var/lib/fq/m, which is mounted (etc/fstab) and the chown descends into "
                "(#5167)" % SYSTEM])
            # Security 6760938141: libmount decodes octal escapes (\057 is '/'), so a mount point that is not plain
            # text opening with '/' is refused, not decoded.
            for point in ("/var/lib/fq\\057m", "\\057var/lib/fq/m", "/var/lib/fq\\040m", "var/lib/fq/m", "/var/lib/f\u00e9"):
                with self.subTest(point):
                    line = "tmpfs %s tmpfs mode=0755,noexec,nosuid,nodev 0 0" % point
                    fstab.write_text(kept + line + "\n")
                    want = ("etc/fstab: %s: a line that is not plain text with a mount point opening with '/' and no '..': "
                            "the tree check does not model it; the tree check never passes an fstab line whose paths it "
                            "cannot read (#5167); write the line as plain ASCII with no escape and no '..' step, its mount "
                            "point an absolute path" % line)
                    self.assertEqual(check.unit_made_paths(self.root)[2], [want])
                    self.assertIn(want, check.violations(self.root))
            fstab.write_text(kept + "tmpfs\n")
            self.assertEqual(len(check.unit_made_paths(self.root)[2]), 1)
            # A relative bind source or overlay dir (PID 1 makes it from /), and a '..' step, are refused too.
            # #5253: each refusal ends saying what the builder changes.
            whole = ("cannot read (#5167); write the line as plain ASCII with no escape and no '..' step, its mount point "
                     "an absolute path")
            paths = "cannot read (#5167); write every bind source and option path in it as an absolute path"
            for line, fix in (("/var/lib/f\\040q /srv/b none bind 0 0", whole), ("var/lib/fq /srv/b none bind 0 0", paths),
                              ("overlay /srv/o overlay lowerdir=/usr,upperdir=var/lib/fq,workdir=/srv/w 0 0", paths),
                              ("/var/lib/x/../fq /srv/b none bind 0 0", whole),
                              ("tmpfs /var/lib/x/../fq tmpfs noexec 0 0", whole)):
                with self.subTest(line):
                    fstab.write_text(kept + line + "\n")
                    got = check.unit_made_paths(self.root)[2]
                    self.assertEqual(len(got), 1, got)
                    self.assertTrue(got[0].startswith("etc/fstab: %s: " % line), got)
                    self.assertTrue(got[0].endswith(fix), got)
                    self.assertIn(got[0], check.violations(self.root))
            # A bind source and an overlay dir are paths PID 1 makes (L3 6761389633).
            for line in ("/var/lib/fq /srv/b none bind 0 0", "overlay /srv/o overlay lowerdir=/usr,upperdir=/var/lib/fq,workdir=/srv/w 0 0"):
                with self.subTest(line):
                    fstab.write_text(kept + line + "\n")
                    got = check.unit_made_refusals(self.root)
                    self.assertEqual(len(got), 1, got)
                    self.assertIn("where PID 1 may make, link or mount /var/lib/fq (etc/fstab)", got[0])
        finally:
            fstab.write_text(kept)
            remove()
        # A mount unit's name is read only when it holds no escape (\x2d is '-') and no '..' step.
        for name in ("var-lib-fq\\x2dm.mount", "var-..-lib-fq.mount"):
            remove = self.place({SYSTEM + name: "[Mount]\nWhat=tmpfs\n"})
            try:
                self.assertEqual(check.unit_made_paths(self.root)[2], [
                    "%s%s: a mount unit name with an escape or a '..': the tree check does not model it; the tree "
                    "check never passes a unit file whose paths it cannot read (#5167); mount at a path whose unit name "
                    "needs no escape (steps of letters, digits, ':', '_' and '.', none of them '..')" % (SYSTEM, name)])
            finally:
                remove()

    # REQ: STO-2
    def pid1_held(self):
        """The cases of #5233's tests below. They were one test until CI-keeper-long-pole (#6689), split so
        that SPLIT runs the parts on separate workers; the parts check the same cases with the same assertions."""
        etc, q = "etc/systemd/system/", SYSTEM + "q.service"
        nobody = {q: "[Service]\nRuntimeDirectory=hq\nStateDirectory=hq\nLogsDirectory=hq\nUser=nobody\n"}
        journald = {SYSTEM + "systemd-journald.service": "[Service]\nRuntimeDirectory=systemd/journal\n"
                                                         "RuntimeDirectoryPreserve=yes\n",
                    SYSTEM + "sysinit.target.wants/systemd-journald.service": ("link", "../systemd-journald.service")}
        sock = {SYSTEM + "j.socket": "[Socket]\nListenStream=/run/systemd/journal/stdout\n"}
        jdir = ("systemd makes for a unit and may hand to a user other than root (RuntimeDirectory= in "
                "%ssystemd-journald.service)" % SYSTEM)

        def inside(path, d, owner, where):
            return ("%s: /%s is inside /%s, which %s; PID 1 makes, links, binds or chowns it following any link that "
                    "user puts on its way, so that user decides what PID 1 acts on; name a path only root can write, "
                    "or make the directory in a unit that runs as root (#5233)" % (where, path, d, owner))
        hq = "systemd makes for a unit and may hand to a user other than root (%%s= in %s)" % q
        refused_units = (
            # #5228 Security item 2: a socket node chowned (SocketUser=) inside the unit's runtime directory, and its
            # Symlinks=, OpenFile=, StandardOutput=file: and a FIFO.
            (dict(nobody, **{SYSTEM + "s.socket": "[Socket]\nListenStream=/run/hq/sock\nSocketUser=nobody\n"}),
             "run/hq/sock", "run/hq", hq % "RuntimeDirectory", "ListenStream= in %ss.socket" % SYSTEM),
            (dict(nobody, **{SYSTEM + "s.socket": "[Socket]\nListenStream=/run/x.sock\nSymlinks=/run/hq/l\n"}),
             "run/hq/l", "run/hq", hq % "RuntimeDirectory", "Symlinks= in %ss.socket" % SYSTEM),
            (dict(nobody, **{SYSTEM + "s.socket": "[Socket]\nListenFIFO=/var/lib/hq/fifo\n"}),
             "var/lib/hq/fifo", "var/lib/hq", hq % "StateDirectory", "ListenFIFO= in %ss.socket" % SYSTEM),
            (dict(nobody, **{SYSTEM + "o.service": "[Service]\nOpenFile=/var/lib/hq/f:f\n"}),
             "var/lib/hq/f", "var/lib/hq", hq % "StateDirectory", "OpenFile= in %so.service" % SYSTEM),
            (dict(nobody, **{SYSTEM + "o.service": "[Service]\nStandardOutput=file:/var/log/hq/out\n"}),
             "var/log/hq/out", "var/log/hq", hq % "LogsDirectory", "StandardOutput= in %so.service" % SYSTEM),
            # #5270 Security R2: a namespace mount point below the directory, made following its user's links.
            (dict(nobody, **{SYSTEM + "b.service": "[Service]\nBindReadOnlyPaths=/usr:/var/lib/hq/sub\n"}),
             "var/lib/hq/sub", "var/lib/hq", hq % "StateDirectory", "BindReadOnlyPaths= in %sb.service" % SYSTEM),
            # #5241: an overlay's workdir= is made too.
            (dict(nobody, **{SYSTEM + "srv-o.mount": "[Mount]\nWhat=overlay\n"
                                                      "Options=lowerdir=/usr,upperdir=/srv/u,workdir=/var/lib/hq/w\n"}),
             "var/lib/hq/w", "var/lib/hq", hq % "StateDirectory", "Options= in %ssrv-o.mount" % SYSTEM),
            # Not the last option: the path is named as cut at its ','.
            (dict(nobody, **{SYSTEM + "srv-o.mount": "[Mount]\nWhat=overlay\n"
                                                      "Options=workdir=/var/lib/hq/w,lowerdir=/usr,upperdir=/srv/u\n"}),
             "var/lib/hq/w", "var/lib/hq", hq % "StateDirectory", "Options= in %ssrv-o.mount" % SYSTEM),
            # A path unit's directory: MakeDirectory= in the unit, its drop-in or a type-wide drop-in.
            (dict(nobody, **{SYSTEM + "p.path": "[Path]\nDirectoryNotEmpty=/run/hq/in\nMakeDirectory=yes\n"}),
             "run/hq/in", "run/hq", hq % "RuntimeDirectory", "DirectoryNotEmpty= in %sp.path" % SYSTEM),
            (dict(nobody, **{SYSTEM + "p.path": "[Path]\nPathChanged=/run/hq/in\n",
                             SYSTEM + "p.path.d/m.conf": "[Path]\nMakeDirectory=on\n"}),
             "run/hq/in", "run/hq", hq % "RuntimeDirectory", "PathChanged= in %sp.path" % SYSTEM),
            (dict(nobody, **{SYSTEM + "p.path": "[Path]\nPathModified=/run/hq/in\n",
                             etc + "path.d/m.conf": "[Path]\nMakeDirectory=1\n"}),
             "run/hq/in", "run/hq", hq % "RuntimeDirectory", "PathModified= in %sp.path" % SYSTEM),
            # A watch the check cannot tie to one unit: set in a drop-in, or in a file an alias leads to.
            (dict(nobody, **{SYSTEM + "p.path": "[Path]\nPathExists=/run/x\n",
                             SYSTEM + "p.path.d/w.conf": "[Path]\nPathChanged=/run/hq/in\n"}),
             "run/hq/in", "run/hq", hq % "RuntimeDirectory", "PathChanged= in %sp.path.d/w.conf" % SYSTEM),
            (dict(nobody, **{SYSTEM + "p.path": "[Path]\nPathChanged=/run/hq/in\n",
                             etc + "al.path": ("link", "/usr/lib/systemd/system/p.path")}),
             "run/hq/in", "run/hq", hq % "RuntimeDirectory", "PathChanged= in %sp.path" % SYSTEM),
            # Its dynamic user form.
            ({q: "[Service]\nStateDirectory=dq\nDynamicUser=yes\n",
              SYSTEM + "s.socket": "[Socket]\nListenStream=/var/lib/private/dq/sock\n"},
             "var/lib/private/dq/sock", "var/lib/private/dq",
             "systemd makes for a unit and may hand to a user other than root (StateDirectory= in %s)" % q,
             "ListenStream= in %ss.socket" % SYSTEM),
            # Through a link the tree holds: PID 1 follows it, so the path counts as the tree resolves it.
            (dict(nobody, **{"var/lib/keep": "", "srv/hl": ("link", "/var/lib"),
                             SYSTEM + "s.socket": "[Socket]\nListenStream=/srv/hl/hq/s\n"}),
             "var/lib/hq/s", "var/lib/hq", hq % "StateDirectory", "ListenStream= in %ss.socket" % SYSTEM),
            # A service directory and the world-writable ones.
            ({SYSTEM + "s.socket": "[Socket]\nListenStream=/home/u/sock\n"}, "home/u/sock", "home",
             "a login or service user owns", "ListenStream= in %ss.socket" % SYSTEM),
            ({SYSTEM + "s.socket": "[Socket]\nListenStream=/run/user/0/sock\n"}, "run/user/0/sock", "run/user",
             "a login or service user owns", "ListenStream= in %ss.socket" % SYSTEM),
            ({SYSTEM + "s.socket": "[Socket]\nListenStream=/tmp/sock\n"}, "tmp/sock", "tmp",
             "anyone on the box can write", "ListenStream= in %ss.socket" % SYSTEM),
            ({SYSTEM + "m.service": "[Service]\nBindPaths=/srv:/run/lock/m\n"}, "run/lock/m", "run/lock",
             "anyone on the box can write", "BindPaths= in %sm.service" % SYSTEM),
        )
        refused_journald = (
            # Journald's directory, once anything gives its unit a user, a group, a loose mode, a template, an
            # alias, or another unit (or a drop-in) names the same directory.
            (dict(journald, **sock, **{SYSTEM + "systemd-journald.service.d/u.conf": "[Service]\nUser=nobody\n"}),
             "run/systemd/journal/stdout", "run/systemd/journal", jdir, "ListenStream= in %sj.socket" % SYSTEM),
            (dict(journald, **sock, **{"usr/local/lib/systemd/system/systemd-.service.d/u.conf": "[Service]\nGroup=adm\n"}),
             "run/systemd/journal/stdout", "run/systemd/journal", jdir, "ListenStream= in %sj.socket" % SYSTEM),
            (dict(journald, **sock, **{etc + "service.d/u.conf": "[Service]\nDynamicUser=yes\n"}),
             "run/systemd/journal/stdout", "run/systemd/journal", jdir, "ListenStream= in %sj.socket" % SYSTEM),
            (dict(journald, **sock, **{etc + "systemd-journald.service": "[Service]\nUser=nobody\n"}),
             "run/systemd/journal/stdout", "run/systemd/journal", jdir, "ListenStream= in %sj.socket" % SYSTEM),
            (dict(journald, **sock, **{SYSTEM + "systemd-journald.service.d/m.conf": "[Service]\nRuntimeDirectoryMode=0775\n"}),
             "run/systemd/journal/stdout", "run/systemd/journal", jdir, "ListenStream= in %sj.socket" % SYSTEM),
            (dict(journald, **sock, **{SYSTEM + "systemd-journald.service.d/m.conf": "[Service]\nRuntimeDirectoryMode=0o755\n"}),
             "run/systemd/journal/stdout", "run/systemd/journal", jdir, "ListenStream= in %sj.socket" % SYSTEM),
            (dict(journald, **sock, **{etc + "jj.service": ("link", "/usr/lib/systemd/system/systemd-journald.service")}),
             "run/systemd/journal/stdout", "run/systemd/journal", jdir, "ListenStream= in %sj.socket" % SYSTEM),
            # A tmpfiles.d or tree link, or a tree file, at the directory a root unit makes.
            ({SYSTEM + "rf.service": "[Service]\nStateDirectory=rf\n", "var/lib/rf": "",
              SYSTEM + "s.socket": "[Socket]\nListenStream=/var/lib/rf/sock\n"},
             "var/lib/rf/sock", "var/lib/rf",
             "systemd makes for a unit and may hand to a user other than root (StateDirectory= in %srf.service)" % SYSTEM,
             "ListenStream= in %ss.socket" % SYSTEM),
            ({SYSTEM + "rl.service": "[Service]\nStateDirectory=rl\n", "var/lib/rl": ("link", "/srv"),
              SYSTEM + "s.socket": "[Socket]\nListenStream=/var/lib/rl/sock\n"},
             "var/lib/rl/sock", "var/lib/rl",
             "systemd makes for a unit and may hand to a user other than root (StateDirectory= in %srl.service)" % SYSTEM,
             "ListenStream= in %ss.socket" % SYSTEM),
            (dict(journald, **sock, **{"usr/lib/tmpfiles.d/zz.conf": "L /run/systemd/journal - - - - /srv\n"}),
             "run/systemd/journal/stdout", "run/systemd/journal", jdir, "ListenStream= in %sj.socket" % SYSTEM),
            # A tmpfiles.d line that makes it for another user before the unit starts.
            (dict(journald, **sock, **{"usr/lib/tmpfiles.d/zz.conf": "d /run/systemd/journal 0755 nobody - -\n"}),
             "run/systemd/journal/stdout", "run/systemd/journal", jdir, "ListenStream= in %sj.socket" % SYSTEM),
            # A service directory stays one, whoever else names it.
            ({SYSTEM + "rm.service": "[Service]\nStateDirectory=agentos-mail\n",
              SYSTEM + "s.socket": "[Socket]\nListenStream=/var/lib/agentos-mail/sock\n"},
             "var/lib/agentos-mail/sock", "var/lib/agentos-mail", "a login or service user owns",
             "ListenStream= in %ss.socket" % SYSTEM),
            (dict(sock, **{SYSTEM + "jt@.service": "[Service]\nRuntimeDirectory=systemd/journal\n"}),
             "run/systemd/journal/stdout", "run/systemd/journal",
             jdir.replace("systemd-journald.service", "jt@.service"),
             "ListenStream= in %sj.socket" % SYSTEM),
            (dict(journald, **sock, **{SYSTEM + "k.service": "[Service]\nRuntimeDirectory=systemd/journal\nUser=nobody\n"}),
             "run/systemd/journal/stdout", "run/systemd/journal", jdir.replace("systemd-journald.service", "k.service"), "ListenStream= in %sj.socket" % SYSTEM),
            (dict(journald, **sock, **{SYSTEM + "k.service": "[Service]\n", SYSTEM + "k.service.d/d.conf":
                                       "[Service]\nRuntimeDirectory=systemd/journal\n"}),
             "run/systemd/journal/stdout", "run/systemd/journal", jdir.replace("systemd-journald.service", "k.service.d/d.conf"), "ListenStream= in %sj.socket" % SYSTEM),
        )
        refused_box = (
            # The box's own /var/lock and /var/run links count before the tree holds them (#5382 Security 6782954731).
            ({SYSTEM + "s.socket": "[Socket]\nListenStream=/var/lock/a/x\nSocketUser=nobody\n"}, "run/lock/a/x",
             "run/lock", "anyone on the box can write", "ListenStream= in %ss.socket" % SYSTEM),
            (dict(nobody, **{SYSTEM + "s.socket": "[Socket]\nListenStream=/var/run/hq/x\nSocketUser=nobody\n"}),
             "run/hq/x", "run/hq", hq % "RuntimeDirectory", "ListenStream= in %ss.socket" % SYSTEM),
            # As written too, wherever the tree's own link on the way leads.
            (dict(nobody, **{"var/run": ("link", "/srv"), "srv/keep": "",
                             SYSTEM + "s.socket": "[Socket]\nListenStream=/var/run/hq/x\nSocketUser=nobody\n"}),
             "run/hq/x", "run/hq", hq % "RuntimeDirectory", "ListenStream= in %ss.socket" % SYSTEM),
            (dict(nobody, **{"srv/vr": ("link", "/var"),
                             SYSTEM + "s.socket": "[Socket]\nListenStream=/srv/vr/run/hq/x\nSocketUser=nobody\n"}),
             "run/hq/x", "run/hq", hq % "RuntimeDirectory", "ListenStream= in %ss.socket" % SYSTEM),
            ({SYSTEM + "m.service": "[Service]\nBindPaths=/srv:/var/lock/m\n"}, "run/lock/m", "run/lock",
             "anyone on the box can write", "BindPaths= in %sm.service" % SYSTEM),
            ({SYSTEM + "s.socket": "[Socket]\nListenStream=/run/x.sock\nSymlinks=/var/lock/l\n"}, "run/lock/l", "run/lock",
             "anyone on the box can write", "Symlinks= in %ss.socket" % SYSTEM),
            # A root unit's directory any *DirectoryMode= lets a group or others write, in its file or a drop-in
            # (#5382 Security 6782954731 2, L3 6783515775 1).
            ({SYSTEM + "sx.service": "[Service]\nStateDirectory=sx\nStateDirectoryMode=0777\n",
              SYSTEM + "s.socket": "[Socket]\nListenStream=/var/lib/sx/sock\n"}, "var/lib/sx/sock", "var/lib/sx",
             "systemd makes for a unit and may hand to a user other than root (StateDirectory= in %ssx.service)" % SYSTEM,
             "ListenStream= in %ss.socket" % SYSTEM),
            ({SYSTEM + "sx.service": "[Service]\nCacheDirectory=sx\n", SYSTEM + "sx.service.d/m.conf":
              "[Service]\nCacheDirectoryMode=0757\n", SYSTEM + "s.socket": "[Socket]\nListenStream=/var/cache/sx/sock\n"},
             "var/cache/sx/sock", "var/cache/sx",
             "systemd makes for a unit and may hand to a user other than root (CacheDirectory= in %ssx.service)" % SYSTEM,
             "ListenStream= in %ss.socket" % SYSTEM),
            ({SYSTEM + "sx.service": "[Service]\nLogsDirectory=sx\nLogsDirectoryMode=0702\n",
              SYSTEM + "s.socket": "[Socket]\nListenStream=/var/log/sx/sock\n"}, "var/log/sx/sock", "var/log/sx",
             "systemd makes for a unit and may hand to a user other than root (LogsDirectory= in %ssx.service)" % SYSTEM,
             "ListenStream= in %ss.socket" % SYSTEM),
            ({SYSTEM + "sx.service": "[Service]\nConfigurationDirectory=sx\nConfigurationDirectoryMode=0757\n",
              SYSTEM + "s.socket": "[Socket]\nListenStream=/etc/sx/sock\n"}, "etc/sx/sock", "etc/sx",
             "systemd makes for a unit and may hand to a user other than root (ConfigurationDirectory= in %ssx.service)"
             % SYSTEM, "ListenStream= in %ss.socket" % SYSTEM),
            (dict(journald, **sock, **{SYSTEM + "systemd-journald.service.d/m.conf": "[Service]\nRuntimeDirectoryMode=0757\n"}),
             "run/systemd/journal/stdout", "run/systemd/journal", jdir, "ListenStream= in %sj.socket" % SYSTEM),
            # A tree file above a root unit's directory: the check cannot read the directory's tree state.
            ({SYSTEM + "a.service": "[Service]\nStateDirectory=a/b\n", "var/lib/a": "",
              SYSTEM + "s.socket": "[Socket]\nListenStream=/var/lib/a/b/sock\n"}, "var/lib/a/b/sock", "var/lib/a/b",
             "systemd makes for a unit and may hand to a user other than root (StateDirectory= in %sa.service)" % SYSTEM,
             "ListenStream= in %ss.socket" % SYSTEM),
        )
        passing = (
            # Stock trixie's journald: its sockets live in the runtime directory a root unit makes.
            dict(journald, **{
                SYSTEM + "systemd-journald.socket": "[Socket]\nListenDatagram=/run/systemd/journal/socket\n"
                                                    "ListenStream=/run/systemd/journal/stdout\n",
                SYSTEM + "systemd-journald-dev-log.socket": "[Socket]\nListenDatagram=/run/systemd/journal/dev-log\n"
                                                            "Symlinks=/dev/log\n",
                SYSTEM + "syslog.socket": "[Socket]\nListenDatagram=/run/systemd/journal/syslog\n",
                # A drop-in that sets neither user nor mode, and an empty reset, change nothing.
                SYSTEM + "systemd-journald.service.d/n.conf": "[Service]\nUser=\nRuntimeDirectoryMode=0755\n"}),
            # The image's own shape (agentos-egress-setup.path): a path PID 1 only watches. PathExists= is never
            # made, even with MakeDirectory=.
            dict(nobody, **{SYSTEM + "p.path": "[Path]\nPathChanged=/var/lib/hq/claim.json\nMakeDirectory=no\n",
                            SYSTEM + "paths.target.wants/p.path": ("link", "../p.path")}),
            dict(nobody, **{SYSTEM + "p.path": "[Path]\nPathExists=/var/lib/hq/x\nPathExistsGlob=/run/hq/*\n"
                                               "MakeDirectory=yes\n"}),
            # Settings PID 1 only reads, and paths beside the directory, not inside it.
            dict(nobody, **{SYSTEM + "r.service": "[Service]\nReadOnlyPaths=/var/lib/hq/x\nEnvironmentFile=-/run/hq/e\n"
                                                  "ExecStart=/run/hq/x\n[Unit]\nRequiresMountsFor=/var/lib/hq/m\n",
                            SYSTEM + "s.socket": "[Socket]\nListenStream=/run/hq2/sock\n"}),
        )
        # #5350 re-plan: a directory is held by its tree path, so no second name stands in for it. Each case runs
        # with its units under every order of file names, since no file order may decide what is held.
        nob, dyn = "User=nobody\n", "DynamicUser=yes\n"

        def orders(units, extra):
            """{tree path: text} for UNITS ([[Service] lines]) under every order of names, plus EXTRA."""
            for perm in itertools.permutations(range(len(units))):
                yield dict(extra, **{SYSTEM + "u%d.service" % perm[i]: "[Service]\n" + u for i, u in enumerate(units)})

        def socket(path):
            return {SYSTEM + "s.socket": "[Socket]\nListenStream=/%s\nSocketUser=nobody\n" % path}
        shuffled_named = (
            # A non-root unit's a:b at the private form of a root unit's directory, and a root unit's a:b at a
            # dynamic unit's (Security 6778501910).
            ([nob + "StateDirectory=hqn:private/hq\n", "StateDirectory=hq\n"], "var/lib/private/hq/sock", "var/lib/private/hq"),
            # A non-dynamic unit takes a pre-existing <top>/private/<x> over as <top>/<x> (setup_exec_directory), so a
            # link another user puts at the private form reaches the plain one too.
            ([nob + "StateDirectory=hqn:private/hq\n", "StateDirectory=hq\n"], "var/lib/hq/sock", "var/lib/hq"),
            (["StateDirectory=zq:private/zz\n", dyn + "StateDirectory=zz\n"], "var/lib/private/zz/sock", "var/lib/private/zz"),
            # A root unit's a:b link into another user's directory, in either form, under any top, through a chain
            # (Security 6780012845).
            (["StateDirectory=q:hq\n", nob + "StateDirectory=q\n"], "var/lib/hq/sock", "var/lib/hq"),
            (["StateDirectory=q:private/hq\n", nob + "StateDirectory=q\n"], "var/lib/private/hq/sock", "var/lib/private/hq"),
            (["StateDirectory=q:hq\n", dyn + "StateDirectory=q\n"], "var/lib/hq/sock", "var/lib/hq"),
            (["RuntimeDirectory=q:hq\n", nob + "RuntimeDirectory=q\n"], "run/hq/sock", "run/hq"),
            (["StateDirectory=m:hq\n", "StateDirectory=q:private/m\n", nob + "StateDirectory=x q\n"],
             "var/lib/hq/sock", "var/lib/hq"),
            # A name with two private/ steps beside a dynamic or nobody unit's directory (Security 6781649895 1).
            ([dyn + "StateDirectory=hq\n", "StateDirectory=q:private/private/hq\n"], "var/lib/private/hq/sock",
             "var/lib/private/hq"),
            ([dyn + "StateDirectory=hq\n", "StateDirectory=private/private/hq\n"], "var/lib/private/hq/sock",
             "var/lib/private/hq"),
            ([nob + "StateDirectory=hq\n", "StateDirectory=q:private/private/hq\n"], "var/lib/private/hq/sock",
             "var/lib/private/hq"),
            ([dyn + "RuntimeDirectory=hq\n", "RuntimeDirectory=q:private/private/hq\n"], "run/private/hq/sock",
             "run/private/hq"),
        )
        shuffled_again = (
            # Another user's directory named again by a root unit's a:b (Security 6781649895 2, L3 6781841386 1).
            ([dyn + "StateDirectory=q\n", "StateDirectory=x:q\n"], "var/lib/q/sock", "var/lib/q"),
            ([nob + "StateDirectory=q\n", "StateDirectory=x:q\n"], "var/lib/x/sock", "var/lib/x"),
            ([nob + "StateDirectory=q\n", "StateDirectory=hq:q\n"], "var/lib/hq/sock", "var/lib/hq"),
            ([nob + "StateDirectory=q\n", "StateDirectory=hq:q\n"], "var/lib/q/sock", "var/lib/q"),
            # Another user names the directory first, a root unit's a:b links to it later (Lens, #5350).
            ([nob + "StateDirectory=hq\n", "StateDirectory=q:hq\n"], "var/lib/hq/sock", "var/lib/hq"),
            # A root unit's link over an ancestor of another user's directory (L3 6781841386 R1).
            (["StateDirectory=q:x\n", nob + "StateDirectory=q/y\n"], "var/lib/x/y/sock", "var/lib/x"),
            # Any a:b: systemd links one name to another, so neither side is held, even when both are root's.
            (["StateDirectory=q:hq\n"], "var/lib/hq/sock", "var/lib/hq"),
            (["StateDirectory=q2:private/hq2\n"], "var/lib/private/hq2/sock", "var/lib/private/hq2"),
            (["StateDirectory=hq\n", "StateDirectory=hq:x\n"], "var/lib/hq/sock", "var/lib/hq"),
        )
        return types.SimpleNamespace(
            etc=etc, nobody=nobody, inside=inside, hq=hq, refused_units=refused_units,
            refused_journald=refused_journald, refused_box=refused_box, passing=passing, nob=nob,
            orders=orders, socket=socket, shuffled_named=shuffled_named, shuffled_again=shuffled_again)

    def pid1_refuses(self, refused):
        h = self.pid1_held()
        etc, inside = h.etc, h.inside
        wired = ("Symlinks= in %ss.socket" % SYSTEM, "BindReadOnlyPaths= in %sb.service" % SYSTEM)
        for files, path, d, owner, where in refused:
            with self.subTest(files=files):
                remove = self.place(files)
                try:
                    got = check.inside_refusals(self.root)
                    if etc + "path.d/m.conf" in files:
                        # A type-wide MakeDirectory= makes the image's own watch (agentos-egress-setup.path) a path
                        # PID 1 makes too, inside agentos-localui's directory.
                        self.assertIn("PathChanged= in %sagentos-egress-setup.path: /var/lib/agentos-localui/claim.json "
                                      "is inside /var/lib/agentos-localui, " % SYSTEM, got[0])
                        got = got[1:]
                    self.assertEqual(got, [inside(path, d, owner, where)])
                    if where in wired:  # through the whole check too
                        self.assertIn(got[0], check.violations(self.root))
                finally:
                    remove()

    def pid1_shuffled(self, shuffled):
        h = self.pid1_held()
        orders, socket = h.orders, h.socket
        for units, path, d in shuffled:
            for files in orders(units, socket(path)):
                with self.subTest(files=files):
                    remove = self.place(files)
                    try:
                        got = check.inside_refusals(self.root)
                        self.assertEqual(len(got), 1, got)
                        self.assertTrue(got[0].startswith(
                            "ListenStream= in %ss.socket: /%s is inside /%s, which systemd makes for a unit and may hand "
                            "to a user other than root (" % (SYSTEM, path, d)), got)
                    finally:
                        remove()

    def test_pid1_acts_on_no_path_inside_a_directory_another_user_holds(self):
        """#5233: PID 1 makes a socket's, a mount point's and a path unit's parents following links
        (mkdir_p_label), chowns a socket node (socket_chown), places Symlinks= and opens OpenFile= and
        StandardOutput=file:, so a path for any of them inside a directory another user can write is that
        user's choice. Refused inside a world-writable directory, a service directory, and a unit-made
        directory (either form) unless only units running as root make it; a path PID 1 only watches passes.
        This part: unit-made, service and world-writable directories."""
        self.pid1_refuses(self.pid1_held().refused_units)

    def test_pid1_acts_on_no_path_inside_journald_s_directory_once_another_user_may_hold_it(self):
        """#5233, as above: journald's runtime directory, and root units' directories the tree or tmpfiles.d
        reaches first."""
        self.pid1_refuses(self.pid1_held().refused_journald)

    def test_pid1_acts_on_no_path_through_the_box_s_links_or_inside_a_loosely_moded_directory(self):
        """#5233, as above: the box's /var/lock and /var/run links, and *DirectoryMode= that lets others write."""
        self.pid1_refuses(self.pid1_held().refused_box)

    def test_a_path_pid1_only_watches_or_reads_inside_another_user_s_directory_passes(self):
        """#5233, as above: what PID 1 only watches or reads, and paths beside the directory, pass."""
        passing = self.pid1_held().passing
        for files in passing:
            with self.subTest(files=files):
                remove = self.place(files)
                try:
                    self.assertEqual(check.inside_refusals(self.root), [])
                    self.assertEqual(check.unit_made_refusals(self.root), [])
                finally:
                    remove()

    def test_no_second_name_stands_in_for_a_directory_another_user_holds(self):
        """#5233, as above: a unit's a:b or private/ form names another user's directory, in every file order."""
        self.pid1_shuffled(self.pid1_held().shuffled_named)

    def test_a_root_unit_s_link_names_again_no_directory_another_user_holds(self):
        """#5233, as above: a root unit's a:b reaches another user's directory, in every file order."""
        self.pid1_shuffled(self.pid1_held().shuffled_again)

    def test_root_units_alone_hold_their_directories_and_stock_journald_passes_the_whole_check(self):
        """#5233, as above: root units alone in any order, stock journald, and a group-writable tree directory."""
        h = self.pid1_held()
        nob, orders, socket, passing, inside = h.nob, h.orders, h.socket, h.passing, h.inside
        # Root units alone, in any order: the same one-field name twice, and two names beside each other.
        for units, path in (
                (["StateDirectory=hq\n", "StateDirectory=hq\nRuntimeDirectory=hq\n"], "var/lib/hq/sock"),
                (["StateDirectory=hq\n", "StateDirectory=hq2\n", nob + "StateDirectory=hq3\n"], "var/lib/hq/sock")):
            for files in orders(units, socket(path)):
                with self.subTest(files=files):
                    remove = self.place(files)
                    try:
                        self.assertEqual(check.inside_refusals(self.root), [])
                    finally:
                        remove()
        # The stock journald lines, as made.allow lists them, pass the whole check; a drop-in that lets others write
        # journald's directory makes all four refused (L3 6783515775 1).
        remove = self.place(dict(passing[0]))
        try:
            self.assertEqual(check.violations(self.root), [])
            again = self.place({SYSTEM + "systemd-journald.service.d/m.conf": "[Service]\nRuntimeDirectoryMode=0757\n"})
            try:
                got = check.violations(self.root)
                self.assertEqual(len(got), 4, got)
                self.assertTrue(all(" is inside /run/systemd/journal, " in v for v in got), got)
            finally:
                again()
        finally:
            remove()
        # A tree directory a root unit names but a group can write is not root's alone.
        remove = self.place({SYSTEM + "rh.service": "[Service]\nStateDirectory=rh\n", "var/lib/rh/keep": "",
                             SYSTEM + "s.socket": "[Socket]\nListenStream=/var/lib/rh/sock\n"})
        try:
            self.assertEqual(check.inside_refusals(self.root), [])
            for mode in (0o775, 0o757):
                (self.root / "var/lib/rh").chmod(mode)
                self.assertEqual(check.inside_refusals(self.root), [inside(
                    "var/lib/rh/sock", "var/lib/rh", "systemd makes for a unit and may hand to a user other than root "
                    "(StateDirectory= in %srh.service)" % SYSTEM, "ListenStream= in %ss.socket" % SYSTEM)])
        finally:
            remove()

    def test_pid1_acts_on_no_path_inside_a_root_directory_the_tree_a_mount_or_fstab_hands_on(self):
        """#5233, as above: a tree uid, gid or ACL on a root unit's directory, a mount point, and etc/fstab."""
        h = self.pid1_held()
        nobody, hq, inside = h.nobody, h.hq, h.inside
        # The tree may hand a root unit's directory, in either form, to another uid, group or ACL before the unit
        # starts (#5350 Security 6778501910, L3 6778896704); CI does not run as root, so tree_lstat and tree_xattrs
        # report them. A group the tree gives counts once a tmpfiles.d line lets it write.
        real_lstat, real_xattrs = check.tree_lstat, check.tree_xattrs
        for form in ("var/lib/tr", "var/lib/private/tr"):
            for what, uid, gid, acl, tmpf in (
                    ("uid", check.TREE_OWNER + 1000, check.TREE_GROUP, None, ""),
                    ("gid", check.TREE_OWNER, check.TREE_GROUP + 4, None, "z /%s 0775 - - -\n" % form),
                    ("gid alone", check.TREE_OWNER, check.TREE_GROUP + 4, None, ""),
                    ("access ACL", check.TREE_OWNER, check.TREE_GROUP, "system.posix_acl_access", ""),
                    ("default ACL", check.TREE_OWNER, check.TREE_GROUP, "system.posix_acl_default", "")):

                def lstat(root, rel, form=form, uid=uid, gid=gid):
                    st = real_lstat(root, rel)
                    if rel != form or st is None:
                        return st
                    return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, uid, gid) + tuple(st)[6:])

                def xattrs(root, rel, form=form, acl=acl):
                    return [acl] if rel == form and acl else real_xattrs(root, rel)
                with self.subTest(form=form, what=what), unittest.mock.patch.object(check, "tree_lstat", lstat), \
                        unittest.mock.patch.object(check, "tree_xattrs", xattrs):
                    files = {SYSTEM + "tr.service": "[Service]\nStateDirectory=tr\n", form + "/keep": "",
                             SYSTEM + "s.socket": "[Socket]\nListenStream=/%s/sock\n" % form}
                    if tmpf:
                        files["usr/lib/tmpfiles.d/zz.conf"] = tmpf
                    remove = self.place(files)
                    try:
                        self.assertEqual(check.inside_refusals(self.root), [inside(
                            form + "/sock", form, "systemd makes for a unit and may hand to a user other than root "
                            "(StateDirectory= in %str.service)" % SYSTEM, "ListenStream= in %ss.socket" % SYSTEM)])
                    finally:
                        remove()
        # A mount point inside a unit-made directory is refused once, by unit_made_refusals (the chown descends),
        # through the box's /var/run link too.
        for where in ("/var/lib/hq/in", "/var/run/hq/in"):
            remove = self.place(dict(nobody, **{SYSTEM + "m.mount": "[Mount]\nWhat=/dev/sda\nWhere=%s\n" % where}))
            try:
                self.assertEqual(check.inside_refusals(self.root), [])
                self.assertEqual(len(check.unit_made_refusals(self.root)), 1, where)
            finally:
                remove()
        # etc/fstab's paths count through the box's links too (#5382 Security 6785625049): a mount point, a bind
        # source and an overlay option under /var/lock or /var/run, and a mount point inside nobody's /var/run/hq.
        fstab = self.root / "etc/fstab"
        kept = fstab.read_text()
        for line, path, d, owner in (
                ("/srv /var/lock/m none bind 0 0", "run/lock/m", "run/lock", "anyone on the box can write"),
                ("/var/run/hq/src /mnt/x none bind 0 0", "run/hq/src", "run/hq", hq % "RuntimeDirectory"),
                ("overlay /mnt/o overlay lowerdir=/usr,upperdir=/var/lock/u,workdir=/srv/w 0 0", "run/lock/u", "run/lock",
                 "anyone on the box can write"),
                ("tmpfs /var/run/hq/in tmpfs mode=0755,noexec,nosuid,nodev 0 0", None, None, None)):
            with self.subTest(line):
                remove = self.place(nobody)
                try:
                    fstab.write_text(kept + line + "\n")
                    if path is None:  # a mount point: unit_made_refusals' rule 4, once
                        self.assertEqual(check.inside_refusals(self.root), [])
                        self.assertEqual(len(check.unit_made_refusals(self.root)), 1)
                    else:
                        self.assertEqual(check.inside_refusals(self.root), [inside(path, d, owner, "etc/fstab")])
                finally:
                    fstab.write_text(kept)
                    remove()

    def test_pid1_acts_on_no_path_inside_a_directory_the_tree_or_tmpfiles_gives_another_user(self):
        """#5359 (from #5350 Security 6778501910 R1, L3 6778896704 R2): a directory another uid holds through the tree
        or a tmpfiles.d line, which no unit makes, is that user's too, so PID 1 acts on no path inside it. Every
        step above the path is held to the link rules (chain_refusal): tree owner, group write, ACL, others write,
        and each tmpfiles.d line that makes or remakes it for another user or as a link; under /run, the
        tmpfiles.d lines alone."""
        tmpf = "usr/lib/tmpfiles.d/zz.conf"
        journald = {SYSTEM + "systemd-journald.service": "[Service]\nRuntimeDirectory=systemd/journal\n",
                    SYSTEM + "sysinit.target.wants/systemd-journald.service": ("link", "../systemd-journald.service")}

        def sock(path, user=True):
            return {SYSTEM + "s.socket": "[Socket]\nListenStream=%s\n%s" % (path, "SocketUser=nobody\n" if user else "")}

        def refusal(path, why):
            return ("ListenStream= in %ss.socket: /%s: PID 1 makes, links, binds or chowns it following any link on its "
                    "way, and a step of that way is not root's alone: a link to /%s, %s (#5359)" % (SYSTEM, path, path, why))
        refused = (
            # The row's two repros: a tmpfiles.d directory for nobody under /run, and one inside root's journald.
            (dict(sock("/run/foo/sock"), **{tmpf: "d /run/foo 0755 nobody - -\n"}), "run/foo/sock",
             "through /run/foo, which the tree lacks and %s line 1 makes mode 0755 for nobody:-; ship the step in the "
             "tree (#1803)" % tmpf),
            (dict(journald, **sock("/run/systemd/journal/sub/s"), **{tmpf: "d /run/systemd/journal/sub 0755 nobody - -\n"}),
             "run/systemd/journal/sub/s", "through /run/systemd/journal/sub, which the tree lacks and %s line 1 makes mode "
             "0755 for nobody:-; ship the step in the tree (#1803)" % tmpf),
            # Any step, not only the last, and through the box's /var/run link.
            (dict(sock("/var/run/foo/a/sock", user=False), **{tmpf: "d /run/foo 0755 - nogroup -\n"}), "run/foo/a/sock",
             "through /run/foo, which the tree lacks and %s line 1 makes mode 0755 for -:nogroup; ship the step in the "
             "tree (#1803)" % tmpf),
            # A tmpfiles.d line that makes a step a link, or remakes a tree step for another user.
            # A path one step below such a directory.
            (dict(sock("/srv/sock"), **{tmpf: "d /srv 0755 nobody - -\n"}), "srv/sock",
             "through /srv, which the tree lacks and %s line 1 makes mode 0755 for nobody:-; ship the step in the tree "
             "(#1803)" % tmpf),
            (dict(sock("/run/ln/sock"), **{tmpf: "L /run/ln - - - - /var/tmp\n"}), "run/ln/sock",
             "through /run/ln, which the tree lacks and %s line 1 makes a link; ship the step in the tree (#1803)" % tmpf),
            (dict(sock("/srv/t/sock"), **{"srv/t/keep": "", tmpf: "z /srv/t 0755 nobody - -\n"}), "srv/t/sock",
             "through /srv/t, which %s line 1 remakes mode 0755 for nobody:- on the box; the line, not the tree, decides "
             "who can write it (#1829)" % tmpf),
        )
        for files, path, why in refused:
            with self.subTest(files=files):
                remove = self.place(files)
                try:
                    got = check.inside_refusals(self.root)
                    self.assertEqual(got, [refusal(path, why)])
                    self.assertIn(got[0], check.violations(self.root))
                finally:
                    remove()
        # The tree holds the step for another uid, a group that can write it, or an ACL (CI does not run as root, so
        # tree_lstat and tree_xattrs are patched as in the #5350 cases); others write needs no patch. A fresh
        # directory per case, since place() removes only files.
        real_lstat, real_xattrs = check.tree_lstat, check.tree_xattrs
        for i, (uid, gid, mode, acl, why) in enumerate((
                (check.TREE_OWNER + 1000, check.TREE_GROUP, None, None, "through /srv/u0, which uid %d owns; that user would "
                 "decide what it reads (#1803)" % (check.TREE_OWNER + 1000)),
                (check.TREE_OWNER, check.TREE_GROUP + 4, 0o775, None, "through /srv/u1, which gid %d can write; that group "
                 "would decide what it reads (#1829)" % (check.TREE_GROUP + 4)),
                (check.TREE_OWNER, check.TREE_GROUP, None, "system.posix_acl_access", "through /srv/u2, which carries a "
                 "POSIX ACL (system.posix_acl_access); that user would decide what it reads (#1803)"),
                (check.TREE_OWNER, check.TREE_GROUP, 0o757, None, "inside /srv/u3, which anyone on the box can write, or a "
                 "service user owns; a local user would decide what it reads (#1543, #1702)"))):
            d = "srv/u%d" % i

            def lstat(root, rel, d=d, uid=uid, gid=gid):
                st = real_lstat(root, rel)
                if rel != d or st is None:
                    return st
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, uid, gid) + tuple(st)[6:])

            def xattrs(root, rel, d=d, acl=acl):
                return [acl] if rel == d and acl else real_xattrs(root, rel)
            with self.subTest(d=d), unittest.mock.patch.object(check, "tree_lstat", lstat), \
                    unittest.mock.patch.object(check, "tree_xattrs", xattrs):
                remove = self.place(dict(sock("/%s/sock" % d), **{d + "/keep": ""}))
                try:
                    if mode is not None:
                        (self.root / d).chmod(mode)
                    self.assertEqual(check.inside_refusals(self.root), [refusal(d + "/sock", why)])
                finally:
                    remove()
        # Root's own steps pass: a tmpfiles.d directory and a tree directory only root can write, a path PID 1 only
        # watches inside another user's, and stock journald's sockets.
        for files in (
                dict(sock("/run/foo/sock"), **{tmpf: "d /run/foo 0755 root root -\nd /run/foo/a 0700 - - -\n"}),
                dict(sock("/srv/r/sock"), **{"srv/r/keep": ""}),
                {tmpf: "d /run/w 0755 nobody - -\n", SYSTEM + "p.path": "[Path]\nPathChanged=/run/w/x\n"},
                dict(journald, **sock("/run/systemd/journal/stdout", user=False)),
                # The directory itself is not inside it: only its owner's links below it lead PID 1 astray.
                dict(sock("/run/own"), **{tmpf: "d /run/own 0755 nobody - -\n"}),
                # The box mounts its own /run, so what the tree holds there is hidden (chain_refusal's MOUNTED).
                dict(sock("/run/hid/sock"), **{"run/hid/keep": ""})):
            with self.subTest(files=files):
                remove = self.place(files)
                try:
                    if "run/hid/keep" in files:
                        (self.root / "run/hid").chmod(0o777)
                    self.assertEqual(check.inside_refusals(self.root), [])
                finally:
                    remove()

    def test_a_path_through_a_box_link_or_below_a_mount_is_weighed_where_the_box_puts_it(self):
        """#5400: a tree link into /var/run or /var/lock, which the tree lacks (tmpfiles makes them at boot), leads on
        the box through the box's own link into /run, so the path is weighed there (tree_chase follows BOX_LINKS for a
        step the tree lacks). Under /run the mount point itself is weighed by the tmpfiles.d lines that name it (#5421
        Security 6787712450 1), and a path below a mount a unit or etc/fstab names, which hides the tree, is refused
        (6787712450 2)."""
        tmpf = "usr/lib/tmpfiles.d/zz.conf"
        q = SYSTEM + "q.service"
        nobody = {q: "[Service]\nRuntimeDirectory=hq\nUser=nobody\n"}
        where = "ListenStream= in %ss.socket" % SYSTEM

        def sock(path, user=True):
            return {SYSTEM + "s.socket": "[Socket]\nListenStream=%s\n%s" % (path, "SocketUser=nobody\n" if user else "")}

        def inside(path, d, owner):
            return ("%s: /%s is inside /%s, which %s; PID 1 makes, links, binds or chowns it following any link that "
                    "user puts on its way, so that user decides what PID 1 acts on; name a path only root can write, "
                    "or make the directory in a unit that runs as root (#5233)" % (where, path, d, owner))
        hq = "systemd makes for a unit and may hand to a user other than root (RuntimeDirectory= in %s)" % q
        # The tree lacks var/run and var/lock (and var itself): the chase goes on through the box's link.
        with tempfile.TemporaryDirectory() as t:
            r = pathlib.Path(t)
            (r / "srv").mkdir()
            (r / "srv/vr").symlink_to("/var/run")
            (r / "srv/vl").symlink_to("/var/lock")
            (r / "srv/vv").symlink_to("/var")
            self.assertEqual(check.tree_resolve(t, ["srv", "vr", "hq", "x"]), ["run", "hq", "x"])
            self.assertEqual(check.tree_resolve(t, ["srv", "vl", "a", "x"]), ["run", "lock", "a", "x"])
            self.assertEqual(check.tree_resolve(t, ["srv", "vv", ".", "run", "hq"]), ["run", "hq"])
            self.assertEqual(check.tree_chase(t, "srv/vr/hq", missing_ok=True)[0], "/run/hq")
            # The box's link counts as a hop, like the tree's.
            self.assertEqual(check.tree_chase(t, "srv/vr/hq", hops=2, missing_ok=True)[0], "/run/hq")
            with self.assertRaises(OSError):
                check.tree_chase(t, "srv/vr/hq", hops=1, missing_ok=True)
            (r / "var").mkdir()
            self.assertEqual(check.tree_resolve(t, ["srv", "vr", "hq", "x"]), ["run", "hq", "x"])
            self.assertEqual(check.tree_resolve(t, ["var", "lock"]), ["run", "lock"])
            # A tree that holds the step is followed as it is.
            (r / "var/run").mkdir()
            self.assertEqual(check.tree_resolve(t, ["srv", "vr", "hq", "x"]), ["var", "run", "hq", "x"])
            self.assertEqual(check.box_link_way([], ["var", "lib"]), None)
            self.assertEqual(check.box_link_way(["var", "run"], ["x"]), None)
        cases = (
            # The row's repro: srv/vr -> /var/run, a nobody unit's runtime directory, a socket chowned inside it.
            (dict(nobody, **{"srv/vr": ("link", "/var/run")}, **sock("/srv/vr/hq/x")), [inside("run/hq/x", "run/hq", hq)], None),
            # srv/vl -> /var/lock: /run/lock is anyone's.
            (dict({"srv/vl": ("link", "/var/lock")}, **sock("/srv/vl/a/x")),
             [inside("run/lock/a/x", "run/lock", "anyone on the box can write")], None),
            # Relative links too.
            (dict(nobody, **{"srv/vr": ("link", "../var/run")}, **sock("/srv/vr/hq/x")), [inside("run/hq/x", "run/hq", hq)],
             None),
            # The unit-made directory itself, through the link: PID 1 makes it before the unit's user gets it.
            (dict(nobody, **{"srv/vr": ("link", "/var/run")}, **sock("/srv/vr/hq")), [],
             "where PID 1 may make, link or mount /run/hq (%s)" % where),
        )
        for files, want, made in cases:
            with self.subTest(files=files):
                self.assertFalse((self.root / "var/run").exists() or (self.root / "var/run").is_symlink())
                remove = self.place(files)
                try:
                    self.assertEqual(check.inside_refusals(self.root), want)
                    for w in want:
                        self.assertIn(w, check.violations(self.root))
                    if made:
                        got = check.unit_made_refusals(self.root)
                        self.assertEqual(len(got), 1, got)
                        self.assertIn(made, got[0])
                finally:
                    remove()
        # The /run mount point: a tmpfiles.d line that gives it to anyone, or to another user.
        for line, what in (("z /run 0777 - - -", "mode 0777 for -:-"), ("d /run 0755 nobody - -", "mode 0755 for nobody:-")):
            with self.subTest(line=line):
                remove = self.place(dict(sock("/run/foo/sock"), **{tmpf: line + "\n"}))
                try:
                    # Every path under /run is refused, the image's own too; this one among them.
                    self.assertEqual([g for g in check.inside_refusals(self.root) if g.startswith(where)], [
                        "%s: /run/foo/sock: PID 1 makes, links, binds or chowns it following any link on its way, and a "
                        "step of that way is not root's alone: a link to /run/foo/sock, through /run, where the box mounts "
                        "its own filesystem and %s line 1 remakes it %s on the box; the line decides who can write it "
                        "(#5400) (#5359)" % (where, tmpf, what)])
                finally:
                    remove()
                remove = self.place(dict(nobody, **{tmpf: line + "\n"}))
                try:
                    got = [g for g in check.unit_made_refusals(self.root) if g.startswith("RuntimeDirectory= in " + q)]
                    self.assertEqual(len(got), 1, got)
                    self.assertIn("through /run, where the box mounts its own filesystem and %s line 1" % tmpf, got[0])
                finally:
                    remove()

        # Stock var.conf's "L /var/run" names the link, not /run (systemd 257's patch_var_run rewrites only paths
        # below /var/run), so it leaves the mount point root's.
        self.assertEqual(check.tmpfiles_paths(str(self.root), "/var/run", True)[0], ["var", "run"])
        self.assertEqual(check.tmpfiles_paths(str(self.root), "/var/run/x")[0], ["run", "x"])
        remove = self.place(dict(sock("/run/foo/sock", user=False), **{tmpf: "L /var/run - - - - ../run\n"}))
        try:
            self.assertEqual([g for g in check.inside_refusals(self.root) if g.startswith(where)], [])
        finally:
            remove()

        # A mount that hides the tree: a unit's or etc/fstab's, the path below it refused whatever the mount holds.
        def hidden(path, m, at=where):
            return ("%s: /%s is below /%s, where a unit, etc/fstab or gpt-auto mounts a filesystem the tree check does not read; "
                    "the mount, not the tree, decides who can write that way, and PID 1 makes, links, binds or chowns "
                    "the path following any link on it; name a path outside the mount (#5400)" % (at, path, m))
        mount = {SYSTEM + "srv.mount": "[Mount]\nWhat=tmpfs\nWhere=/srv\nType=tmpfs\nOptions=mode=1777\n"}
        for files, want in (
                (dict(mount, **sock("/srv/s", user=False)), [hidden("srv/s", "srv")]),
                (dict(mount, **sock("/srv/a/b/s", user=False)), [hidden("srv/a/b/s", "srv")]),
                # A mount below another one is made inside it.
                (dict(mount, **{SYSTEM + "srv-m.mount": "[Mount]\nWhat=/usr\nWhere=/srv/m\nOptions=bind\n"}),
                 [hidden("srv/m", "srv", "the name of %ssrv-m.mount" % SYSTEM),
                  hidden("srv/m", "srv", "Where= in %ssrv-m.mount" % SYSTEM)]),
                # Beside the mount, and the mount point itself, pass.
                (dict(mount, **sock("/srv2/s", user=False)), []),
                (dict(mount, **sock("/srv", user=False)), [])):
            with self.subTest(files=files):
                remove = self.place(files)
                try:
                    self.assertEqual(check.inside_refusals(self.root), want)
                finally:
                    remove()
        # Below a mount that is itself in a directory anyone can write: the path is refused once, as below the mount.
        remove = self.place(dict(sock("/var/tmp/m/s", user=False), **{
            SYSTEM + "var-tmp-m.mount": "[Mount]\nWhat=tmpfs\nWhere=/var/tmp/m\nType=tmpfs\n"}))
        try:
            got = [g for g in check.inside_refusals(self.root) if g.startswith(where)]
            self.assertEqual(got, [hidden("var/tmp/m/s", "var/tmp/m")])
        finally:
            remove()
        # #5437 (L3 6791117463): a mount counts in all its forms, so var-run.mount (over the box's /var/run link) hides
        # /run under either name; a unit mount at a box mount other than /tmp hides it too, and so does an etc/fstab
        # line there that gives it away (Security 6790413268 release 1).
        varrun = {SYSTEM + "var-run.mount": "[Mount]\nWhat=tmpfs\nWhere=/var/run\nType=tmpfs\nOptions=mode=1777\n"}
        for files, want in (
                (dict(varrun, **sock("/run/foo/s", user=False)), [hidden("run/foo/s", "run")]),
                (dict(varrun, **sock("/var/run/foo/s", user=False)), [hidden("var/run/foo/s", "var/run")]),
                (dict({SYSTEM + "run.mount": "[Mount]\nWhat=tmpfs\nWhere=/run\nType=tmpfs\n"},
                      **sock("/run/foo/s", user=False)), [hidden("run/foo/s", "run")]),
                (dict({SYSTEM + "dev.automount": "[Automount]\nWhere=/dev\n"}, **sock("/dev/foo", user=False)),
                 [hidden("dev/foo", "dev")]),
                # A mount written through a tree link onto a box mount hides it under its resolved name too.
                (dict({"rr": ("link", "/run"), SYSTEM + "rr.mount": "[Mount]\nWhat=tmpfs\nWhere=/rr\nType=tmpfs\n"},
                      **sock("/run/foo/s", user=False)), [hidden("run/foo/s", "run")]),
                # Stock tmp.mount (in this tree) and the image's own fstab /run and /dev lines are the box's mounts: a path
                # in /tmp is refused as inside a world-writable directory, not below a mount.
                (sock("/tmp/x", user=False), [inside("tmp/x", "tmp", "anyone on the box can write")]),
                (sock("/run/foo/s", user=False), [])):
            with self.subTest(files=files):
                remove = self.place(files)
                try:
                    self.assertEqual([g for g in check.inside_refusals(self.root) if g.startswith(where)], want)
                finally:
                    remove()
        # An fstab line at a box mount stays the box's own only with the box's type and allowlisted options
        # (L3 6791716329): libmount's X-mount.mode= and X-mount.owner= chmod and chown the target on a remount too.
        for line, own in (("tmpfs /run tmpfs mode=0755,nosuid,nodev,noexec 0 0", True),
                          ("devtmpfs /dev devtmpfs nosuid,noexec 0 0", True), ("tmpfs /run tmpfs", True),
                          ("tmpfs /run tmpfs defaults,rw 0 0", True), ("tmpfs //run/ tmpfs mode=700 0 0", True),
                          ("tmpfs /run tmpfs X-mount.mode=0777,noexec 0 0", False),
                          ("tmpfs /run tmpfs X-mount.owner=nobody,noexec 0 0", False),
                          ("tmpfs /run tmpfs uid=0 0 0", False), ("tmpfs /run tmpfs mode=1777 0 0", False),
                          ("tmpfs /run tmpfs mode=0775 0 0", False), ("tmpfs /run tmpfs mode=0702 0 0", False),
                          ("tmpfs /run tmpfs mode=0755x 0 0", False), ("tmpfs /run tmpfs mode=u+rwx 0 0", False),
                          ("tmpfs /run tmpfs mode= 0 0", False), ("/dev/sdb1 /run ext4 nosuid 0 0", False),
                          ("tmpfs /dev tmpfs nosuid 0 0", False), ("tmpfs /srv tmpfs nosuid 0 0", False),
                          ("tmpfs /run", False)):
            self.assertEqual(check.box_own_line(line.split()), own, line)

        # #5437 (Security 6790413268): a link on the way whose target the tree lacks is refused, not weighed as written:
        # the box makes the target at runtime (a mount point, a unit's directory), so the link leads under it.
        def stuck(path, link, at=where):
            return ("%s: /%s: a step on its way the tree check cannot follow (/%s); the tree check never passes a path it "
                    "cannot read (#5167, #5437)" % (at, path, link))
        for files, want in (
                # Repro A, with a mount point the tree has never held (earlier cases leave srv/ behind).
                ({SYSTEM + "mnt9.mount": "[Mount]\nWhat=tmpfs\nWhere=/mnt9\nType=tmpfs\n", "data": ("link", "mnt9"),
                  **sock("/data/s", user=False)}, stuck("data/s", "data")),
                (dict(nobody, **{"srv/d": ("link", "/var/lib/hq")}, **sock("/srv/d/x")), stuck("srv/d/x", "srv/d")),
                # The last step too, and a link to a link the tree lacks, and a looping one.
                (dict({"srv/l": ("link", "/nowhere")}, **sock("/srv/l", user=False)), stuck("srv/l", "srv/l")),
                (dict({"srv/l": ("link", "/srv/l2"), "srv/l2": ("link", "/nowhere")}, **sock("/srv/l/s", user=False)),
                 stuck("srv/l/s", "srv/l")),
                (dict({"srv/l": ("link", "/srv/l")}, **sock("/srv/l/s", user=False)), stuck("srv/l/s", "srv/l")),
                # A file the tree holds where the way goes on below it (L3 6791716329: only a missing step passes).
                (dict({"srv/f": ""}, **sock("/srv/f/s", user=False)), stuck("srv/f/s", "srv/f"))):
            with self.subTest(files=files):
                remove = self.place(files)
                try:
                    got = check.unit_made_paths(self.root)[2]
                    self.assertEqual(got, [want])
                    self.assertIn(want, check.violations(self.root))
                finally:
                    remove()
        # A link the tree follows, a step the tree lacks, and a link into a box mount are weighed, not refused.
        for files in ({"srv/ok": ("link", "/usr"), **sock("/srv/ok/s", user=False)}, sock("/srv/no/s", user=False),
                      {"srv/r": ("link", "/run/x"), **sock("/srv/r/s", user=False)}):
            with self.subTest(files=files):
                remove = self.place(files)
                try:
                    self.assertEqual(check.unit_made_paths(self.root)[2], [])
                finally:
                    remove()
        fstab = self.root / "etc/fstab"
        old = fstab.read_text() if fstab.is_file() else None
        remove = self.place(sock("/srv/s", user=False))
        try:
            # The root filesystem is the tree itself, so its line hides nothing.
            write(self.root, "etc/fstab", (old or "") + "UUID=x / ext4 defaults,noexec 0 1\n")
            self.assertEqual(check.inside_refusals(self.root), [])
            write(self.root, "etc/fstab", (old or "") + "tmpfs /srv tmpfs mode=1777 0 0\n")
            self.assertEqual(check.inside_refusals(self.root), [hidden("srv/s", "srv")])
            # An fstab line at a box mount that gives it away (release 1), and one that does not.
            remove()
            remove = self.place(sock("/run/foo/s", user=False))
            for line in ("tmpfs /run tmpfs mode=1777 0 0\n", "tmpfs /run tmpfs X-mount.mode=0777,noexec 0 0\n",
                         "tmpfs /run tmpfs X-mount.owner=nobody,noexec 0 0\n"):
                write(self.root, "etc/fstab", (old or "") + line)
                self.assertEqual([g for g in check.inside_refusals(self.root) if g.startswith(where)],
                                 [hidden("run/foo/s", "run")], line)
            write(self.root, "etc/fstab", (old or "") + "tmpfs /run tmpfs mode=0755,nosuid 0 0\n#tmpfs /run tmpfs mode=1777 0 0\n")
            self.assertEqual([g for g in check.inside_refusals(self.root) if g.startswith(where)], [])
            # An fstab line counts in all its forms too (its lines share one "etc/fstab"), so one written off the box's
            # mounts, through the box's link or a tree link, hides /run whatever its options.
            for line in ("tmpfs /var/run tmpfs mode=0755 0 0\n", "tmpfs /rr tmpfs mode=0755 0 0\n"):
                (self.root / "rr").symlink_to("/run")
                write(self.root, "etc/fstab", (old or "") + line)
                try:
                    self.assertEqual([g for g in check.inside_refusals(self.root) if g.startswith(where)],
                                     [hidden("run/foo/s", "run")], line)
                finally:
                    (self.root / "rr").unlink()
            # A mount point through a link the tree cannot follow (Security 6790413268 repro B).
            (self.root / "data").symlink_to("/srv2")
            write(self.root, "etc/fstab", (old or "") + "tmpfs /data tmpfs mode=1777 0 0\n")
            self.assertEqual(check.unit_made_paths(self.root)[2], [stuck("data", "data", "etc/fstab")])
        finally:
            remove()
            if (self.root / "data").is_symlink():
                (self.root / "data").unlink()
            if old is None:
                fstab.unlink()
            else:
                fstab.write_text(old)

    def test_the_mask_holds_from_the_first_boot(self):
        # #2981 (Security 1): a "-" entry gives no mask to a unit started before the path exists, so
        # the image makes each keeper path at boot, before any main-side unit, and the mask has no "-".
        drop = UNITS / "agentos-.service.d/50-main-side.conf"
        self.assertEqual(ini(drop)["Service"]["InaccessiblePaths"].split(), list(check.KEEPER_PATHS) + [check.BUS_DIR])
        self.assertIn("systemd-tmpfiles-setup.service", ini(drop)["Unit"]["After"].split())
        made = {w[1]: w for w in (l.split() for l in TMPFILES.read_text().splitlines()) if w and w[0] == "d"}
        for p in check.KEEPER_PATHS:
            self.assertEqual(made[p][2], "0700", p)
        self.assertEqual(made["/var/lib/agentos-kernel"][3:5], ["agentos-kernel", "agentos-kernel"])
        names = sorted(n for n in (p.name for p in (self.root / SYSTEM).iterdir())
                       if check.NOEXEC_UNITS.match(n) and n not in check.KEEPER_UNITS + check.NOEXEC_EXEMPT
                       + check.EMPTY_ROOT_UNITS + (check.MOR_UNIT,) + OWN_MASK)
        self.edit("agentos-.service.d/50-main-side.conf", " /var/lib/agentos-kernel", " -/var/lib/agentos-kernel")
        self.edit(EMPTY_RUN_DROPIN, " /var/lib/agentos-kernel", " -/var/lib/agentos-kernel")
        self.assertEqual(self.v(), ["%s: InaccessiblePaths=-/var/lib/agentos-kernel gives no mask while the path is "
                                    "missing; the image makes it at boot (D-154)" % n for n in names])

    def test_an_empty_run_lifts_only_the_keeper_s_run_paths(self):
        # #4392: below a unit's own empty tmpfs a keeper path is not in view, and systemd fails a mask of a
        # path missing there (226/NAMESPACE), so the decoder unit lifts the mask of the /run paths only.
        self.assertEqual(self.v(), [])
        dec = ini(UNITS / EMPTY_RUN)["Service"]
        self.assertEqual(dec["TemporaryFileSystem"], "/run:ro,noexec")
        lift = (MK / "mkosi.extra" / SYSTEM / EMPTY_RUN_DROPIN).read_text()
        self.assertIn("[Service]\nInaccessiblePaths=\nInaccessiblePaths=%s\n" % " ".join(
            p for p in check.KEEPER_PATHS if not p.startswith("/run/")), lift)
        run = [p for p in check.KEEPER_PATHS if p.startswith("/run/")]
        self.assertTrue(run)
        lacks = ["%s: InaccessiblePaths does not hold %s; the main side never sees the keeper's state (D-154)"
                 % (EMPTY_RUN, p) for p in run]
        good = self.unit(EMPTY_RUN).read_text()
        for line, why in (("", "no empty /run"), ("TemporaryFileSystem=/run/agentos", "a tmpfs beside the paths"),
                          ("TemporaryFileSystem=/run/%i", "a specifier"), ("TemporaryFileSystem=/run/x/../..", "a .. step"),
                          ("TemporaryFileSystem=/", "an empty root, not a driver's")):
            with self.subTest(why):
                self.edit(EMPTY_RUN, "TemporaryFileSystem=/run:ro,noexec\n", line + "\n" if line else "")
                got = self.v()
                self.unit(EMPTY_RUN).write_text(good)
                self.assertEqual([l for l in got if l in lacks], lacks)
        # Another entry at /run would be kept in the tmpfs's place (root_mounts).
        for line in ("ReadOnlyPaths=/run", "ReadWritePaths=-/run/", "BindReadOnlyPaths=/srv:/run",
                     "TemporaryFileSystem=/run"):
            with self.subTest(line):
                self.add(EMPTY_RUN, "Service", line)
                got = self.v()
                self.unit(EMPTY_RUN).write_text(good)
                # /run/dbus is then in view and unmasked too (#5818).
                self.assertEqual(got, lacks + ["%s: InaccessiblePaths does not hold %s; a unit that makes no bus call "
                                               "never sees the system bus (#5818)" % (EMPTY_RUN, check.BUS_DIR)])
        # The rest of the mask still holds.
        self.edit(EMPTY_RUN_DROPIN, " /var/lib/agentos-camera", "")
        self.assertEqual(self.v(), ["%s: InaccessiblePaths does not hold /var/lib/agentos-camera; the main side never "
                                    "sees the keeper's state (D-154)" % EMPTY_RUN])

    def test_the_mor_clear_sees_what_it_lists(self):
        # HW-8 (L3 on #5009): masked, /run/agentos-setup reads as empty, and agentos-mor would clear
        # MOR while it holds the card's factors. The rest of the keeper's state stays masked, "-" allowed.
        mor = "agentos-mor.service.d/50-main-side.conf"
        hidden = ini(UNITS / mor)["Service"]["InaccessiblePaths"].split()
        self.assertEqual([w.lstrip("-") for w in hidden],
                         [p for p in check.KEEPER_PATHS if p not in check.MOR_LISTED] + [check.BUS_DIR])
        self.assertNotIn("Unit", ini(UNITS / mor))
        self.edit(mor, "-/var/lib/agentos-homekit", "-/var/lib/agentos-homekit /run/agentos-setup")
        self.assertEqual(self.v(), ["agentos-mor.service: InaccessiblePaths holds /run/agentos-setup, which the MOR "
                                    "clear lists; masked, it reads as empty (HW-8)"])
        self.edit(mor, "-/var/lib/agentos-homekit /run/agentos-setup", "-/var/lib/agentos-homekit /run")
        self.assertEqual(len(self.v()), 2, self.v())
        self.edit(mor, " -/var/lib/agentos-homekit /run -/run/dbus\n", " -/run/dbus\n")
        self.assertEqual(self.v(), ["agentos-mor.service: InaccessiblePaths does not hold /var/lib/agentos-homekit; "
                                    "the main side never sees the keeper's state (D-154)"])
        # Without its own file, the shared mask hides what it lists.
        (self.root / SYSTEM / mor).unlink()
        # And its /run/dbus, with no "-", would fail the unit at early boot (#5818).
        self.assertEqual(len(self.v()), len(check.MOR_LISTED) + 1, self.v())

    def test_the_setup_factors_are_masked_and_removed(self):
        # #2981 (Security 2): the Owner Card's factors are hidden from the main side, and enrollment
        # removes them once it has made the store.
        e = exec_args(ENROLL)
        factors = [arg(e, "passphrase-file"), arg(e, "recovery-file")]
        self.assertEqual({f.rsplit("/", 1)[0] for f in factors}, {"/run/agentos-setup"})
        self.assertIn("/run/agentos-setup", check.KEEPER_PATHS)
        # The staged page authority and its published certificate go with them (OWN-card-flow).
        self.assertEqual(ini(ENROLL)["Service"]["ExecStartPost"].replace("\\\n", " ").split(),
                         ["/usr/bin/rm", "-f"] + factors + [arg(e, "page-ca-file"), arg(e, "page-ca-cert")])

    def test_permissions_start_only_is_refused(self):
        # #2981 (Security 3): it runs every command but ExecStart= with full privileges, as "+" does.
        self.add("agentos-boot-report.service", "Service", "PermissionsStartOnly=yes")
        self.assertEqual(self.v(), ["agentos-boot-report.service: PermissionsStartOnly=yes runs commands with full "
                                    "privileges, outside its device policy and namespace (STO-2c)"])

    def test_what_the_manager_opens_from_the_keeper_s_state_is_refused(self):
        # #2981 (L3 1): a file the service manager opens as root and hands to the unit, a directory it
        # makes and chowns for it, or a bind from above the keeper's state made before the mask.
        reach = ("OpenFile=/var/lib/agentos-kernel/log:log:append", "LoadCredential=x:/var/lib/agentos-store/store",
                 "LoadCredentialEncrypted=x:/var/lib/agentos-store", "EnvironmentFile=-/var/lib/agentos-kernel/env",
                 "StandardInput=file:/var/lib/agentos-store/store", "StandardOutput=file:/var/lib/agentos-kernel/log",
                 "StandardOutput=append:/run/agentos-setup/passphrase", "StandardError=truncate:/var/lib/agentos-kernel/x",
                 "TTYPath=/var/lib/agentos-store/store", "StateDirectory=agentos-store",
                 "StateDirectory=agentos x:agentos-kernel", "RuntimeDirectory=agentos-setup",
                 "BindReadOnlyPaths=/var/lib:/srv/vl", "BindReadOnlyPaths=/:/srv/r", "BindPaths=-/run:/srv/run",
                 "OpenFile=/var/lib", "StateDirectory=.")
        for line in reach:
            with self.subTest(line):
                d = write(self.root, SYSTEM + "agentos-boot-report.service.d/99-probe.conf", "[Service]\n%s\n" % line)
                key, val = line.split("=", 1)
                want = "agentos-boot-report.service: %s=%s reaches the keeper's state (D-154)" % (key, val)
                if key.endswith("Directory"):
                    want = "agentos-boot-report.service: %s=%s reaches the keeper's state (D-154)" % (
                        key, [w for w in val.split() if w != "agentos"][0])
                # #5167: a probe's StateDirectory=agentos also makes /var/lib/agentos a unit-made directory for
                # every unit, so agentos-modem.service's bind through it is refused too; only the probe's own
                # lines are compared here.
                self.assertEqual([l for l in self.v() if l.startswith("agentos-boot-report.service:")], [want])
                self.assertIn(want, check.violations(self.root))
                d.unlink()
        for line in ("LoadCredential=x:%S/agentos-store/store", "EnvironmentFile=/var/lib/%i"):
            with self.subTest(line):
                d = write(self.root, SYSTEM + "agentos-boot-report.service.d/99-probe.conf", "[Service]\n%s\n" % line)
                self.assertEqual(self.v(), ["agentos-boot-report.service: %s: the tree check does not model it (D-154)" % line])
                d.unlink()
        for line in ("LoadCredential=x", "LoadCredential=x:x.cred", "OpenFile=/etc/hostname", "StandardOutput=journal",
                     "BindReadOnlyPaths=/var/lib/agentos:/srv/a", "StateDirectory=agentos", "RuntimeDirectory=agentos-x",
                     "StandardInput=file:/var/lib/agentos/in"):
            with self.subTest(line):
                d = write(self.root, SYSTEM + "agentos-boot-report.service.d/99-probe.conf", "[Service]\n%s\n" % line)
                self.assertEqual([l for l in self.v() if l.startswith("agentos-boot-report.service:")], [])
                d.unlink()

    # REQ: HW-1, STO-2
    def test_a_keeper_path_unit_starts_only_the_keeper_from_its_state(self):
        """OWN-card-flow decision 6: an agentos-keeper .path unit names only a keeper unit and watches only
        the keeper's state."""
        good = self.unit("agentos-keeper-enroll.path").read_text()
        for old, new, want in (
                ("Unit=agentos-keeper-enroll.service", "Unit=agentos-localui.service",
                 "starts agentos-localui.service, not one of the keeper's units (D-154)"),
                ("Unit=agentos-keeper-enroll.service\n", "",
                 "starts agentos-keeper-enroll.service, not one of the keeper's units (D-154)"),
                ("PathExists=/run/agentos-setup/recovery", "PathExists=/run/agentos-page-ca/authority.der",
                 "PathExists=/run/agentos-page-ca/authority.der is outside the keeper's state (D-154)"),
                ("PathExists=/run/agentos-setup/recovery", "PathChanged=/run/agentos-setup/../agentos-x",
                 "PathChanged=/run/agentos-setup/../agentos-x is outside the keeper's state (D-154)"),
                ("PathExists=/run/agentos-setup/recovery", "DirectoryNotEmpty=/run/agentos-setupx",
                 "DirectoryNotEmpty=/run/agentos-setupx is outside the keeper's state (D-154)"),
                ("PathExists=/run/agentos-setup/recovery", "PathExists=/run/agentos-setup/%I",
                 "PathExists=/run/agentos-setup/%I is outside the keeper's state (D-154)"),
                ("PathExists=/run/agentos-setup/recovery\n", "", "watches nothing the tree check reads (D-154)")):
            with self.subTest(new):
                self.edit("agentos-keeper-enroll.path", old, new)
                name = "agentos-keeper-enroll.path"
                if not new.startswith("Unit") and old.startswith("Unit"):
                    # With no Unit=, the path starts its own name's service, which is the enrollment's:
                    # rename it so that default is not a keeper unit.
                    self.unit(name).rename(self.unit("agentos-keeper-other.path"))
                    name = "agentos-keeper-other.path"
                    want = want.replace("agentos-keeper-enroll.service", "agentos-keeper-other.service")
                self.assertEqual(self.v(), ["%s: %s" % (name, want)])
                self.assertIn("%s: %s" % (name, want), check.violations(self.root))
                self.unit(name).unlink()
                self.unit("agentos-keeper-enroll.path").write_text(good)
        # A main-side .path is not the keeper's to check.
        write(self.root, SYSTEM + "agentos-x.path", "[Path]\nPathExists=/run/x\nUnit=agentos-localui.service\n")
        self.assertEqual(self.v(), [])

    def test_only_the_keeper_s_units_are_in_its_slice(self):
        self.add("agentos-localui.service", "Service", "Slice=agentos-keeper.slice")
        self.assertEqual(self.v(), ["agentos-localui.service: in agentos-keeper.slice but not one of the keeper's units (D-154)"])

    def test_a_run_limit_on_a_oneshot_is_refused(self):
        """#3477: systemd ignores RuntimeMaxSec= on a oneshot, so finalize refuses that vacuous bound."""
        self.add("agentos-keeper-rotate@.service", "Service", "RuntimeMaxSec=60")
        self.assertEqual(self.v(), ["agentos-keeper-rotate@.service: RuntimeMaxSec= has no effect on a Type=oneshot "
                                    "unit; bound it with TimeoutStartSec= (#3477)"])

    def test_an_unlisted_keeper_unit_is_refused(self):
        write(self.root, SYSTEM + "agentos-keeper-extra.service", self.unit("agentos-boot-report.service").read_text())
        v = self.v()
        self.assertEqual(v[0], "agentos-keeper-extra.service: an agentos-keeper unit not in KEEPER_UNITS; "
                               "the keeper group is listed in one place (D-154)")
        # The keeper's drop-in reaches it by name, so it is in the slice and unmasked: refused too.
        self.assertIn("agentos-keeper-extra.service: in agentos-keeper.slice but not one of the keeper's units (D-154)", v)

    # REQ: STO-2
    def test_a_drop_in_cannot_change_who_a_keeper_unit_runs_as(self):
        """#5288: PID 1 chowns a unit's *Directory= to whoever it runs as, so every assignment of a keeper
        unit's User=, Group= and DynamicUser=, in its file and every drop-in systemd applies, resets
        included, is the shipped one, and so is the value systemd ends with. One line per cause (#5329)."""
        shipped = {n: tuple(ini(UNITS / n)["Service"].get(k, "") for k in check.USER_KEYS)
                   for n in check.KEEPER_UNITS}
        self.assertEqual(check.KEEPER_USERS, shipped)
        mail = check.KEEPER_USERS["agentos-keeper-mail.service"]
        for rel, line, unit in (
                (SYSTEM + "agentos-keeper-enroll.service.d/b.conf", "User=nobody", "enroll"),
                ("etc/systemd/system/agentos-keeper-enroll.service.d/b.conf", "DynamicUser=yes", "enroll"),
                ("etc/systemd/system/service.d/b.conf", "Group=nogroup", "kernel"),
                (SYSTEM + "agentos-keeper-.service.d/b.conf", "User=agentos-camera", "mail"),
                # Every unit directory, not only /usr/lib and /etc (#5329).
                ("usr/local/lib/systemd/system/agentos-keeper-pageca.service.d/b.conf", "User=nobody", "pageca"),
                ("etc/systemd/system.control/agentos-keeper-kernel.service.d/b.conf", "Group=adm", "kernel"),
                ("etc/systemd/system.attached/agentos-keeper-camera.service.d/b.conf", "User=nobody", "camera"),
                # A reset runs the unit as root; an empty DynamicUser= leaves an earlier yes in place.
                (SYSTEM + "agentos-keeper-mail.service.d/b.conf", "User=", "mail"),
                (SYSTEM + "agentos-keeper-rotate@.service.d/b.conf", "DynamicUser=no", "rotate@")):
            with self.subTest(rel=rel, line=line):
                # Removed in finally, so one failing case leaves nothing behind for the next (#5329).
                remove = self.place({rel: "[Service]\n%s\n" % line})
                try:
                    name = "agentos-keeper-%s.service" % unit
                    key, val = line.split("=", 1)
                    pin = check.KEEPER_USERS[name][check.USER_KEYS.index(key)]
                    shipped = "%s=%s" % (key, pin) if pin else "as root: no %s=" % key
                    got = [g for g in self.v() if g.startswith(name + ": ")]
                    # One refusal, naming the file, even where the value systemd ends with is the bad one too.
                    self.assertEqual(got, ["%s: %s=%s in %s; a keeper unit runs as shipped (%s): PID 1 hands its "
                                           "directories to whoever it runs as (#5288)" % (name, key, val, rel, shipped)])
                finally:
                    remove()
        self.assertEqual(self.v(), [])
        # The shipped value again passes; an override file that leaves it out ends as root.
        remove = self.place({SYSTEM + "agentos-keeper-mail.service.d/b.conf": "[Service]\nUser=%s\n" % mail[0]})
        try:
            self.assertEqual(self.v(), [])
        finally:
            remove()
        self.place({"etc/systemd/system/agentos-keeper-mail.service": MAIL.read_text().replace("User=%s\n" % mail[0], "")})
        self.assertEqual(self.v(), ["agentos-keeper-mail.service: leaves User unset; a keeper unit runs as shipped "
                                    "(User=%s): PID 1 hands its directories to whoever it runs as (#5288)" % mail[0]])

    def test_a_keeper_unit_outside_the_slice_is_refused(self):
        (self.root / SYSTEM / "agentos-keeper-.service.d/90-keeper.conf").unlink()
        v = self.v()
        for n in check.KEEPER_UNITS:
            self.assertIn("%s: Slice is None; the keeper's units run in agentos-keeper.slice (D-154)" % n, v)

    # The TPM device allowlist (#2889 Security later 2).

    def test_a_tpm_device_on_another_unit_is_refused(self):
        for spec in ("/dev/tpmrm0", "/dev/tpm0", "char-tpm", "char-tpmrm", "char-misc", "char-tpm*", "char-*",
                     "/dev/char/10:224"):
            with self.subTest(spec):
                good = self.unit("agentos-modem.service").read_text()
                self.add("agentos-modem.service", "Service", "DeviceAllow=%s rw" % spec)
                want = "agentos-modem.service: DeviceAllow=%s reaches the TPM; only %s may (#2889)" % (spec, ", ".join(check.TPM_UNITS))
                self.assertEqual(self.v(), [want])
                self.assertIn(want, check.violations(self.root))  # mkosi.finalize runs the check
                self.unit("agentos-modem.service").write_text(good)
        for spec in ("char-ttyUSB", "block-*", "/dev/mapper/control"):
            self.assertFalse(check.tpm_spec(spec), spec)

    def test_a_tpm_unit_opens_only_the_resource_manager(self):
        self.add("agentos-keeper-kernel.service", "Service", "DeviceAllow=/dev/tpm0 rw")
        self.assertEqual(self.v(), ["agentos-keeper-kernel.service: DeviceAllow=/dev/tpm0; a TPM unit opens only "
                                    "/dev/tpmrm0 (#2889)"])

    def test_a_tpm_unit_keeps_a_closed_device_policy(self):
        self.add("agentos-keeper-enroll.service", "Service", "DevicePolicy=auto")
        self.edit("agentos-keeper-enroll.service", "DevicePolicy=closed\n", "")
        self.assertEqual(self.v(), ["agentos-keeper-enroll.service: DevicePolicy is auto; a TPM unit sets closed or strict (#2889)"])

    def test_every_other_unit_has_a_closed_device_policy(self):
        for name in ("agentos-boot-report.service", "agentos-health.service", "agentos-drive-id.service"):
            with self.subTest(name):
                good = self.unit(name).read_text()
                self.edit(name, "DevicePolicy=closed\n", "")
                self.assertEqual(self.v(), ["%s: neither PrivateDevices=yes nor DevicePolicy=closed; only %s may reach "
                                            "the TPM (#2889)" % (name, ", ".join(check.TPM_UNITS))])
                self.add(name, "Service", "PrivateDevices=yes")
                self.assertEqual(self.v(), [])
                self.unit(name).write_text(good)
        # The old core's broker is frozen (D-139, #917), as for UPD-10.
        self.assertNotIn("DevicePolicy", self.unit("agentosd.service").read_text())

    def test_no_unit_or_user_is_in_a_tpm_group(self):
        for key in ("SupplementaryGroups=tss", "Group=agentos-egress", "User=agentos-egress"):
            with self.subTest(key):
                d = write(self.root, SYSTEM + "agentos-modem.service.d/99-x.conf", "[Service]\n%s\n" % key)
                self.assertEqual(self.v(), ["agentos-modem.service: %s can open the TPM (#2889)" % key])
                d.unlink()
        sysusers = self.root / "usr/lib/sysusers.d/agentos-setup.conf"
        good = sysusers.read_text()
        for line, want in (("m agentos-kernel tss", "puts agentos-kernel in tss"),
                           ("m agentos-localui agentos-egress", "puts agentos-localui in agentos-egress"),
                           ("u agentos-x -:tss", "gives agentos-x the group tss")):
            with self.subTest(line):
                sysusers.write_text(good + line + "\n")
                n = len(good.splitlines()) + 1
                self.assertEqual(self.v(), ["usr/lib/sysusers.d/agentos-setup.conf:%d: %s, which can open the TPM (#2889)"
                                            % (n, want)])
        sysusers.write_text(good)
        # The resource manager's group is the vault process's (udev), and is listed.
        rules = (MK / "mkosi.extra/usr/lib/udev/rules.d/60-agentos-tpm.rules").read_text()
        self.assertIn('GROUP="agentos-egress"', rules)

    def test_no_user_but_root_has_uid_0(self):
        # #4641 R-g: a passwd line, a userdb record or a sysusers.d u line at uid 0.
        write(self.root, "etc/passwd", "root:x:0:0:root:/root:/bin/sh\nagentos-x:x:900:900::/:/usr/sbin/nologin\n")
        self.assertEqual(self.v(), [])
        for uid in ("0", "00", "000"):
            write(self.root, "etc/passwd", "root:x:0:0:root:/root:/bin/sh\ntoor:x:%s:0::/:/bin/sh\n" % uid)
            self.assertEqual(self.v(), ["etc/passwd:2: toor has uid 0; only root may (#4641)"])
        for uid in (" 0", "+0", "0x0", ""):
            write(self.root, "etc/passwd", "root:x:0:0:root:/root:/bin/sh\ntoor:x:%s:0::/:/bin/sh\n" % uid)
            self.assertEqual(self.v(), ["etc/passwd:2: a line whose uid is not a plain decimal number (#4641)"])
        (self.root / "etc/passwd").unlink()
        rec = write(self.root, "usr/lib/userdb/toor.user", '{"userName": "toor", "uid": 0}')
        self.assertEqual(self.v(), ["usr/lib/userdb/toor.user: a user record with uid 0 other than root's, or not a JSON "
                                    "object (#4641)"])
        for bad in ('{"userName": "toor", "uid": 0.0}', '{"userName": "toor", "uid": "0"}', '{"userName": "toor", "uid": false}'):
            rec.write_text(bad)
            self.assertEqual(len(self.v()), 1, bad)
        rec.write_text('{"userName": "root", "uid": 0}')
        self.assertEqual(self.v(), [])
        rec.unlink()
        sysusers = self.root / "usr/lib/sysusers.d/agentos-setup.conf"
        good = sysusers.read_text()
        n = len(good.splitlines()) + 1
        for line in ("u toor 0", "u! toor 0:900", "u toor 0 - /", "u toor 00", "u toor 000:900"):
            with self.subTest(line):
                sysusers.write_text(good + line + "\n")
                self.assertEqual(self.v(), ["usr/lib/sysusers.d/agentos-setup.conf:%d: gives toor uid 0; only root may "
                                            "(#4641)" % n])
        for line in ("u toor +0", "u toor 0x0", 'u toor "0"', "u toor /bin/sh", "u toor /etc/x:900"):
            with self.subTest(line):
                sysusers.write_text(good + line + "\n")
                self.assertEqual(self.v(), ["usr/lib/sysusers.d/agentos-setup.conf:%d: gives toor a uid that is not - or a "
                                            "plain decimal number (#4641)" % n])
        for line in ("u root 0", "u toor 900", "u toor -:0", "u toor -"):
            with self.subTest(line):
                sysusers.write_text(good + line + "\n")
                self.assertEqual(self.v(), [])

    def test_root_s_home_is_root(self):
        # #6474: EXEC_HOME and unit_rules.py's MANAGER_CONF_DIRS read root's files under /root, so a build
        # step that moves root's home to a service user's directory takes them out of every check.
        write(self.root, "etc/passwd", "root:x:0:0:root:/var/lib/agentos-x:/bin/sh\n")
        self.assertEqual(self.v(), ["etc/passwd:1: root's home is /var/lib/agentos-x, not /root, which every check "
                                    "of root's own files reads (#6474)"])
        write(self.root, "etc/passwd", "root:x:0:0:root:/root:/bin/sh\n")
        self.assertEqual(self.v(), [])
        rec = write(self.root, "etc/userdb/root.user", '{"userName": "root", "uid": 0, "homeDirectory": "/root"}')
        self.assertEqual(self.v(), [])
        for bad in ('{"userName": "root", "uid": 0, "homeDirectory": "/var/lib/agentos-x"}',
                    '{"userName": "root", "perMachine": [{"homeDirectory": "/var/lib/agentos-x"}]}',
                    '{"userName": "root", "binding": {"x": {"homeDirectory": "/var/lib/agentos-x"}}}'):
            with self.subTest(bad):
                rec.write_text(bad)
                self.assertEqual(self.v(), ["etc/userdb/root.user: root's record gives a home other than /root, which "
                                            "every check of root's own files reads (#6474)"])
        rec.unlink()
        sysusers = self.root / "usr/lib/sysusers.d/agentos-setup.conf"
        good = sysusers.read_text()
        n = len(good.splitlines()) + 1
        for line in ('u root 0 "Super User" /var/lib/agentos-x', "u! root 0 - /var/lib/agentos-x /bin/sh"):
            with self.subTest(line):
                sysusers.write_text(good + line + "\n")
                self.assertEqual(self.v(), ["usr/lib/sysusers.d/agentos-setup.conf:%d: gives root the home "
                                            "/var/lib/agentos-x, not /root, which every check of root's own files "
                                            "reads (#6474)" % n])
        for line in ('u root 0 "Super User" /root', "u root 0 - -", "u root 0"):
            with self.subTest(line):
                sysusers.write_text(good + line + "\n")
                self.assertEqual(self.v(), [])
        sysusers.write_text(good)

    def test_a_full_privilege_command_is_refused(self):
        self.add("agentos-boot-report.service", "Service", "ExecStartPre=+/usr/bin/true")
        self.assertEqual(self.v(), ["agentos-boot-report.service: ExecStartPre=+/usr/bin/true runs with full privileges, "
                                    "outside its device policy and namespace (STO-2c)"])
        self.assertEqual(check.FULL_PRIVILEGE_EXEMPT, ("agentos-egress.service",))
        # HW12-port1-set: the page's unit runs exactly its two firewall commands as root, and nothing else;
        # so does the edge link's (EDGE-link-core c2c).
        self.assertEqual([(u, k) for u, k, _ in check.FULL_PRIVILEGE_COMMANDS],
                         [("agentos-localui.service", "ExecStartPre"), ("agentos-localui.service", "ExecStopPost"),
                          ("agentos-link.service", "ExecStartPre"), ("agentos-link.service", "ExecStopPost"),
                          ("agentos-keeper-link-capture.service", "ExecStartPre"),
                          ("agentos-keeper-link-capture.service", "ExecStopPost"),
                          ("agentosd.service", "ExecStartPre")])
        self.add("agentos-localui.service", "Service", "ExecStartPost=+/usr/bin/true")
        self.assertIn("agentos-localui.service: ExecStartPost=+/usr/bin/true runs with full privileges, "
                      "outside its device policy and namespace (STO-2c)", self.v())
        self.edit("agentos-localui.service", "+/usr/sbin/nft flush set inet agentos_inbound page",
                  "+/usr/sbin/nft flush ruleset")
        self.assertIn("agentos-localui.service: ExecStopPost=+/usr/sbin/nft runs with full privileges, "
                      "outside its device policy and namespace (STO-2c)", self.v())

    # #2899: the unlock unit.

    def test_the_unlock_unit_gets_no_descriptor_past_2(self):
        for line in ("OpenFile=/etc/hostname", "Sockets=agentos-x.socket", "FileDescriptorStoreMax=1",
                     "AmbientCapabilities=CAP_SYS_ADMIN", "SecureBits=keep-caps"):
            with self.subTest(line):
                good = self.unit("agentos-keeper-kernel.service").read_text()
                self.add("agentos-keeper-kernel.service", "Service", line)
                key, val = line.split("=", 1)
                self.assertEqual(self.v(), [unlock_refusal(key, val, check.UNLOCK_DESCRIPTOR)])
                self.unit("agentos-keeper-kernel.service").write_text(good)

    def test_a_later_empty_assignment_does_not_hide_a_descriptor(self):
        # #4306: systemd 257.13 never resets Sockets= and keeps the earlier FileDescriptorStoreMax= past an
        # empty one, so the check reads every non-empty assignment, in the unit or a drop-in.
        for key, val in (("Sockets", "a.socket"), ("FileDescriptorStoreMax", "4"), ("OpenFile", "/etc/hostname"),
                         ("AmbientCapabilities", "CAP_SYS_ADMIN"), ("SecureBits", "keep-caps")):
            with self.subTest(key):
                d = write(self.root, SYSTEM + "agentos-keeper-kernel.service.d/99.conf",
                          "[Service]\n%s=%s\n%s=\n" % (key, val, key))
                self.assertEqual(self.v(), [unlock_refusal(key, val, check.UNLOCK_DESCRIPTOR,
                                                           SYSTEM + "agentos-keeper-kernel.service.d/99.conf")])
                d.unlink()
        self.assertEqual(self.v(), [])

    # #4644: one closed list of what the unlock unit may assign to each key that could hand it a descriptor
    # or a privilege, or start a unit or a reboot when it stops; no empty or later assignment hides a value.
    UNLOCK_BAD = (("Service", "Sockets", "a.socket"), ("Service", "OpenFile", "/etc/hostname"),
                  ("Service", "FileDescriptorStoreMax", "4"), ("Service", "AmbientCapabilities", "CAP_SYS_ADMIN"),
                  ("Service", "SecureBits", "keep-caps"), ("Unit", "StartLimitAction", "reboot"),
                  ("Unit", "FailureAction", "reboot-force"), ("Service", "StartLimitAction", "reboot"),
                  ("Service", "FailureAction", "reboot-force"), ("Unit", "SuccessAction", "reboot"),
                  ("Unit", "JobTimeoutAction", "reboot-force"), ("Unit", "OnFailure", "reboot.target"),
                  ("Unit", "OnSuccess", "reboot.target"))

    def test_the_unlock_unit_assignments_are_one_closed_list(self):
        self.assertEqual(sorted((s, k, a) for s, k, a, _ in check.UNLOCK_ASSIGNMENTS),
                         sorted((s, k, {"FileDescriptorStoreMax": ("0",)}.get(k, ("none",) if k.endswith("Action") else ()))
                                for s, k, _ in self.UNLOCK_BAD))
        self.assertEqual({w for *_, w in check.UNLOCK_ASSIGNMENTS},
                         {check.UNLOCK_DESCRIPTOR, check.UNLOCK_ACTION, check.UNLOCK_START})

    def test_no_later_assignment_hides_an_unlock_unit_value(self):
        # The value in the unit, then an empty or another assignment in a later drop-in; or both in one drop-in.
        # Dependencies such as OnFailure= never reset; for the rest the check does not rest on how they do.
        name = "agentos-keeper-kernel.service"
        rule = {(s, k): (a, w) for s, k, a, w in check.UNLOCK_ASSIGNMENTS}
        for section, key, val in self.UNLOCK_BAD:
            allowed, why = rule[section, key]
            want = [unlock_refusal(key, val, why)]
            for later in ("", "none", "0"):
                with self.subTest(section=section, key=key, later=later, form="unit then drop-in"):
                    good = self.unit(name).read_text()
                    self.add(name, section, "%s=%s" % (key, val))
                    d = write(self.root, SYSTEM + name + ".d/99.conf", "[%s]\n%s=%s\n" % (section, key, later))
                    # The later value is checked too: only an empty one or one on the key's list adds nothing.
                    extra = [] if later == "" or later in allowed else [
                        unlock_refusal(key, later, why, SYSTEM + name + ".d/99.conf")]
                    self.assertEqual(self.v(), want + extra)
                    d.unlink()
                    self.unit(name).write_text(good)
            with self.subTest(section=section, key=key, form="one drop-in"):
                d = write(self.root, SYSTEM + name + ".d/99.conf", "[%s]\n%s=%s\n%s=\n" % (section, key, val, key))
                self.assertEqual(self.v(), [unlock_refusal(key, val, why, SYSTEM + name + ".d/99.conf")])
                d.unlink()
        self.assertEqual(self.v(), [])

    def test_only_the_exact_listed_value_passes(self):
        # Another case or spelling of a listed value is refused, whatever systemd would make of it.
        name = "agentos-keeper-kernel.service"
        for section, key, val, why in (("Unit", "FailureAction", "None", check.UNLOCK_ACTION),
                                       ("Service", "FailureAction", "NONE", check.UNLOCK_ACTION),
                                       ("Service", "FileDescriptorStoreMax", "00", check.UNLOCK_DESCRIPTOR)):
            with self.subTest(section=section, key=key, val=val):
                d = write(self.root, SYSTEM + name + ".d/99.conf", "[%s]\n%s=%s\n" % (section, key, val))
                self.assertEqual(self.v(), [unlock_refusal(key, val, why, SYSTEM + name + ".d/99.conf")])
                d.unlink()

    def test_the_listed_values_pass(self):
        # FileDescriptorStoreMax=0 keeps no descriptor; an action of none reboots nothing.
        name = "agentos-keeper-kernel.service"
        for section, key, allowed, _ in check.UNLOCK_ASSIGNMENTS:
            for val in allowed:
                with self.subTest(section=section, key=key, val=val):
                    good = self.unit(name).read_text()
                    self.add(name, section, "%s=%s" % (key, val))
                    d = write(self.root, SYSTEM + name + ".d/99.conf", "[%s]\n%s=%s\n" % (section, key, val))
                    self.assertEqual(self.v(), [])
                    d.unlink()
                    self.unit(name).write_text(good)

    def test_a_socket_unit_for_the_unlock_step_is_refused(self):
        write(self.root, SYSTEM + "agentos-keeper-kernel.socket", "[Socket]\nListenStream=/run/x.sock\n")
        write(self.root, SYSTEM + "other.socket", "[Socket]\nListenStream=/run/y.sock\nService=agentos-keeper-kernel.service\n")
        self.assertEqual(self.v(), [
            "agentos-keeper-kernel.socket: starts agentos-keeper-kernel.service with its sockets; nothing reaches the "
            "unlock step past descriptor 2 (#2899)",
            "other.socket: starts agentos-keeper-kernel.service with its sockets; nothing reaches the unlock step past "
            "descriptor 2 (#2899)"])

    def test_the_unlock_unit_sets_no_new_privileges(self):
        self.edit("agentos-keeper-kernel.service", "NoNewPrivileges=yes\n", "")
        self.assertEqual(self.v(), ["agentos-keeper-kernel.service: NoNewPrivileges is not yes (#2899)"])

    # #2897: the unit that opens the counter anchor.

    def test_the_unlock_unit_bounds_its_restarts(self):
        u = ini(KERNEL)
        self.assertEqual(u["Unit"]["StartLimitBurst"], "3")
        self.assertEqual(u["Unit"]["StartLimitIntervalSec"], "infinity")
        self.assertEqual(u["Service"]["Restart"], "on-failure")
        cases = (("StartLimitBurst=3\n", "", "StartLimitBurst is None; must be 1 to 5, so a crash loop cannot wear the TPM counter (#2897)"),
                 ("StartLimitBurst=3\n", "StartLimitBurst=100\n", "StartLimitBurst is 100; must be 1 to 5, so a crash loop cannot wear the TPM counter (#2897)"),
                 ("StartLimitIntervalSec=infinity\n", "", "StartLimitIntervalSec is None; a zero or unset interval does not bound restarts (#2897)"),
                 ("StartLimitIntervalSec=infinity\n", "StartLimitIntervalSec=0\n", "StartLimitIntervalSec is 0; a zero or unset interval does not bound restarts (#2897)"),
                 ("StartLimitIntervalSec=infinity\n", "StartLimitIntervalSec=0s\n", "StartLimitIntervalSec is 0s; a zero or unset interval does not bound restarts (#2897)"),
                 ("StartLimitBurst=3\n", "StartLimitBurst=3\nStartLimitAction=reboot\n", unlock_refusal("StartLimitAction", "reboot", check.UNLOCK_ACTION)[len("agentos-keeper-kernel.service: "):]),
                 ("StartLimitBurst=3\n", "StartLimitBurst=3\nFailureAction=reboot-force\n", unlock_refusal("FailureAction", "reboot-force", check.UNLOCK_ACTION)[len("agentos-keeper-kernel.service: "):]),
                 ("StartLimitBurst=3\n", "StartLimitBurst=3\nSuccessAction=reboot\n", unlock_refusal("SuccessAction", "reboot", check.UNLOCK_ACTION)[len("agentos-keeper-kernel.service: "):]),
                 ("StartLimitBurst=3\n", "StartLimitBurst=3\nJobTimeoutAction=reboot-force\n", unlock_refusal("JobTimeoutAction", "reboot-force", check.UNLOCK_ACTION)[len("agentos-keeper-kernel.service: "):]),
                 ("[Service]\n", "[Service]\nStartLimitBurst=100\n", "a start limit outside [Unit]'s StartLimitBurst= and StartLimitIntervalSec=; the tree check does not model it (#2897)"))
        for old, new, want in cases:
            with self.subTest(new or old):
                good = self.unit("agentos-keeper-kernel.service").read_text()
                self.edit("agentos-keeper-kernel.service", old, new)
                self.assertEqual(self.v(), ["agentos-keeper-kernel.service: " + want])
                self.unit("agentos-keeper-kernel.service").write_text(good)

    # #2998: after the unlock cap (#2977) no restart in the same boot unlocks, so a kernel that came up
    # and then failed reboots the box, at most twice an hour; one refused at its start does not.

    def test_a_kernel_that_came_up_and_failed_reboots_the_box(self):
        k = exec_args(KERNEL)
        kern = k[k.index("--") + 1:]
        u = ini(KERNEL)
        self.assertEqual(arg(kern, "up"), "/run/agentos-kernel/up")
        self.assertIn(arg(kern, "up"), check.KERNEL_REBOOT)
        self.assertEqual(u["Service"]["ExecStopPost"], check.KERNEL_REBOOT)
        self.assertEqual(u["Service"]["Restart"], "on-failure")
        # /run/agentos-kernel outlives a stop (#3073), so each start removes the last start's "up" first.
        self.assertEqual(check.KERNEL_UP_CLEAR, "/usr/bin/rm -f " + arg(kern, "up"))
        self.assertIn(check.KERNEL_UP_CLEAR, exec_lines(KERNEL, "ExecStartPre"))

    def test_the_reboot_follows_only_a_kernel_that_came_up(self):
        # The command as systemd runs it ($$ is one $), with the "up" file and systemd-run moved into a
        # temporary directory: it asks for the boot-timed reboot only after a failure of a kernel that
        # made "up".
        argv = shlex.split(check.KERNEL_REBOOT.replace("$$", "$"))
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            run, calls = d / "systemd-run", d / "calls"
            write(d, "systemd-run", '#!/bin/sh\necho "$*" >> %s\n' % calls, 0o755)
            script = argv[2].replace("/run/agentos-kernel/up", str(d / "up")).replace("/usr/bin/systemd-run", str(run))
            for result, up, want in (("success", True, False), ("exit-code", True, True), ("signal", True, True),
                                     ("core-dump", True, True), ("exit-code", False, False), ("signal", False, False)):
                with self.subTest(result=result, up=up):
                    (d / "up").unlink(missing_ok=True)
                    calls.unlink(missing_ok=True)
                    if up:
                        (d / "up").touch()
                    subprocess.run([argv[0], argv[1], script], env={"SERVICE_RESULT": result}, check=True)
                    got = calls.read_text() if calls.exists() else ""
                    self.assertEqual(got, "--on-boot=30min --unit=agentos-kernel-reboot /usr/bin/systemctl reboot\n" if want else "")

    def test_any_other_reboot_of_the_unlock_unit_is_refused(self):
        name = "agentos-keeper-kernel.service"
        stop = "ExecStopPost=" + check.KERNEL_REBOOT + "\n"
        guard = "if [ \"$$SERVICE_RESULT\" != success ] && [ -e /run/agentos-kernel/up ]; then "
        why = "can reboot the box; its one reboot is ExecStopPost=KERNEL_REBOOT, after a kernel that came up and no " \
              "sooner than 30 minutes into the boot (#2897, #2998)"
        cases = ((stop, stop.replace(guard, "if true; then "), "ExecStopPost=/usr/bin/sh " + why),
                 (stop, stop.replace("--on-boot=30min", "--on-boot=1s"), "ExecStopPost=/usr/bin/sh " + why),
                 (stop, stop.replace("ExecStopPost=", "ExecStopPost=-"), "ExecStopPost=-/usr/bin/sh " + why),
                 (stop, stop + "ExecStopPost=/usr/bin/systemctl reboot\n", "ExecStopPost=/usr/bin/systemctl " + why),
                 ("[Service]\n", "[Service]\nExecStartPre=/usr/bin/systemd-run --on-active=1 /usr/bin/true\n",
                  "ExecStartPre=/usr/bin/systemd-run " + why),
                 ("[Unit]\n", "[Unit]\nOnFailure=reboot.target\n",
                  unlock_refusal("OnFailure", "reboot.target", check.UNLOCK_START)[len(name + ": "):]))
        for old, new, want in cases:
            with self.subTest(new):
                good = self.unit(name).read_text()
                self.edit(name, old, new)
                self.assertEqual(self.v(), [name + ": " + want])
                self.unit(name).write_text(good)
        # Without the line the kernel stays down after the cap, as before #2998, which the check allows.
        self.edit(name, stop, "")
        self.assertEqual(self.v(), [])

    def test_the_reboot_needs_each_start_to_clear_the_last_up(self):
        # #3073 keeps /run/agentos-kernel across a stop: without the removal, a start refused after a good
        # one finds that start's "up", and its ExecStopPost= asks for the reboot.
        name = "agentos-keeper-kernel.service"
        clear = "ExecStartPre=" + check.KERNEL_UP_CLEAR + "\n"
        why = ("no ExecStartPre=%s; a start refused after a good one would find the last start's \"up\" and "
               "reboot the box (#2897, #2998)" % check.KERNEL_UP_CLEAR)
        for new in ("", clear.replace("=", "=-", 1), clear.replace("/up", "/up.old")):
            with self.subTest(new):
                good = self.unit(name).read_text()
                self.edit(name, clear, new)
                self.assertEqual(self.v(), [name + ": " + why])
                self.unit(name).write_text(good)
        # Without the reboot line the file reboots nothing, so its removal is not required.
        good = self.unit(name).read_text()
        self.edit(name, clear, "")
        self.edit(name, "ExecStopPost=" + check.KERNEL_REBOOT + "\n", "")
        self.assertEqual(self.v(), [])
        self.unit(name).write_text(good)

    # UPD-10 (#2875) on the new units: noexec_violations covers every agentos unit.

    def test_the_keeper_s_units_run_nothing_from_writable_storage(self):
        for name in check.KEEPER_UNITS:
            with self.subTest(name):
                good = self.unit(name).read_text()
                self.edit(name, "NoExecPaths=/\n", "")
                self.assertEqual(check.noexec_violations(self.root),
                                 ["%s: NoExecPaths does not hold /; must be NoExecPaths=/ (UPD-10)" % name])
                self.unit(name).write_text(good)


class MadeAllowTest(unittest.TestCase):
    """#5167 re-plan 4: every unit-file and fstab line for which PID 1 makes, links or mounts a host path
    is on image/mkosi/made.allow. Rounds 1 to 3 refused the shapes of value known to reach a unit-made
    directory's way and each review found one more (the last: a bind of / that aliases the whole tree);
    the list fixes the set of such lines, so any new route fails the build until it is reviewed."""
    # REQ: STO-2
    setUp, unit, edit = KeeperTreeTest.setUp, KeeperTreeTest.unit, KeeperTreeTest.edit

    def refused(self):
        return check.made_allow_violations(self.root)

    def entry(self, rel, value):
        return "entry: %s\t%s" % (rel, value)

    def test_the_shipped_tree_passes_and_the_list_has_its_header(self):
        text = (MK / check.MADE_ALLOW).read_text()
        self.assertTrue(text.startswith(check.MADE_ALLOW_HEADER))
        self.assertEqual(self.refused(), [])
        got = set(check.made_entries(self.root))
        self.assertLessEqual(got, check.made_allowed())
        # The shipped units' own lines are there, and none of the list's lines is a read or a name.
        self.assertIn((SYSTEM + "agentos-keeper-rotate.socket", "[Socket] ListenStream=/run/agentos-keeper/rotate.sock"), got)
        self.assertIn(("usr/lib/systemd/system/tmp.mount", "[Mount] What=tmpfs"), check.made_allowed())
        for rel, value in check.made_allowed():
            key = value.split("] ", 1)[-1].split("=", 1)[0] if value.startswith("[") else None
            self.assertFalse(key in check.PID1_READS or key in check.PID1_NAMES, value)

    def test_a_mount_that_aliases_a_path_is_refused(self):
        # Security 6763789301 and L3 6763810610 (#5247): a bind of / joins its shared peer group, so a
        # bind below /srv/r lands on /var/lib/zq, and StateDirectory=zq's chown hands /etc over. Then the
        # same class: a bind of an ancestor, a subdirectory mount, and a bind with no '/' in any line.
        zq = ("zz.service", "[Service]\nStateDirectory=zq\nUser=nobody\n")
        cases = {
            "bind of / and a bind below it": [zq, ("srv-r.mount", "[Mount]\nWhat=/\nWhere=/srv/r\nOptions=bind,noexec\n"),
                                             ("srv-r-var-lib-zq.mount", "[Mount]\nWhat=/etc\nWhere=/srv/r/var/lib/zq\n"
                                              "Options=bind,noexec\n")],
            "bind of / and a socket link below it": [zq, ("srv-r.mount", "[Mount]\nWhat=/\nOptions=bind\n"),
                                                     ("zs.socket", "[Socket]\nListenStream=/run/zs\nSymlinks=/srv/r/var/lib/zq\n")],
            "bind of an ancestor": [zq, ("srv-v.mount", "[Mount]\nWhat=/var/lib\nWhere=/srv/v\nOptions=bind\n")],
            "a subdirectory mount": [zq, ("srv-s.mount", "[Mount]\nWhat=/dev/vda1\nWhere=/srv/s\n"
                                          "Options=X-mount.subdir=var/lib\n")],
            "a bind with no '/' in its lines": [("tmp.mount.d/x.conf", "[Mount]\nWhat=var\nOptions=bind\n")],
            "another root": [("zr.service", "[Service]\nRootDirectory=/srv/r\nMountImages=/srv/i.raw:/var/lib/zq\n")],
            "a directory": [("zd.service", "[Service]\nRuntimeDirectory=zd\n")],
        }
        for case, files in cases.items():
            with self.subTest(case=case):
                written = [write(self.root, SYSTEM + name, text) for name, text in files]
                got = self.refused()
                want = [(SYSTEM + name, v) for name, _ in files for v in
                        (("[%s] %s" % (sec, ln)) for sec, ln in self.lines(files, name))]
                self.assertTrue(want)
                for rel, value in want:
                    self.assertIn(self.entry(rel, value), " | ".join(got))
                self.assertIn("not on the PID 1 path allowlist", " | ".join(check.violations(self.root)))
                for f in written:
                    f.unlink()

    def lines(self, files, name):
        # The lines of NAME in FILES the list holds: every [Mount] line, else a '/' or a *Directory= setting.
        text = dict(files)[name]
        out = []
        for section, key, v in check.config_lines(text.encode()):
            if section == "Mount" or (key in check.UNIT_MADE_DIRS or "/" in v):
                out.append((section, "%s=%s" % (key, v)))
        return out

    def test_an_fstab_bind_is_refused(self):
        fstab = (MK / "mkosi.extra/etc/fstab").read_text()
        write(self.root, "etc/fstab", fstab + "/run /srv/r none bind 0 0\n# /x /y none bind 0 0\n")
        write(self.root, SYSTEM + "zq.socket", "[Socket]\nListenStream=/srv/r/zq\n")
        got = " | ".join(self.refused())
        self.assertIn(self.entry("etc/fstab", "/run /srv/r none bind 0 0"), got)
        self.assertIn(self.entry(SYSTEM + "zq.socket", "[Socket] ListenStream=/srv/r/zq"), got)
        self.assertNotIn("/x /y", got)

    def test_a_listed_line_counts_only_in_its_own_file_and_section(self):
        line = "ListenStream=/run/agentos-keeper/rotate.sock"
        write(self.root, SYSTEM + "zz.socket", "[Socket]\n%s\n" % line)
        self.edit("agentos-keeper-rotate.socket", "[Socket]\n", "[Service]\n%s\n[Socket]\n" % line)
        self.assertEqual(self.refused(), [
            "%s: %s: not on the PID 1 path allowlist (image/mkosi/made.allow, #5167); review the line (what PID 1 "
            "makes, links or mounts for it, and whether that can name or alias a step of a service directory's way), "
            "then add the entry after 'entry:' to that file (mkosi.finalize --made-allowlist ROOT only lists what a "
            "tree holds, it reviews nothing); %s" % (rel, value, self.entry(rel, value))
            for rel, value in ((SYSTEM + "agentos-keeper-rotate.socket", "[Service] " + line),
                               (SYSTEM + "zz.socket", "[Socket] " + line))])
        # An edited value is a new line too.
        self.edit("agentos-keeper-rotate.socket", "[Service]\n%s\n" % line, "")
        self.edit("agentos-keeper-rotate.socket", line, line + "2")
        self.assertIn(self.entry(SYSTEM + "agentos-keeper-rotate.socket", "[Socket] %s2" % line),
                      " | ".join(self.refused()))

    def test_reads_and_names_are_not_listed(self):
        write(self.root, SYSTEM + "zz.service", "[Unit]\nAfter=a/b.service\nConditionPathExists=/x\nRequiresMountsFor=/y\n"
              "[Service]\nInaccessiblePaths=/z\nExecStart=/usr/bin/true\nType=oneshot\n")
        self.assertEqual(self.refused(), [])

    def test_a_driver_s_units_are_listed_only_for_a_listed_driver(self):
        # DRIVER_TEMPLATE is the list for a driver's units; an unlisted name has none of its lines.
        units = check.driver_units("scale")
        for rel, text in units.items():
            write(self.root, rel, text)
        sock = ("usr/lib/systemd/system/agentos-driver-scale.socket", "[Socket] ListenStream=/run/agentos-drivers/scale.sock")
        self.assertIn(self.entry(*sock), " | ".join(self.refused()))
        self.assertNotIn(sock, check.made_allowed())
        with unittest.mock.patch.object(check, "driver_entries", return_value=([{"name": "scale"}], [])):
            self.assertEqual(self.refused(), [])

    def test_every_way_a_line_reaches_the_list(self):
        # L3 6766724100 (#5270): a unit file reached by a link from outside the unit directories, a path
        # value that does not open with '/', and an fstab line holding '#' past its start are each listed.
        write(self.root, "opt/x/zl.service", "[Service]\nListenStream=/run/zl\n")
        (self.root / SYSTEM / "zl.service").symlink_to("/opt/x/zl.service")
        write(self.root, SYSTEM + "zo.service", "[Service]\nStandardOutput=file:/var/log/zo\nBindPaths=-/:/srv/r\n")
        write(self.root, "etc/fstab", (MK / "mkosi.extra/etc/fstab").read_text() + "/ /srv/r none bind,x#y 0 0\n")
        got = " | ".join(self.refused())
        for rel, value in (("opt/x/zl.service", "[Service] ListenStream=/run/zl"),
                           (SYSTEM + "zo.service", "[Service] StandardOutput=file:/var/log/zo"),
                           (SYSTEM + "zo.service", "[Service] BindPaths=-/:/srv/r"),
                           ("etc/fstab", "/ /srv/r none bind,x#y 0 0")):
            self.assertIn(self.entry(rel, value), got)

    def test_a_manager_environment_is_refused(self):
        # Security 6766645273 (#5270): ManagerEnvironment=SYSTEMD_UNIT_PATH moves PID 1's unit search to a
        # directory the check never walks, so an ancestor bind and a unit-made directory there passed.
        write(self.root, "usr/share/zz/srv-v.mount", "[Mount]\nWhat=/var/lib\nWhere=/srv/v\nOptions=bind\n")
        write(self.root, "usr/share/zz/zz.service", "[Service]\nStateDirectory=zq\nUser=nobody\n")
        for rel in ("usr/lib/systemd/system.conf.d/60-zz.conf", "etc/systemd/system.conf",
                    "usr/local/lib/systemd/system.conf", "usr/lib/systemd/system.conf"):
            for text in ("[Manager]\nManagerEnvironment=SYSTEMD_UNIT_PATH=/usr/share/zz:\n",
                         "[Manager]\nManagerEnvironment=A=1\n", "[X]\nManagerEnvironment=A=1\n"):
                with self.subTest(rel=rel, text=text):
                    f = write(self.root, rel, text)
                    want = ("%s: sets ManagerEnvironment=, which PID 1 applies to itself (SYSTEMD_UNIT_PATH moves "
                            "where it loads units from); the tree check never passes one (#5167)" % rel)
                    self.assertEqual(check.manager_environment_violations(self.root), [want])
                    self.assertIn(want, check.violations(self.root))
                    f.unlink()
        # Every other manager line is reviewed through the list, so a key systemd adds later is too.
        write(self.root, "usr/lib/systemd/system.conf.d/60-zz.conf", "[Manager]\nDefaultEnvironment=A=1\n")
        self.assertEqual(check.manager_environment_violations(self.root), [])
        self.assertIn(self.entry("usr/lib/systemd/system.conf.d/60-zz.conf", "[Manager] DefaultEnvironment=A=1"),
                      " | ".join(self.refused()))
        self.assertIn(("usr/lib/systemd/system.conf.d/50-agentos-nodump.conf", "[Manager] DefaultLimitCORE=0"),
                      check.made_allowed())
        write(self.root, "usr/lib/systemd/system.conf.d/60-zz.conf", "[Manager]\nA=\0\n")
        self.assertIn("unreadable", " ".join(check.manager_environment_violations(self.root)))

    def test_regenerate_and_missing(self):
        write(self.root, SYSTEM + "zz.socket", "[Socket]\nListenStream=/run/zz\n")
        text = check.made_allowlist_text(self.root)
        self.assertTrue(text.startswith(check.MADE_ALLOW_HEADER))
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / check.MADE_ALLOW
            p.write_text(text)
            allowed = check.made_allowed(str(p))
            self.assertEqual(allowed, set(check.made_entries(self.root)))
            self.assertEqual(check.made_allow_violations(self.root, allowed), [])
            out = io.StringIO()
            with unittest.mock.patch.object(sys, "argv", ["mkosi.finalize", "--made-allowlist", str(self.root)]), \
                    contextlib.redirect_stdout(out):
                check.main()
            self.assertEqual(out.getvalue(), text)
        with unittest.mock.patch.object(check, "made_allowed", return_value=None):
            self.assertEqual(check.made_allow_violations(self.root),
                             ["made.allow: missing; every unit-file and fstab line for which PID 1 makes, links or "
                              "mounts a host path must be on it (#5167)"])


class KeeperUnitsTest(unittest.TestCase):
    """The keeper's unit files against the mains they run."""

    def test_the_units_agree_with_each_other_and_the_mains(self):
        e, k = exec_args(ENROLL), exec_args(KERNEL)
        self.assertEqual(e[0], "/usr/lib/agentos/agentos-enroll")
        self.assertEqual(k[0], "/usr/lib/agentos/agentos-unlock")
        i = k.index("--")
        unlock, kern = k[1:i], k[i + 1:]
        self.assertEqual(arg(unlock, "exec"), "/usr/lib/agentos/agentos-kernel")
        self.assertEqual(arg(unlock, "store"), arg(e, "state") + "/store")
        self.assertEqual(arg(kern, "anchor-dir"), arg(e, "anchor-dir"))
        self.assertEqual(arg(kern, "log"), arg(e, "log"))
        self.assertEqual((arg(unlock, "uid"), arg(unlock, "gid")), ("@uid:agentos-kernel", "@gid:agentos-kernel"))
        self.assertEqual((arg(e, "kernel-uid"), arg(e, "kernel-gid")), ("@uid:agentos-kernel", "@gid:agentos-kernel"))
        # Every flag the units pass is one the main defines.
        for cmd, words in (("agentos-enroll", e[1:]), ("agentos-unlock", unlock), ("agentos-kernel", kern)):
            flags = go_flags(cmd)
            for w in words:
                if w.startswith("-"):
                    self.assertIn(w[1:], flags, "%s %s" % (cmd, w))
        # The store's path is the conditions'.
        store = arg(unlock, "store")
        conds = re.findall(r"^ConditionPathExists=(.*)$", ENROLL.read_text(), re.M)
        self.assertEqual(conds, ["!" + store, arg(e, "passphrase-file"), arg(e, "recovery-file"), arg(e, "page-ca-file")])
        self.assertEqual(re.findall(r"^ConditionPathExists=(.*)$", KERNEL.read_text(), re.M), [store])
        # Enrollment comes first, and makes the kernel's state directory for the kernel's user.
        self.assertIn("agentos-keeper-enroll.service", ini(KERNEL)["Unit"]["After"].split())
        self.assertIn("-o agentos-kernel -g agentos-kernel /var/lib/agentos-kernel", ini(ENROLL)["Service"]["ExecStartPre"])
        self.assertEqual(sorted(check.KEEPER_PATHS), sorted({arg(e, "state"), arg(e, "log").rsplit("/", 1)[0],
                                                             arg(e, "passphrase-file").rsplit("/", 1)[0],
                                                             arg(exec_args(MAIL), "dir"),
                                                         arg(exec_args(UNITS / "agentos-keeper-camera.service"), "dir"),
                                                         arg(exec_args(UNITS / "agentos-keeper-homekit.service"), "dir"),
                                                             arg(e, "first-edge").rsplit("/", 1)[0]}))

    def test_the_kernel_owns_its_socket_directory_when_it_binds(self):
        # #3073: systemd chowns a RuntimeDirectory= to the unit's user, root here, at every command's
        # spawn, so a chown in ExecStartPre= is undone before ExecStart and the kernel cannot bind.
        k = exec_args(KERNEL)
        kern = k[k.index("--") + 1:]
        run = {arg(kern, "owner-sock").rsplit("/", 1)[0], arg(kern, "meter-sock").rsplit("/", 1)[0]}
        self.assertEqual(run, {"/run/agentos-kernel"})
        s = ini(KERNEL)["Service"]
        self.assertNotIn("RuntimeDirectory", s)
        self.assertNotIn("User", s)
        self.assertEqual(exec_lines(KERNEL, "ExecStartPre"),
                         ["/usr/bin/install -d -m 0711 -o agentos-kernel -g agentos-kernel /run/agentos-kernel",
                          check.KERNEL_UP_CLEAR])

    def test_the_users_exist_and_none_is_in_a_tpm_group(self):
        lines = [l.split() for l in SYSUSERS.read_text().splitlines() if l.strip() and not l.startswith("#")]
        users = {w[1] for w in lines if w[0] == "u"}
        for unit in (ENROLL, KERNEL, MAIL):
            for w in exec_args(unit):
                if "@uid:" in w or w.startswith("@gid:"):
                    self.assertIn(w.split("@", 1)[1][4:], users)
        self.assertFalse([w for w in lines if w[0] == "m"])

    def test_with_uids_swaps_group_names_for_gids(self):
        out = subprocess.run([str(WITH_UIDS), "echo", "@gid:root", "@uid:root", "x@gid:root"],
                             capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout, "0 0 x@gid:root\n")
        bad = subprocess.run([str(WITH_UIDS), "echo", "@gid:agentos-no-such-user"], capture_output=True, text=True)
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(bad.stdout, "")

    # REQ: CLK-1
    def test_with_uids_swaps_a_last_uid_field_and_keeps_descriptor_3_from_its_lookups(self):
        """MAIL-unit: the kernel's -clerk name=socket,uid takes the clerk's user's uid in its last field,
        and a clerk's key on descriptor 3 reaches the command it runs, never the lookups' processes."""
        out = subprocess.run([str(WITH_UIDS), "echo", "mail=/run/m.sock,@uid:root", "a,b,@uid:root", "x@uid:root",
                              "m,@gid:root"], capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout, "mail=/run/m.sock,0 a,b,0 x@uid:root m,@gid:root\n")
        bad = subprocess.run([str(WITH_UIDS), "echo", "mail=/run/m.sock,@uid:agentos-no-such-user"],
                             capture_output=True, text=True)
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(bad.stdout, "")
        with tempfile.TemporaryDirectory() as d:
            # An id that fails if it holds descriptor 3, and a command that says whether it does; the
            # outer shell opens descriptor 3 as the service manager's OpenFile= does.
            write(pathlib.Path(d), "id", "#!/bin/sh\n[ -e /proc/self/fd/3 ] && exit 9\necho 7\n", 0o755)
            out = subprocess.run(["sh", "-c", 'command exec 3</dev/null; exec "$0" "$@"', str(WITH_UIDS),
                                  "sh", "-c", 'echo "$1 $2"; [ -e /proc/self/fd/3 ] && echo held', "-",
                                  "@uid:x", "m=/s,@uid:x"], capture_output=True, text=True,
                                 env={"PATH": d + ":/usr/bin:/bin"})
        self.assertEqual((out.returncode, out.stdout), (0, "7 m=/s,7\nheld\n"), out.stderr)

    def test_the_build_ships_the_keeper_s_mains(self):
        build = (ROOT / "image/build.sh").read_text()
        for cmd in ("agentos-enroll", "agentos-unlock", "agentos-kernel", "agentos-clerk-mail"):
            self.assertRegex(build, r"for cmd in [^;]*\b%s\b" % cmd)

    def test_the_boot_test_enrolls_on_the_first_boot(self):
        report, ci = BOOT_REPORT.read_text(), CI_BOOT.read_text()
        self.assertIn("agentos-keeper:", report)
        self.assertIn("tmpfiles.extra", ci)
        self.assertIn('"agentos-keeper: enroll=ran kernel=active pageca=staged"', ci)
        self.assertIn('"agentos-keeper: enroll=skipped"', ci)
        # The page authority is staged on the first boot only (OWN-card-flow).
        self.assertIn('"agentos-keeper: enroll=skipped kernel=active pageca=skipped"', ci)
        self.assertIn("pageca=$p", report)
        # The kernel starts setup-only after both boots (#2996), on its own sockets (#3073).
        self.assertIn("/agentos-keeper: enroll=skipped kernel=active/", ci)
        self.assertIn('hasnt "$W/console-reboot.log" "listen unix /run/agentos-kernel/"', ci)
        self.assertNotIn("my store holds none of your hardware keys", ci)
        # The report reads both units once their start jobs settle (#4474).
        after = ini(UNITS / "agentos-boot-report.service")["Unit"]["After"].split()
        self.assertIn("agentos-keeper-enroll.service", after)
        self.assertIn("agentos-keeper-kernel.service", after)
        # The CI unit whose mounts outlive one command lifts the main-side mask in a drop-in that
        # sorts after it.
        for unit in ("agentos-e2e-seal.service", "agentos-noexec-check.service"):
            self.assertIn("'systemd.unit-dropin.%s~99-ci-unmask' '[Service]\\nInaccessiblePaths=\\n'" % unit, ci)
        self.assertLess("50-main-side.conf", "99-ci-unmask.conf")
        preset = (MK / "mkosi.extra/usr/lib/systemd/system-preset/50-agentos.preset").read_text().splitlines()
        for n in check.KEEPER_UNITS:
            # A template starts from its socket.
            self.assertIn("enable " + n.replace("@.service", ".socket"), preset)

    # REQ: REC-4, STO-2
    def test_the_recovery_rotation_is_one_root_one_shot_per_connection(self):
        """MIG-4-recovery-r2 (brief decision 7): the owner's group reaches root's one-shot only through its
        socket, one connection at a time; the one-shot answers on the connection, logs to the journal, has
        no TPM, and runs a flag the main defines on the store the other keeper units use."""
        sock = ini(ROTATE_SOCKET)["Socket"]
        self.assertEqual({k: sock[k] for k in ("ListenStream", "SocketUser", "SocketGroup", "SocketMode", "Accept",
                                               "MaxConnections")},
                         {"ListenStream": "/run/agentos-keeper/rotate.sock", "SocketUser": "root",
                          "SocketGroup": "agentos-owner", "SocketMode": "0660", "Accept": "yes", "MaxConnections": "1"})
        self.assertNotIn("Service", sock)
        svc = ini(ROTATE)["Service"]
        self.assertEqual((svc["StandardInput"], svc["StandardOutput"], svc["StandardError"]),
                         ("socket", "socket", "journal"))
        self.assertNotIn("User", svc)
        self.assertEqual(svc["DevicePolicy"], "closed")
        self.assertNotIn("DeviceAllow", svc)
        self.assertNotIn("/dev/tpm", ROTATE.read_text().split("[Service]")[1])
        for k, v in (("NoNewPrivileges", "yes"), ("LimitCORE", "0"), ("UMask", "0077"), ("PrivateNetwork", "yes"),
                     ("RestrictAddressFamilies", "AF_UNIX")):
            self.assertEqual(svc[k], v, k)
        # A oneshot is starting until it exits: its time bound is the start timeout (#3477).
        self.assertEqual(svc["Type"], "oneshot")
        self.assertTrue(svc["TimeoutStartSec"].isdigit() and 0 < int(svc["TimeoutStartSec"]) <= 300)
        self.assertNotIn("RuntimeMaxSec", svc)
        r = exec_args(ROTATE)
        self.assertEqual(r[:2], ["/usr/lib/agentos/agentos-enroll", "-rotate-recovery"])
        self.assertEqual(arg(r, "state"), arg(exec_args(ENROLL), "state"))
        self.assertEqual([w for w in r[1:] if w.startswith("-")], ["-rotate-recovery", "-state"])
        self.assertTrue({"rotate-recovery", "state"} <= go_flags("agentos-enroll"))
        self.assertEqual(re.findall(r"^ConditionPathExists=(.*)$", ROTATE.read_text(), re.M),
                         [arg(r, "state") + "/store"])
        users = SYSUSERS.read_text()
        self.assertRegex(users, r"(?m)^u agentos-owner ")
        # The socket's directory is outside the keeper's state, so the owner side can reach it.
        self.assertFalse(check.keeper_reach(sock["ListenStream"]))


    # REQ: HW-1, CH-9, STO-2
    def test_the_owner_card_flow_units(self):
        """OWN-card-flow slice a: the page authority is staged before enrollment and the owner page; the
        owner page reaches root's one-shot hand-off only through its socket, one connection at a time;
        the factors it writes start enrollment through a path unit, never a command; none of these units
        reaches the TPM or runs systemctl; and they all name the paths enrollment reads."""
        pageca, setup, path = (UNITS / "agentos-keeper-pageca.service", UNITS / "agentos-keeper-setup@.service",
                               UNITS / "agentos-keeper-enroll.path")
        e, p, s = exec_args(ENROLL), exec_args(pageca), exec_args(setup)
        store = arg(e, "state") + "/store"
        # The staging: before enrollment and the owner page, only while no store exists, once a boot.
        self.assertEqual(p[:2], ["/usr/lib/agentos/agentos-enroll", "-stage-page-ca"])
        self.assertEqual((arg(p, "page-ca-file"), arg(p, "page-ca-cert")), (arg(e, "page-ca-file"), arg(e, "page-ca-cert")))
        self.assertTrue(check.keeper_reach(arg(p, "page-ca-file")))
        self.assertFalse(check.keeper_reach(arg(p, "page-ca-cert")))
        pu, ps = ini(pageca)["Unit"], ini(pageca)["Service"]
        self.assertEqual(re.findall(r"^ConditionPathExists=(.*)$", pageca.read_text(), re.M), ["!" + store])
        self.assertEqual(set(pu["Before"].split()), {"agentos-keeper-enroll.service", "agentos-localui.service"})
        self.assertEqual((ps["Type"], ps["RemainAfterExit"]), ("oneshot", "yes"))
        self.assertEqual(ini(pageca)["Install"]["WantedBy"], "multi-user.target")
        # Enrollment pulls the staging into its own transaction and orders after it, waits for its
        # pair, pulls in the kernel, and bounds the path unit's retries.
        eu = ini(ENROLL)["Unit"]
        self.assertEqual(set(eu["Wants"].split()), {"agentos-keeper-pageca.service", "agentos-keeper-kernel.service"})
        self.assertIn("agentos-keeper-pageca.service", eu["After"].split())
        self.assertIn(arg(e, "page-ca-file"), re.findall(r"^ConditionPathExists=(.*)$", ENROLL.read_text(), re.M))
        self.assertEqual((eu["StartLimitBurst"], eu["StartLimitIntervalSec"]), ("3", "infinity"))
        # The published directory: root's, public, made at boot, not a keeper path.
        made = {w[1]: w for w in (l.split() for l in TMPFILES.read_text().splitlines()) if w and w[0] == "d"}
        cert_dir = arg(p, "page-ca-cert").rsplit("/", 1)[0]
        self.assertEqual(made[cert_dir][2:5], ["0755", "root", "root"])
        self.assertNotIn(cert_dir, check.KEEPER_PATHS)
        # The hand-off's socket: root's and the owner page's group, 0660, one connection at a time.
        sock = ini(UNITS / "agentos-keeper-setup.socket")["Socket"]
        self.assertEqual({k: sock[k] for k in ("ListenStream", "SocketUser", "SocketGroup", "SocketMode", "Accept",
                                               "MaxConnections")},
                         {"ListenStream": "/run/agentos-keeper/setup.sock", "SocketUser": "root",
                          "SocketGroup": "agentos-localui", "SocketMode": "0660", "Accept": "yes", "MaxConnections": "1"})
        self.assertNotIn("Service", sock)
        self.assertFalse(check.keeper_reach(sock["ListenStream"]))
        self.assertRegex(SYSUSERS.read_text(), r"(?m)^u agentos-localui ")
        # The hand-off: root's one-shot on the connection, journal for its reasons, no TPM, bounded.
        svc = ini(setup)["Service"]
        self.assertEqual((svc["StandardInput"], svc["StandardOutput"], svc["StandardError"]), ("socket", "socket", "journal"))
        self.assertEqual(svc["Type"], "oneshot")
        self.assertTrue(svc["TimeoutStartSec"].isdigit() and 0 < int(svc["TimeoutStartSec"]) <= 300)
        self.assertNotIn("User", svc)
        self.assertEqual(s[:2], ["/usr/lib/agentos/agentos-enroll", "-take-factors"])
        self.assertEqual(arg(s, "setup-dir"), arg(e, "passphrase-file").rsplit("/", 1)[0])
        self.assertEqual(arg(s, "setup-dir"), arg(e, "recovery-file").rsplit("/", 1)[0])
        self.assertEqual((arg(s, "state"), arg(s, "page-ca-cert")), (arg(e, "state"), arg(e, "page-ca-cert")))
        # The path unit: the recovery file, written last, starts enrollment.
        pp = ini(path)
        self.assertEqual((pp["Path"]["PathExists"], pp["Path"]["Unit"]), (arg(e, "recovery-file"), "agentos-keeper-enroll.service"))
        self.assertEqual(pp["Install"]["WantedBy"], "paths.target")
        # Not on a box with its store: left factors would run enrollment into its start limit.
        self.assertEqual(re.findall(r"^ConditionPathExists=(.*)$", path.read_text(), re.M), ["!" + store])
        preset = (MK / "mkosi.extra/usr/lib/systemd/system-preset/50-agentos.preset").read_text().splitlines()
        self.assertIn("enable agentos-keeper-enroll.path", preset)
        for unit in (pageca, setup):
            body = unit.read_text()
            with self.subTest(unit.name):
                self.assertIn(unit.name, check.KEEPER_UNITS)
                self.assertNotIn(unit.name, check.TPM_UNITS)
                self.assertEqual(ini(unit)["Service"]["DevicePolicy"], "closed")
                self.assertNotIn("DeviceAllow", ini(unit)["Service"])
                self.assertNotIn("/dev/tpm", body.split("[Service]")[1])
                for k, v in (("NoNewPrivileges", "yes"), ("LimitCORE", "0"), ("UMask", "0077"),
                             ("PrivateNetwork", "yes"), ("RestrictAddressFamilies", "AF_UNIX")):
                    self.assertEqual(ini(unit)["Service"][k], v, k)
                self.assertTrue({w[1:] for w in exec_args(unit) if w.startswith("-")} <= go_flags("agentos-enroll"))
        for unit in (pageca, setup, ENROLL, path, UNITS / "agentos-keeper-setup.socket"):
            for line in unit.read_text().replace("\\\n", " ").splitlines():
                if line.startswith("Exec"):
                    self.assertIsNone(check.REBOOT_WORDS.search(line), "%s: %s" % (unit.name, line))


def slice_cgroup(slice_, unit):
    """The cgroup path systemd gives UNIT in SLICE: a slice's name nests at each "-", so a-b.slice is
    under a.slice (systemd.slice(5))."""
    parts = slice_[:-len(".slice")].split("-")
    return "/" + "/".join("-".join(parts[:i + 1]) + ".slice" for i in range(len(parts))) + "/" + unit


class MailClerkUnitTest(unittest.TestCase):
    """MAIL-unit (#3420, briefs/MAIL-main.md slice c): the mail clerk's unit against the kernel's unit,
    the mains they run, and the lifecycle the brief gives it (start, clerk restart, update reboot)."""

    def setUp(self):
        self.m, k = exec_args(MAIL), exec_args(KERNEL)
        i = k.index("--")
        self.unlock, self.kern = k[1:i], k[i + 1:]
        self.svc = ini(MAIL)["Service"]

    # REQ: CLK-1, CLK-2, KRN-2
    def test_the_mail_clerk_and_the_kernel_name_each_other(self):
        m, kern, unlock = self.m, self.kern, self.unlock
        self.assertEqual(m[0], "/usr/lib/agentos/agentos-clerk-mail")
        self.assertTrue(ini(MAIL)["Service"]["ExecStart"].startswith("/usr/lib/agentos/with-uids "))
        for cmd, words in (("agentos-clerk-mail", m[1:]), ("agentos-unlock", unlock), ("agentos-kernel", kern)):
            for w in words:
                if w.startswith("-"):
                    self.assertIn(w[1:], go_flags(cmd), "%s %s" % (cmd, w))
        user = self.svc["User"]
        self.assertEqual((user, self.svc["Group"]), ("agentos-mail", "agentos-mail"))
        # The kernel calls the clerk on the clerk's kernel socket, admitting only the clerk's user.
        self.assertEqual(arg(kern, "clerk"), "mail=%s,@uid:%s" % (arg(m, "kernel-sock"), user))
        # The clerk admits only the kernel's user there: the user unlock drops to.
        self.assertEqual(arg(m, "kernel-uid"), arg(unlock, "uid"))
        # The owner side is agentosd, root (MAIL-main-a-7); the planner is a user of its own.
        self.assertEqual(arg(m, "owner-uid"), "0")
        self.assertEqual(arg(m, "planner-uid"), "@uid:agentos-planner")
        peers = {arg(m, "kernel-uid"), arg(m, "planner-uid"), "@uid:" + user, arg(kern, "owner-uid"),
                 arg(kern, "meter-uid")}
        self.assertEqual(len(peers), 5, peers)
        # The anchors come from the file unlock writes, root's, never from the kernel (D-146); unlock
        # pins them in the kernel's own log.
        self.assertEqual(arg(m, "anchors"), arg(unlock, "clerk-anchors"))
        self.assertEqual(arg(unlock, "log"), arg(kern, "log"))
        self.assertFalse(check.keeper_reach(arg(m, "anchors")))
        made = [l.split() for l in TMPFILES.read_text().splitlines() if l.strip() and not l.startswith("#")]
        self.assertNotIn(arg(m, "anchors").rsplit("/", 1)[0], [w[1] for w in made])
        # Each IMAP session's parser is its own process on its own socket (#3015,
        # tests/test_image_imapconn.py); no reader yet (#3421), which fails closed in the main.
        self.assertEqual(arg(m, "imap-conn"), ini(UNITS / "agentos-imapconn.socket")["Socket"]["ListenStream"])
        self.assertNotIn("-reader-sock", m)

    # REQ: CLK-1
    def test_the_kernel_hands_the_key_to_this_unit_alone(self):
        name, sock_cg = arg(self.kern, "clerk-key").split("=", 1)
        sock, cg = sock_cg.split(",")
        self.assertEqual(name, "mail")
        # The whole cgroup path the unit runs in: the keeper's slice, nested as systemd nests it.
        drop = ini(UNITS / "agentos-keeper-.service.d/90-keeper.conf")["Service"]
        self.assertEqual(cg, slice_cgroup(drop["Slice"], MAIL.name))
        self.assertEqual(cg, "/agentos.slice/agentos-keeper.slice/agentos-keeper-mail.service")
        self.assertNotIn("Slice", self.svc)
        # The manager connects at each start and the clerk gets the connection as descriptor 3, its
        # only one: no socket activation, no descriptor store, no other file.
        self.assertEqual(exec_lines(MAIL, "OpenFile"), [sock + ":clerk-key"])
        self.assertEqual(sock.rsplit("/", 1)[0], arg(self.kern, "owner-sock").rsplit("/", 1)[0])
        for key in ("Sockets", "FileDescriptorStoreMax", "StandardInput", "StandardOutput"):
            self.assertNotIn(key, self.svc)
        # Only ExecStart= runs in the unit, so only the clerk's main is ever handed the key.
        self.assertEqual([k for k in check.EXEC_KEYS if k in self.svc], ["ExecStart"])
        self.assertIn('FD = 3', (ROOT / "broker/clerk/clerkkey/clerkkey.go").read_text())

    # REQ: CLK-1, STO-2, UPD-10
    def test_the_mail_clerk_s_lifecycle(self):
        u = ini(MAIL)["Unit"]
        # Start: after the kernel, on a box with a store; enabled for every boot.
        self.assertIn("agentos-keeper-kernel.service", u["After"].split())
        self.assertIn("systemd-tmpfiles-setup.service", u["After"].split())
        self.assertEqual(re.findall(r"^ConditionPathExists=(.*)$", MAIL.read_text(), re.M), [arg(self.unlock, "store")])
        self.assertEqual(ini(MAIL)["Install"]["WantedBy"], "multi-user.target")
        self.assertIn("enable agentos-keeper-mail.service", PRESET.read_text().splitlines())
        # Clerk restart: every failed start, the kernel's not yet listening and a setup-only boot's
        # missing anchors included, is retried with a backoff to at most five minutes, and no start
        # limit leaves it failed for the rest of the boot. Each start is a new connection, so a new key.
        self.assertEqual(self.svc["Restart"], "on-failure")
        self.assertEqual((self.svc["RestartSec"], self.svc["RestartSteps"], self.svc["RestartMaxDelaySec"]),
                         ("2", "8", "5min"))
        self.assertEqual(u["StartLimitIntervalSec"], "0")
        self.assertNotIn("StartLimitBurst", u)
        # Update reboot: the Secrets stay in a directory on the root partition, made at every boot and
        # never emptied, owned by the clerk's user alone; the key is derived again from the same store.
        state = arg(self.m, "dir")
        self.assertIn(state, check.KEEPER_PATHS)
        self.assertTrue(state.startswith("/var/lib/"))
        made = {w[1]: w for w in (l.split() for l in TMPFILES.read_text().splitlines()) if w and w[0] == "d"}
        self.assertEqual(made[state], ["d", state, "0700", "agentos-mail", "agentos-mail", "-"])
        self.assertEqual(self.svc["ReadWritePaths"], state)
        for key in ("StateDirectory", "RuntimeDirectoryPreserve", "DynamicUser"):
            self.assertNotIn(key, self.svc)
        # The sockets: the clerk's own runtime directory, which its peers reach and the main side may.
        run = "/run/" + self.svc["RuntimeDirectory"]
        for flag in ("kernel-sock", "owner-sock", "planner-sock"):
            self.assertEqual(arg(self.m, flag).rsplit("/", 1)[0], run)
        self.assertEqual(self.svc["RuntimeDirectoryMode"], "0755")
        self.assertFalse(check.keeper_reach(run))

    # REQ: CLK-1, HW-5a, UPD-10
    def test_the_mail_clerk_s_sandbox(self):
        s = self.svc
        for k, v in (("NoNewPrivileges", "yes"), ("CapabilityBoundingSet", ""), ("LimitCORE", "0"), ("UMask", "0077"),
                     ("ProtectSystem", "strict"), ("ProtectHome", "yes"), ("PrivateTmp", "yes"),
                     ("PrivateDevices", "yes"), ("DevicePolicy", "closed"), ("MemoryDenyWriteExecute", "yes"),
                     ("NoExecPaths", "/"), ("ExecPaths", "/usr"), ("SystemCallArchitectures", "native")):
            self.assertEqual(s[k], v, k)
        self.assertNotIn("DeviceAllow", s)
        self.assertNotIn(MAIL.name, check.TPM_UNITS)
        # It ends its own TLS (D-154 rule 3) and learns its network from netlink and /proc/net/route
        # (MAIL-world-a-m1): ProcSubset=pid would hide the routes, and nothing else is reached.
        self.assertEqual(s["RestrictAddressFamilies"].split(), ["AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"])
        self.assertNotIn("PrivateNetwork", s)
        self.assertNotIn("ProcSubset", s)
        self.assertIn("netlink", (ROOT / "broker/cmd/agentos-clerk-mail/netguard.go").read_text())
        # Its TLS roots come only from the verity-checked /usr (Go reads SSL_CERT_FILE, then every file
        # in each SSL_CERT_DIR), and nothing else is set in its environment.
        env = dict(w.split("=", 1) for v in exec_lines(MAIL, "Environment") for w in v.split())
        self.assertEqual(env, {"SSL_CERT_FILE": "/dev/null", "SSL_CERT_DIR": "/usr/share/ca-certificates/mozilla"})
        self.assertNotIn("EnvironmentFile", s)
        self.assertIn("ca-certificates", (MK / "mkosi.conf").read_text().split())
        self.assertEqual(exec_lines(MAIL, "SystemCallFilter"), ["@system-service", "~@debug @mount @privileged"])
        self.assertEqual(s["SystemCallErrorNumber"], "EPERM")


if __name__ == "__main__":
    unittest.main()
