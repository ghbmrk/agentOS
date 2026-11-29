"""REV-CHK-links-ns12 (#6519): a link a non-root user plants at run time on a made path's way.

REQ: KRN-2

env_made_refusal compares each path PID 1 may make for a unit by its string, which holds only while no
link on its way can change after the build. A directory a non-root user writes at run time (the build's
WORLD_WRITABLE and SERVICE_DIRS, and every directory a unit's *Directory= makes) may gain such a link at
any time, and PID 1's mkdir_parents_label follows it, so a made path that steps below one may land
anywhere: it refuses a writable env path like a value the lint does not read.
"""
import os
import pathlib
import re
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "image"))
sys.path.insert(0, str(ROOT / "tests"))
import unit_rules as r  # noqa: E402
from test_unit_rules import tree  # noqa: E402

UID = os.getuid()  # a test tree's owner stands for root
PKG = "/usr/lib/systemd/system/pkgx.service"
OTHER = "/usr/lib/systemd/system/m.service"
ENV = "[Service]\nEnvironmentFile=-/etc/agentos/agentosd.env\n"
# the stock links (/run is a tmpfs at boot, so a link there is a tmpfiles.d L line's)
STOCK = {"/var/run": "-> ../run", "/var/lock": "-> ../run/lock", "/run/lock/.keep": "", "/dev/shm/.keep": "",
         "/usr/lib/tmpfiles.d/pkg.conf": "L /run/shm - - - - /dev/shm\n"}


def run(texts, env=ENV, files=None):
    units = [{"files": [{"ours": True, "path": PKG, "text": env}]}]
    units += [{"files": [{"ours": False, "path": OTHER.replace("m.", "m%d." % i), "text": t}]}
              for i, t in enumerate(texts)]
    with tempfile.TemporaryDirectory() as d:
        v = tree(d, dict(STOCK, **(files or {})))
        os.makedirs(os.path.join(d, "root", "usr"), exist_ok=True)
        return r.env_files(v, units, lambda p: False, uid=UID)


class PlantedWayTest(unittest.TestCase):
    def refused(self, texts, made, under):
        with self.assertRaisesRegex(SystemExit, re.escape("EnvironmentFile=-/etc/agentos/agentosd.env: ") + ".*"
                                    + re.escape("names %s, which steps below %s, a directory a non-root user "
                                                "writes at run time" % (made, under))
                                    + ".*; move that path out of it, or remove that setting from that unit"):
            run(texts)

    def test_the_issue_repro_is_refused(self):
        self.refused(["[Socket]\nListenStream=/run/lock/x/agentos/s\n"], "/run/lock/x/agentos/s", "/run/lock")

    def test_each_world_writable_directory_and_its_stock_aliases(self):
        for path, under in (("/tmp/x/s", "/tmp"), ("/var/tmp/x/s", "/var/tmp"), ("/dev/shm/x/s", "/dev/shm"),
                            ("/dev/mqueue/x/s", "/dev/mqueue"), ("/run/lock/x/s", "/run/lock"),
                            # the same directories by the tree's links to them
                            ("/var/lock/x/s", "/run/lock"), ("/var/run/lock/x/s", "/run/lock"),
                            ("/run/shm/x/s", "/dev/shm")):
            with self.subTest(path=path):
                self.refused(["[Socket]\nListenStream=%s\n" % path], path, under)

    def test_each_service_directory(self):
        for path, under in (("/home/u/x/s", "/home"), ("/run/user/1000/x/s", "/run/user"),
                            ("/var/lib/agentos-mail/x/s", "/var/lib/agentos-mail"),
                            ("/var/lib/agentos-camera/a/b/s", "/var/lib/agentos-camera")):
            with self.subTest(path=path):
                self.refused(["[Socket]\nListenStream=%s\n" % path], path, under)

    def test_a_unit_made_directory_counts_for_every_unit(self):
        # another unit's StateDirectory= is its service user's to write
        made = "[Service]\nUser=nobody\nStateDirectory=agentos-egress\n"
        self.refused([made, "[Socket]\nListenStream=/var/lib/agentos-egress/x/s\n"],
                     "/var/lib/agentos-egress/x/s", "/var/lib/agentos-egress")
        # a *Directory= is made itself, so one directly inside another's counts
        self.refused([made, "[Service]\nStateDirectory=agentos-egress/sub\n"],
                     "/var/lib/agentos-egress/sub", "/var/lib/agentos-egress")
        self.refused(["[Service]\nRuntimeDirectory=a a/b\n"], "/run/a/b", "/run/a")
        # a mount follows a link at its own What= or Where=
        self.refused(["[Mount]\nWhat=tmpfs\nWhere=/tmp/m\n"], "/tmp/m", "/tmp")
        self.refused(["[Mount]\nWhat=/var/tmp/s\nWhere=/mnt/m\nOptions=bind\n"], "/var/tmp/s", "/var/tmp")
        # a specifier in either: the string its fixed part begins
        self.refused(["[Service]\nRuntimeDirectory=q-%i\n", "[Socket]\nListenStream=/run/q-x/y/s\n"],
                     "/run/q-x/y/s", "/run/q-")
        self.refused(["[Socket]\nListenStream=/tmp/x-%i/s\n"], "/tmp/x-", "/tmp")
        self.refused(["[Socket]\nListenStream=/var/lock/x-%i/s\n"], "/var/lock/x-", "/run/lock")
        self.refused(["[Socket]\nListenStream=/run/user/u%i/x/s\n"], "/run/user/u", "/run/user")
        self.refused(["[Socket]\nListenStream=/var/lib/a%i/x/s\n"], "/var/lib/a", "/var/lib/agentos-mail")

    def test_a_specifier_step_may_name_a_link_to_one(self):
        # #6822 L3 1: an open step is compared with every link name leading to a writable directory
        for texts, made, under in ((["[Socket]\nListenStream=/var/l%i/x/s\n"], "/var/l", "/run/lock"),
                                   (["[Socket]\nListenStream=/run/s%i/x/s\n"], "/run/s", "/dev/shm"),
                                   (["[Socket]\nListenStream=/v%i/lock/x/s\n"], "/v", "/run/lock"),
                                   (["[Service]\nRuntimeDirectory=s%i/x\n"], "/run/s", "/dev/shm"),
                                   # a link to a link, and a link to /
                                   (["[Socket]\nListenStream=/srv/w%i/lock/x/s\n"], "/srv/w", "/run/lock"),
                                   (["[Socket]\nListenStream=/srv/r%i/run/lock/x/s\n"], "/srv/r", "/run/lock")):
            with self.subTest(texts=texts):
                with self.assertRaisesRegex(SystemExit, re.escape("names %s, which steps below %s," % (made, under))):
                    run(texts, files={"/srv/root": "-> /", "/srv/rot": "-> /", "/srv/war": "-> /var"})

    def test_a_short_link_through_a_long_one(self):
        # #6822 delta L3 1: /b/v/lock is /run/lock only by way of a link longer than the made path
        # (Security 7252737927 1: the same through /q/l, /tmp by a long link)
        files = {"/x/y/z/q1/q2/q3/q4/q5/v": "-> /run", "/b": "-> /x/y/z/q1/q2/q3/q4/q5",
                 "/a/b/c/d/e/l": "-> /tmp", "/q": "-> /a/b/c/d/e"}
        for line, made, under in (("/b/v/lock/x/s", "/b/v/lock/x/s", "/run/lock"), ("/b%i/v/lock/x/s", "/b", "/run/lock"),
                                  ("/q/l/x/s", "/q/l/x/s", "/tmp"), ("/q%i/l/x/s", "/q", "/tmp")):
            with self.subTest(line=line):
                with self.assertRaisesRegex(SystemExit, re.escape("names %s, which steps below %s," % (made, under))):
                    run(["[Socket]\nListenStream=%s\n" % line], files=files)

    def test_a_specifier_step_may_expand_to_nothing(self):
        # #6822 L3 round 3: systemd's path_simplify drops an empty or '.' component of a *Directory= path, so
        # c/%i/x/y/z may be /var/lib/c/x/y/z, which is /tmp/z through the tree's links
        files = {"/var/lib/c/x": "-> /srv/m", "/srv/m/y": "-> /tmp", "/srv/m/.keep": ""}
        for value in ("c/x/y/z", "c/%i/x/y/z", "c/%i%j/x/y/z", "c/.%i/x/y/z", "c/x/%i/y/z"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(SystemExit, "which steps below /tmp,"):
                    run(["[Service]\nStateDirectory=%s\n" % value], files=files)
        # a component with a fixed byte other than '.', or a hex specifier, never vanishes
        for value in ("c/a%i/x/y/z", "c/%m/x/y/z"):
            with self.subTest(value=value):
                self.assertEqual(run(["[Service]\nStateDirectory=%s\n" % value], files=files), ({}, {}))
        # a made directory may be shorter too: q/%i may be /var/lib/q itself, so a path below it counts
        self.refused(["[Service]\nUser=nobody\nStateDirectory=q/%i\n",
                      "[Socket]\nListenStream=/var/lib/q/x/s\n"], "/var/lib/q/x/s", "/var/lib/q/")

    def test_a_specifier_step_that_may_name_a_link_may_name_a_plain_entry_too(self):
        # /t%i may be the link /tx (to /etc) or /tmp
        with self.assertRaisesRegex(SystemExit, re.escape("names /t, which steps below /tmp,")):
            run(["[Socket]\nListenStream=/t%i/x/s\n"], files={"/tx": "-> /etc"})

    def test_a_link_landing_inside_one_counts_as_inside(self):
        # a tree link whose end is below a unit-made directory: a step past it is a step below that directory
        files = {"/var/lib/egress-data": "-> /var/lib/agentos-egress/d", "/var/lib/agentos-egress/d/.keep": ""}
        made = "[Service]\nUser=nobody\nStateDirectory=agentos-egress\n"
        for texts, path in (([made, "[Socket]\nListenStream=/var/lib/egress-d%i/s\n"], "/var/lib/egress-d"),
                            ([made, "[Service]\nStateDirectory=egress-data\n"], "/var/lib/egress-data")):
            with self.subTest(texts=texts):
                with self.assertRaisesRegex(SystemExit, re.escape("names %s, which steps below "
                                                                  "/var/lib/agentos-egress," % path)):
                    run(texts, files=files)
        # a socket bound at the link itself only walks the directory above it
        self.assertEqual(run([made, "[Socket]\nListenStream=/var/lib/egress-data\n"], files=files), ({}, {}))

    def test_a_path_that_makes_nothing_inside_one_passes(self):
        for texts in (["[Socket]\nListenStream=/run/lock/s\n"], ["[Socket]\nListenStream=/tmp/s\n"],
                      ["[Service]\nRuntimeDirectory=agentos-x\n", "[Socket]\nListenStream=/run/agentos-x/s\n"],
                      ["[Service]\nStateDirectory=agentos/modem\n"],
                      ["[Service]\nRuntimeDirectory=systemd/journal\n",
                       "[Socket]\nListenStream=/run/systemd/journal/socket\n"],
                      ["[Service]\nTemporaryFileSystem=/var/lib/agentos-mail:ro /tmp:ro\n"],
                      # root's user manager's runtime directory is root's
                      ["[Socket]\nListenStream=%t/bus\n"], ["[Socket]\nListenStream=/run/user/0/gnupg/s\n"],
                      ["[Socket]\nListenStream=/run/user/0/x/y\n"]):
            with self.subTest(texts=texts):
                self.assertEqual(run(texts), ({}, {}))

    def test_a_specifier_step_names_only_one_step(self):
        # a name specifier holds no '/': /var/lib/<name> is no step below /var/lib/agentos-mail
        for texts in (["[Service]\nStateDirectory=%i\n"], ["[Socket]\nListenStream=/var/lib/x%i/s\n"],
                      ["[Service]\nRuntimeDirectory=q-%i\n", "[Socket]\nListenStream=/run/q-x/s\n"]):
            with self.subTest(texts=texts):
                self.assertEqual(run(texts), ({}, {}))

    def test_a_link_refusal_still_fails_the_run(self):
        # boot_links' own refusal waits for each value's, then fails the run
        with self.assertRaisesRegex(SystemExit, "is on a loop or a chain of more than 40 links"):
            run([], files={"/var/lib/a": "-> /var/lib/b", "/var/lib/b": "-> /var/lib/a"})
        with self.assertRaisesRegex(SystemExit, re.escape("EnvironmentFile=/tmp/x.env: ")):
            run([], env="[Service]\nEnvironmentFile=/tmp/x.env\n",
                files={"/var/lib/a": "-> /var/lib/b", "/var/lib/b": "-> /var/lib/a"})

    def test_only_a_writable_env_tree_is_reached(self):
        # /usr is the read-only image: a made path that may land anywhere cannot land there
        self.assertEqual(run(["[Socket]\nListenStream=/run/lock/x/agentos/s\n"],
                             env="[Service]\nEnvironmentFile=-/usr/lib/agentos/a.env\n"), ({}, {}))


if __name__ == "__main__":
    unittest.main()
