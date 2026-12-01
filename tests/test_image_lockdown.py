"""IMG-core-lockdown-integrity (#6919): the core box boots with lockdown=integrity whatever Secure Boot says.

mkosi.conf puts the word on the kernel command line; finish_image.py refuses a built entry without it (or
with any other lockdown= value); health fails a boot whose /sys/kernel/security/lockdown does not read
integrity (tests/test_image.py HealthTest). These are the static checks. CI's boot test proves the rest on
real boots (image/ci_boot.sh): the first boot reads integrity, loaded every module it needed, and refuses an
unsigned module, a /dev/mem write and hibernation; the image's own kernel, booted with broker/e2e/testdata's
lockdownprobe as PID 1, refuses all of those and unsigned kexec with the entry's word and allows them
without it; and a copy whose entry dropped the word fails health with Secure Boot off. The machine tests
run under the same lockdown (.github/workflows/ci.yml, machines)."""
# REQ: HW-5a, KRN-2
import pathlib
import re
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_image import MK, ROOT, ENTRY, H, finish, ini  # noqa: E402

CI_BOOT = ROOT / "image/ci_boot.sh"
WORKFLOW = ROOT / ".github/workflows/image.yml"
CI = ROOT / ".github/workflows/ci.yml"
PROBE = ROOT / "broker/e2e/testdata/lockdownprobe/main.go"
HEALTH = MK / "mkosi.extra/usr/lib/agentos/health"


def cmdline():
    return ini(MK / "mkosi.conf")["Content"]["KernelCommandLine"].split()


def with_words(words):
    return (ENTRY % H).replace("rw quiet", ("rw quiet " + words).strip())


class Proc:
    @staticmethod
    def check_output(*a, **k):
        return "::/loader/entries/a.conf\n"

    @staticmethod
    def run(*a, **k):
        return None


class CommandLineTest(unittest.TestCase):
    def test_mkosi_locks_the_kernel_down_to_integrity(self):
        self.assertEqual([w for w in cmdline() if w.startswith("lockdown")], ["lockdown=integrity"])
        self.assertEqual(finish.config_cmdline().count("lockdown=integrity"), 1)
        entry = with_words(" ".join(w for w in finish.config_cmdline() if not w.startswith("systemd.set_cred")))
        self.assertEqual(finish.lockdown_violations(entry), [])
        self.assertEqual(finish.cmdline_violations(entry), [])

    def test_an_entry_without_integrity_alone_fails(self):
        # The kernel takes every lockdown= in turn and only raises the level, so a confidentiality anywhere
        # wins; an unknown value is ignored by the kernel, so it is no integrity either.
        for words, ok in (("", False), ("lockdown=integrity", True), ("lockdown=confidentiality", False),
                          ("lockdown=integrity lockdown=confidentiality", False),
                          ("lockdown=confidentiality lockdown=integrity", False), ("lockdown=", False),
                          ("lockdown=Integrity", False), ("lockdown=none", False),
                          ("lockdown=integrity lockdown=integrity", True)):
            with self.subTest(words=words):
                v = finish.lockdown_violations(with_words(words))
                self.assertEqual(v == [], ok, v)
        self.assertEqual(finish.lockdown_violations(with_words("")), ["boot entry does not set lockdown=integrity"])
        # systemd-boot joins every options line.
        self.assertEqual(finish.lockdown_violations(ENTRY % H + "options lockdown=integrity\n"), [])
        self.assertNotEqual(finish.lockdown_violations(
            with_words("lockdown=integrity") + "\toptions lockdown=confidentiality\n"), [])

    def run_main(self, entry, **more):
        mocks = dict(subprocess=Proc, esp_offset=lambda img: 0, counted_entry=lambda src, v: ("a+3.conf", entry),
                     esp_violations=lambda paths, text: [], cmdline_violations=lambda text: [],
                     swap_violations=lambda parts, text: [], partition_table=lambda img: {"partitions": []},
                     quota_violations=lambda img, table, text: [], noexec_violations=lambda text: [],
                     cgroup_v1_violations=lambda text: [])
        mocks.update(more)
        with tempfile.TemporaryDirectory() as d, unittest.mock.patch.multiple(finish, **mocks):
            with self.assertRaises(SystemExit) as e:
                finish.main(d, "1.0")
        return str(e.exception.code)

    def test_the_dropped_parameter_mutant_fails_the_build(self):
        # mkosi.conf with the word dropped writes an entry without it, and main() stops the build on it.
        words = [w for w in finish.config_cmdline() if w != "lockdown=integrity" and not w.startswith("systemd.set_cred")]
        entry = with_words(" ".join(words))
        self.assertEqual(finish.lockdown_violations(entry), ["boot entry does not set lockdown=integrity"])
        self.assertIn("#6919", self.run_main(entry))
        # With the word, main() goes past the check to the next one.
        got = self.run_main(with_words("lockdown=integrity"),
                            secret_violations=lambda img, table: ["sentinel after #6919"])
        self.assertIn("sentinel after #6919", got)
        self.assertNotIn("would not lock itself down", got)


class BootTest(unittest.TestCase):
    """CI boots prove the lockdown, and its refusals, on the image's own kernel."""

    def test_health_reads_the_kernel_and_reports_it(self):
        text = HEALTH.read_text()
        self.assertIn('lk=$(cat "$R/sys/kernel/security/lockdown" 2>/dev/null)', text)
        self.assertIn('[ "$lk" = "none [integrity] confidentiality" ] || fail', text)
        self.assertIn("forward=off lockdown=integrity $hd", text)

    def test_the_first_boot_checks_modules_and_refusals(self):
        text = CI_BOOT.read_text()
        self.assertIn("ci-lockdown-check.service\\n')", text)
        self.assertIn('EXTRA="$UNITS_EXTRA$NX_EXTRA$HD_EXTRA$LK_EXTRA$CHECKS_WANTED$USB"', text)
        for c in ("kernel log whole", "every loaded module signed", "no unsigned-module taint", "unsigned module refused",
                  "signed module loaded", "/dev/mem write refused", "hibernation refused", "done"):
            self.assertIn('"agentos-lockdown: %s' % c, text)
        self.assertIn("modprobe --force-vermagic dummy numdummies=0", text)
        self.assertIn('hasnt "$W/console.log" "agentos-lockdown: FAIL"', text)

    def test_the_probe_boots_flip_with_the_parameter(self):
        text, probe = CI_BOOT.read_text(), PROBE.read_text()
        self.assertIn('MISS LOCKDOWN, the directory holding the lockdown probe"; fail=1', text)
        self.assertIn('probe_boot "$W/console-lockdown.log" $words', text)
        self.assertIn('probe_boot "$W/console-lockdown-none.log"\n', text)
        self.assertIn("rdinit=/lockdownprobe panic=-1 $*", text)
        # Each try the probe prints is one ci_boot.sh requires, refused with the word and allowed without.
        for c in ("unsigned module", "/dev/mem write", "unsigned kexec_load", "unsigned kexec_file_load"):
            self.assertIn("%s refused (EPERM)" % c, text)
            self.assertIn(c, probe)
            self.assertIn("%s allowed" % c, text)
        for c in ("unsigned module refused (EPERM)", "/dev/mem write refused (EPERM)", "hibernation refused ([disabled])",
                  "unsigned kexec_load refused (EPERM)", "unsigned kexec_file_load refused (EPERM)", "signed module allowed",
                  "mode none [integrity] confidentiality", "mode [none] integrity confidentiality"):
            self.assertIn(c, text)
        self.assertIn('hasnt "$W/console-lockdown-none.log" "agentos-lockdownprobe: kernel: Lockdown:"', text)
        self.assertIn("unix.SYS_SYSLOG, 8, 0, 1", probe)
        self.assertIn('"kernel: %s"', probe)
        # Under Secure Boot, Debian enforces signatures first (EKEYREJECTED); either refusal is named.
        self.assertIn('"unsigned module refused (lockdown)"', text)
        self.assertIn('"unsigned module refused (signatures enforced)"', text)
        self.assertIn("initIgnoreVermagic", probe)
        self.assertIn("unix.SYS_KEXEC_LOAD", probe)
        self.assertIn("unix.KexecFileLoad", probe)
        self.assertIn('"/dev/mem", os.O_RDWR', probe)
        wf = WORKFLOW.read_text()
        self.assertIn("go build -trimpath -o \"$RUNNER_TEMP/lockdown/lockdownprobe\" ./e2e/testdata/lockdownprobe", wf)
        self.assertIn('sudo env LOCKDOWN="$RUNNER_TEMP/lockdown"', wf)
        self.assertEqual(wf.count('- "broker/e2e/testdata/lockdownprobe/**"'), 2)

    def test_the_dropped_parameter_boot_fails_health(self):
        text = CI_BOOT.read_text()
        self.assertIn("sed 's/[[:space:]]lockdown=[^[:space:]]*//g'", text)
        self.assertIn('VARS=/usr/share/OVMF/OVMF_VARS_4M.fd boot "$W/console-nolockdown.log" "$N"', text)
        self.assertIn('has "$W/console-nolockdown.log" "agentos-health: FAIL kernel lockdown is not integrity '
                      '([none] integrity confidentiality)"', text)
        self.assertIn('hasnt "$W/console-nolockdown.log" "agentos-boot: bless=good"', text)

    def test_the_machine_tests_run_under_lockdown(self):
        job = CI.read_text()
        job = job[job.index("\n  machines:\n"):]
        job = job[:re.search(r"\n  [a-z0-9_-]+:\n", job[1:]).start() + 1]
        step = job.index("- name: Kernel lockdown integrity, as the core box boots")
        self.assertLess(step, job.index("- name: Install gVisor"))
        self.assertLess(step, job.index("- name: Machine tests as root"))
        self.assertIn('[ "$got" = "none [integrity] confidentiality" ] || {', job[step:job.index("- name: Install gVisor")])
        self.assertNotIn("if:", job[step:job.index("- name: Install gVisor")])


if __name__ == "__main__":
    unittest.main()
