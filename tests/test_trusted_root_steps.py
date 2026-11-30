"""A unit's root step is counted in the trusted core (KEY-9-reach-inbound-wiring, #5678; KRN-2, D-310).

A `+` command runs with full privileges. Since #6899 the image's root steps are root oneshots of their own,
`<unit>-root.service`, every command of which runs as root: those are read whole. When it runs one of agentOS's Go binaries (broker/cmd/<name>,
installed as /usr/lib/agentos/<name>), that binary must be a `root cmd/<name>` line of
tools/trusted_core.txt, so tools/trusted_base.py measures what root runs and a change to it needs a
core-scoped review. The owner page's root step was agentos-localui -admit-port1, which the measure did not
see; it is now agentos-port1.
"""
# REQ: KRN-2
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
UNIT_DIRS = (ROOT / "broker", ROOT / "image/mkosi/mkosi.extra/usr/lib/systemd/system")
PAGE_UNIT = ROOT / "broker/cmd/agentos-localui/agentos-localui.service"
PAGE_ROOT_UNIT = ROOT / "image/mkosi/mkosi.extra/usr/lib/systemd/system/agentos-localui-root.service"


def roots(text):
    return {m.group(1) for m in re.finditer(r"^root\s+(\S+)\s*$", text, re.M)}


def root_steps(text, unit=False):
    """The agentOS binaries a unit's root commands run, by name: its `+` commands, or, for a unit file
    (UNIT) with no User= or DynamicUser=, all of them."""
    text = text.replace("\\\n", " ")
    root = unit and not re.search(r"^\s*(User|DynamicUser)\s*=", text, re.M)
    out = []
    for line in text.splitlines():
        m = re.match(r"\s*Exec(?!Paths|SearchPath)\w+\s*=\s*([-@:!+]*)\s*(\S+)", line)
        if m and (root or "+" in m.group(1)):
            b = re.fullmatch(r"/usr/lib/agentos/([\w.-]+)", m.group(2))
            if b and (ROOT / "broker/cmd" / b.group(1)).is_dir():
                out.append(b.group(1))
    return out


def uncounted(text, core, unit=False):
    return [b for b in root_steps(text, unit) if "cmd/" + b not in core]


class RootStepsAreCounted(unittest.TestCase):
    core = roots((ROOT / "tools/trusted_core.txt").read_text())

    def units(self):
        for d in UNIT_DIRS:
            for p in sorted(d.rglob("*")):
                if p.suffix in (".service", ".conf") and p.is_file() and "testdata" not in p.parts:
                    yield p

    def test_every_root_step_is_a_root_of_the_core(self):
        for p in self.units():
            with self.subTest(p.relative_to(ROOT)):
                self.assertEqual(uncounted(p.read_text(), self.core, p.name.endswith("-root.service")), [])

    def test_the_page_root_step_is_agentos_port1(self):
        self.assertEqual(root_steps(PAGE_UNIT.read_text(), True), [])
        self.assertEqual(root_steps(PAGE_ROOT_UNIT.read_text(), True), ["agentos-port1"])
        self.assertIn("netguard/port1", self.core)

    def test_the_old_line_fails(self):
        old = "[Service]\nExecStartPre=+/usr/lib/agentos/agentos-localui -admit-port1 -port1-file /run/agentos-localui/port1\n"
        self.assertEqual(uncounted(old, self.core), ["agentos-localui"])
        self.assertEqual(uncounted(old.replace("=+", "=-+"), self.core), ["agentos-localui"])
        self.assertEqual(uncounted(old.replace("=+", "="), self.core), [])

    def test_a_root_unit_counts_every_command(self):
        # #6899: the root steps moved from "+" lines into root units, so a unit with no User= is read whole.
        unit = "[Service]\nType=oneshot\nExecStart=/usr/lib/agentos/agentos-localui -x\n"
        self.assertEqual(uncounted(unit, self.core, True), ["agentos-localui"])
        self.assertEqual(uncounted(unit, self.core), [])
        self.assertEqual(uncounted("[Service]\nUser=agentos-localui\n" + unit[10:], self.core, True), [])


if __name__ == "__main__":
    unittest.main()
