"""CH-10 and CH-3 (D-323, D-324): no text, call or texted code approves an
irreversible effect; one that no standing key covers waits for P3 or P4, and
both are given only on the owner page at home.

The testable content is the spec text itself (D-082), until the code row that
deletes the P1 approval paths pins it in behaviour. Each check fails on a
mutation that would let a carried device approve again.
"""
# REQ: CH-3, CH-10
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def bullet(spec, rid):
    m = re.search(r"^- \*\*" + re.escape(rid) + r"\*\* .*?(?=^- \*\*)", spec, re.S | re.M)
    if not m:
        raise AssertionError(f"SPEC.md has no {rid} bullet")
    return re.sub(r"\s+", " ", m.group(0))


def check(spec):
    ch10 = bullet(spec, "CH-10")
    ch3 = bullet(spec, "CH-3")
    errs = []
    if "No text, call or texted code approves one, so a SIM swap or a carried device approves nothing" not in ch10:
        errs.append("CH-10 no longer says no text, call or texted code approves an effect")
    if "is approved only at P3 or P4 on the owner page at home (CH-3, CH-8)" not in ch10:
        errs.append("CH-10 no longer puts approval at P3 or P4 on the page at home")
    if "Approve an irreversible effect no standing key covers, whatever its recipient or amount (KRN-4, CH-10) | P3 or P4," not in ch3:
        errs.append("CH-3's floor row is not P3 or P4 for every uncovered irreversible effect")
    if "**P4:** a hardware key's signature (KEY-4, ID-1), given like P3 only on the owner page at home (CH-9)." not in ch3:
        errs.append("CH-3 no longer collects P4 only on the owner page at home")
    if "or confirms a narrowing (CH-11) and approves no effect (CH-10)" not in ch3:
        errs.append("CH-3's P1 no longer approves no effect")
    if re.search(r"\| P1\b", ch3):
        errs.append("a CH-3 table row names P1")
    for word in ("low risk", "low-risk", "low tier", "Wallet approval"):
        if word in spec:
            errs.append(f"SPEC.md still has {word!r}")
    return errs


class ApprovalAtHome(unittest.TestCase):
    def setUp(self):
        self.spec = (ROOT / "SPEC.md").read_text()

    def test_spec_holds(self):
        self.assertEqual(check(self.spec), [])

    def test_mutations_fail(self):
        for old, new in [
            ("No text, call or texted code approves one", "A texted code approves one"),
            ("is approved only at P3 or P4 on the owner page at home (CH-3, CH-8)", "is approved at P1 or P3 (CH-3, CH-8)"),
            ("whatever its recipient or amount (KRN-4, CH-10) | P3 or P4,", "whatever its recipient or amount (KRN-4, CH-10) | P1,"),
            ("given like P3 only on the owner page at home (CH-9).", "given anywhere."),
            ("or confirms a narrowing (CH-11) and approves no effect (CH-10)", "or confirms a narrowing (CH-11) and approves an effect (CH-10)"),
            ("| STOP (pause all dispatch) | P0", "| STOP (pause all dispatch) | P1"),
        ]:
            with self.subTest(old=old):
                self.assertEqual(self.spec.count(old), 1, old)
                self.assertNotEqual(check(self.spec.replace(old, new)), [], old)


if __name__ == "__main__":
    unittest.main()
