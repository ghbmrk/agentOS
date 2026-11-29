"""CI-mutgate-split (#6691): tools/unit_tests.py's SECONDS balance the unit-tests shards as main's runs
measure them after test_mutgate split (b04fa62f). With the pre-split figures (test_image_keeper 1407s
unsplit, 442s split) shard() put test_mutgate, test_image, test_premerge and test_image_noexec on one
runner, 1971s of module time against 849s on the other: unit-tests (1) took 472s to 681s on main while
unit-tests (0) took about 440s.

REQ: CI-mutgate-split-1, CI-mutgate-split-2
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "tools"))
import unit_tests  # noqa: E402


def ci_shards():
    """The --shards count ci.yml's unit-tests job passes (test_unit_tests pins it equal to the matrix)."""
    ci = (unit_tests.ROOT / ".github/workflows/ci.yml").read_text()
    return int(re.search(r'python tools/unit_tests.py "\$RUNNER_TEMP/reads" --shards (\d+) --index', ci).group(1))


class Balance(unittest.TestCase):
    def setUp(self):
        self.names = unit_tests.modules(unit_tests.ROOT)
        self.n = ci_shards()
        self.parts = [unit_tests.shard(self.names, self.n, i) for i in range(self.n)]

    def test_the_shards_weigh_within_a_tenth_of_each_other(self):
        """CI-mutgate-split-1: by SECONDS, no shard carries more than 1.1 times the lightest."""
        loads = [sum(unit_tests.SECONDS.get(m, 1) for m in p) for p in self.parts]
        self.assertLessEqual(max(loads), 1.1 * min(loads), loads)

    def test_mutgate_and_image_run_on_different_shards(self):
        """CI-mutgate-split-2: the two split modules whose slowest parts set the run's length (test_mutgate
        LintHeld, 228s to 320s; test_image DiffOracleTest, 354s to 555s) never share a runner's cores."""
        where = {m: i for i, p in enumerate(self.parts) for m in p}
        self.assertNotEqual(where["test_mutgate"], where["test_image"], self.parts)

    def test_every_split_module_is_weighed(self):
        """A split module unlisted in SECONDS would weigh 1 and land beside the heaviest shard's modules."""
        self.assertEqual([m for m in unit_tests.SPLIT if m not in unit_tests.SECONDS], [])


if __name__ == "__main__":
    unittest.main()
