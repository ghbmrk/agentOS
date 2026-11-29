"""Tests for tools/metrics.py, the L4 metrics harness (PLAN.md §2 L4, §5).

No SPEC requirement IDs: PLAN.md tooling, not SPEC.md behaviour. The CONV-0 classes claim the
brief's IDs (briefs/CONV-0.md). All data is synthetic.
"""
import datetime as dt
import pathlib
import subprocess
import sys
import tempfile
import unittest
import urllib.error

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
import metrics  # noqa: E402
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from _nogit_bg import git_env, setUpModule, tearDownModule  # noqa: E402,F401

TZ = dt.timezone(dt.timedelta(hours=-4))


def at(s):
    return dt.datetime.fromisoformat(s).replace(tzinfo=TZ) if "+" not in s and "Z" not in s else dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


class WeekTest(unittest.TestCase):
    def test_week_starts_sunday_0600_local(self):
        # 2026-10-04 is a Sunday.
        self.assertEqual(metrics.week_start(at("2026-10-04T06:00"), TZ), at("2026-10-04T06:00"))
        self.assertEqual(metrics.week_start(at("2026-10-04T05:59"), TZ), at("2026-09-27T06:00"))
        self.assertEqual(metrics.week_start(at("2026-10-10T23:00"), TZ), at("2026-10-04T06:00"))
        # A UTC timestamp is converted before flooring: 09:30Z is 05:30 local.
        self.assertEqual(metrics.week_start(at("2026-10-04T09:30:00Z"), TZ), at("2026-09-27T06:00"))


class ParseTest(unittest.TestCase):
    def test_verdict_from_heading_or_verdict_line(self):
        self.assertEqual(metrics.verdict("## L3 review and lens gate: fix-list (head 4b0)\n\nbody accept"), "fix-list")
        self.assertEqual(metrics.verdict("**L3 re-review @ e42, plus x. Verdict: accept. This merges.**"), "accept")
        self.assertEqual(metrics.verdict("Verdict: **reject**"), "reject")
        self.assertIsNone(metrics.verdict("LGTM, nice work"))
        self.assertIsNone(metrics.verdict(""))

    def test_cause_line(self):
        self.assertEqual(metrics.cause("Verdict: fix-list\nCause: brief-gap\n- point"), "brief-gap")
        self.assertEqual(metrics.cause("Verdict: reject\n**Cause:** Spec-gap"), "spec-gap")
        self.assertIsNone(metrics.cause("Verdict: fix-list\nbecause: defect is mid-line"))
        self.assertIsNone(metrics.cause("Cause: other"))
        self.assertIsNone(metrics.cause(None))

    def test_defect_lines(self):
        body = "## Defect\nDefect: P1-3\nDefect: P1-4, P2-7\nnot a Defect: X"
        self.assertEqual(metrics.defects(body), ["P1-3", "P1-4", "P2-7"])
        self.assertEqual(metrics.defects(None), [])
        # The template's placeholder comment does not count.
        self.assertEqual(metrics.defects("<!-- Defect: <package ID> -->"), [])

    def test_board_states(self):
        board = (
            "| ID | Package | Needs | State |\n|---|---|---|---|\n"
            "| P1-1 | Journal | Cloud | merged |\n"
            "| P1-2 | Broker | P1-1 | In review |\n"
            "| S5 | Browser | x | building: fixture suite passes |\n"
            "| P1-9 | Thing | x | escalated |\n"
            "| S1 | Boot | Mark | test kit ready; waiting |\n"
            "\n| Date | Decision |\n|---|---|\n| 2026-10-04 | no state column |\n"
        )
        self.assertEqual(
            metrics.board_states(board),
            {"P1-1": "merged", "P1-2": "in review", "S5": "building", "P1-9": "escalated", "S1": "other"},
        )

    def test_ledger_readings_and_phases(self):
        ledger = (
            "## Calibration readings (from Mark's usage screen)\n\n"
            "| Date (local) | Session window | Weekly, all models | Weekly, Fable only | Note |\n|---|---|---|---|---|\n"
            "| 2026-10-04 10:58 | 44% (resets in 51 min) | 14% | 11% | a |\n"
            "| 2026-10-04 19:50 | 22% | 23% | 11% | b |\n\n"
            "## Phase allocation (share of total)\n\n| Phase | Share | Spent |\n|---|---|---|\n"
            "| P0 | 10% | ≤ 0.23 WAU |\n| P1 | 25% | — |\n"
        )
        self.assertEqual(
            metrics.ledger_readings(ledger),
            [
                {"at": "2026-10-04T10:58", "all": 14.0, "fable": 11.0},
                {"at": "2026-10-04T19:50", "all": 23.0, "fable": 11.0},
            ],
        )
        self.assertEqual(metrics.ledger_phases(ledger), [["P0", "10%", "≤ 0.23 WAU"], ["P1", "25%", "—"]])

    def test_trace_covered(self):
        self.assertEqual(metrics.trace_covered("# TRACE\n\nCovered: 53 / 144 requirement IDs\n"), 53)
        self.assertIsNone(metrics.trace_covered("no header"))


def raw_fixture():
    return {
        "now": "2026-10-12T12:00:00+00:00",
        "tz_hours": -4,
        "trace": [
            {"at": "2026-10-04T12:00:00-04:00", "covered": 10},
            {"at": "2026-10-05T12:00:00-04:00", "covered": 30},  # week 1: +30 from 0
            {"at": "2026-10-11T12:00:00-04:00", "covered": 40},  # week 2: +10
        ],
        "board": [
            {"at": "2026-10-04T12:00:00-04:00", "states": {"A": "in review", "B": "building"}},
            {"at": "2026-10-06T12:00:00-04:00", "states": {"A": "merged", "B": "escalated"}},
            {"at": "2026-10-11T12:00:00-04:00", "states": {"A": "merged", "B": "in review", "C": "merged", "D": "merged"}},
        ],
        "readings": [
            {"at": "2026-10-03T10:58", "all": 95.0, "fable": 40.0},  # week before
            {"at": "2026-10-04T10:58", "all": 14.0, "fable": 11.0},
            {"at": "2026-10-09T18:00", "all": 60.0, "fable": 20.0},  # week 1, elapsed 5.5 d
            {"at": "2026-10-11T07:00", "all": 3.0, "fable": 0.0},  # week 2
        ],
        "phases": [["P0", "10%", "x"]],
        "pulls": [
            {"number": 1, "merged_at": "2026-10-05T10:00:00Z", "body": "", "verdicts": ["fix-list", "accept"],
             "causes": ["brief-gap"]},
            {"number": 2, "merged_at": "2026-10-06T10:00:00Z", "body": "", "verdicts": ["accept"]},
            {"number": 3, "merged_at": "2026-10-06T11:00:00Z", "body": "", "verdicts": []},
            {"number": 4, "merged_at": "2026-10-11T20:00:00Z", "body": "Defect: A", "verdicts": ["accept"]},
            {"number": 5, "merged_at": None, "body": "Defect: C", "verdicts": ["reject"]},
        ],
        "runs": [
            {"workflow": "ci", "sha": "a", "at": "2026-10-05T10:00:00Z", "conclusions": ["success"]},
            {"workflow": "ci", "sha": "b", "at": "2026-10-05T11:00:00Z", "conclusions": ["failure", "success"]},
            {"workflow": "ci", "sha": "c", "at": "2026-10-05T12:00:00Z", "conclusions": ["failure"]},
            {"workflow": "ci", "sha": "c", "at": "2026-10-05T13:00:00Z", "conclusions": ["cancelled"]},
            {"workflow": "ci", "sha": "d", "at": "2026-10-11T13:00:00Z", "conclusions": ["success"]},
        ],
    }


class ComputeTest(unittest.TestCase):
    def setUp(self):
        self.weeks = {w["week"]: w for w in metrics.compute(raw_fixture())}

    def test_one_row_per_plan_week_with_data(self):
        self.assertEqual(sorted(self.weeks), ["2026-09-27", "2026-10-04", "2026-10-11"])

    def test_requirements_and_usage_per_requirement(self):
        w1 = self.weeks["2026-10-04"]
        self.assertEqual(w1["reqs"], 30)
        self.assertEqual(w1["usage_all"], 60.0)
        self.assertEqual(w1["usage_fable"], 20.0)
        self.assertAlmostEqual(w1["usage_per_req"], 2.0)
        # Pace: the 60% reading came 5.5 days into a 7-day week, so on-pace was ~78.6%.
        self.assertAlmostEqual(w1["pace"], 100 * (5 * 24 + 12) / (7 * 24), places=3)
        w2 = self.weeks["2026-10-11"]
        self.assertEqual(w2["reqs"], 10)
        # MET-1a: the 3% reading (10-11 07:00) predates the week's only TRACE snapshot (12:00), so only
        # the carried-over count (30, as before the week) applies: 0 requirements, no ratio.
        self.assertIsNone(w2["usage_per_req"])
        self.assertEqual(w1["reading_at"], "2026-10-09T18:00")
        # The week before has a reading but no covered requirements: no ratio, not a divide error.
        self.assertIsNone(self.weeks["2026-09-27"]["usage_per_req"])

    def test_first_pass_acceptance_counts_only_merged_prs_with_a_verdict(self):
        w1 = self.weeks["2026-10-04"]
        self.assertEqual((w1["first_pass_ok"], w1["first_pass_n"]), (1, 2))
        self.assertEqual(w1["no_verdict"], [3])

    def test_review_rounds_count_every_verdict_on_judged_prs(self):
        # #1 took fix-list then accept, #2 accept; #3 has no verdict and is left out.
        self.assertEqual(self.weeks["2026-10-04"]["rounds"], 3)

    def test_escalation_rate_is_cumulative_and_counts_past_escalations(self):
        self.assertEqual((self.weeks["2026-10-04"]["escalated"], self.weeks["2026-10-04"]["reviewed"]), (1, 2))
        # B left escalated, but it was escalated once; C and D reached merged.
        self.assertEqual((self.weeks["2026-10-11"]["escalated"], self.weeks["2026-10-11"]["reviewed"]), (1, 4))

    def test_issue_state_labels_count_escalations_the_generated_board_never_showed(self):
        # SIM-repo-2b: E is escalated and back in review between two board renders, so only
        # its issue's label events show it; old raw data without "states" still computes.
        raw = raw_fixture()
        raw["states"] = [{"at": "2026-10-12T10:00:00Z", "id": "E", "state": "escalated"},
                         {"at": "2026-10-12T11:00:00Z", "id": "E", "state": "in review"}]
        week = {w["week"]: w for w in metrics.compute(raw)}["2026-10-11"]
        self.assertEqual((week["escalated"], week["reviewed"]), (2, 5))

    def test_causes_tally_judged_prs_and_tolerate_old_data(self):
        self.assertEqual(self.weeks["2026-10-04"]["causes"], ["brief-gap"])
        # #4 has no "causes" key (collected before causes were parsed).
        self.assertEqual(self.weeks["2026-10-11"]["causes"], [])

    def test_defects_count_merged_prs_only(self):
        self.assertEqual(self.weeks["2026-10-11"]["defects"], ["A"])
        self.assertEqual(self.weeks["2026-10-04"]["defects"], [])

    def test_flake_is_mixed_success_and_failure_on_one_commit(self):
        w1 = self.weeks["2026-10-04"]
        # a: clean; b: failed then passed on rerun (flake); c: failure + cancelled (not a flake).
        self.assertEqual((w1["flaky"], w1["runs"]), (1, 3))


class RenderTest(unittest.TestCase):
    def test_repair_share_and_word_counts_lead(self):
        # D-152: `Defect:` lines per reviewed merge come first, with the spec and process word counts.
        raw = dict(raw_fixture(), words={"spec": 56847, "process": 14379})
        md = metrics.render(metrics.compute(raw), raw)
        self.assertLess(md.index("## Repair share (D-152)"), md.index("## Weekly"))
        self.assertIn("- 2026-10-04: 0.00 (0/2)", md)  # two merged PRs had a verdict, no Defect line
        self.assertIn("- 2026-10-11 (current, reading 2026-10-11 07:00): 1.00 (1/1)", md)
        self.assertIn("- 2026-09-27: —", md)  # nothing merged
        self.assertIn("SPEC.md 56,847 words; process docs 14,379 words", md)
        # Raw data saved before D-152 has no counts; the frozen-row parse still sees one weekly table.
        raw.pop("words")
        again = metrics.render(metrics.compute(raw), raw, md)
        self.assertIn("Word counts: n/a.", again)
        self.assertEqual(len(metrics._previous(again)), 3)

    def test_render_is_deterministic_and_keeps_old_values_for_expired_data(self):
        raw = raw_fixture()
        first = metrics.render(metrics.compute(raw), raw)
        self.assertIn("# METRICS (generated by tools/metrics.py", first)
        self.assertIn("| 2026-10-04 |", first)
        self.assertEqual(first, metrics.render(metrics.compute(raw), raw, first))
        # Actions runs past GitHub's retention vanish; the recorded value stays.
        raw["runs"] = []
        again = metrics.render(metrics.compute(raw), raw, first)
        row = lambda md: next(l for l in md.splitlines() if l.startswith("| 2026-10-04 |"))
        self.assertEqual(row(again), row(first))
        self.assertIn("1/3", row(again))
        self.assertIn("| brief-gap 1 |", row(first))

    def test_rows_recorded_before_the_causes_column_keep_their_frozen_cells(self):
        raw = raw_fixture()
        first = metrics.render(metrics.compute(raw), raw)
        # Drop the last four columns, as METRICS.md looked before they existed.
        old = "\n".join(l.rsplit(" |", 5)[0] + " |" if l.startswith("| 2026-") else l for l in first.splitlines())
        raw["runs"].append({"workflow": "ci", "sha": "e", "at": "2026-10-06T10:00:00Z", "conclusions": ["failure", "success"]})
        later = metrics.render(metrics.compute(raw), raw, old)
        row = next(l for l in later.splitlines() if l.startswith("| 2026-10-04 |"))
        self.assertIn("1/3", row)
        # A frozen API column pads as recorded; defects per merged PR is recomputed from PR bodies.
        self.assertTrue(row.endswith("| — | 0.00 (0/3) | — | — |"))

    def test_rows_recorded_with_fewer_columns_keep_their_frozen_cells(self):
        # METRICS.md on main predates the last three columns.
        raw = raw_fixture()
        first = metrics.render(metrics.compute(raw), raw)
        old = "\n".join(l.rsplit(" |", 4)[0] + " |" if l.startswith("| 2026-") else l for l in first.splitlines())
        raw["runs"].append({"workflow": "ci", "sha": "e", "at": "2026-10-06T10:00:00Z", "conclusions": ["failure", "success"]})
        later = metrics.render(metrics.compute(raw), raw, old)
        row = next(l for l in later.splitlines() if l.startswith("| 2026-10-04 |"))
        self.assertIn("1/3", row)


class FreezeTest(unittest.TestCase):
    def test_closed_week_keeps_recorded_api_cells_but_to_date_rows_recompute(self):
        raw = raw_fixture()
        first = metrics.render(metrics.compute(raw), raw)
        row = lambda md, wk: next(l for l in md.splitlines() if l.startswith(f"| {wk}"))
        # Late data for closed week 2026-10-04 (an extra flake) does not rewrite it.
        raw["runs"].append({"workflow": "ci", "sha": "e", "at": "2026-10-06T10:00:00Z", "conclusions": ["failure", "success"]})
        later = metrics.render(metrics.compute(raw), raw, first)
        self.assertIn("1/3", row(later, "2026-10-04"))
        # The current week was recorded as "(current, ...)", so it still recomputes.
        raw["runs"].append({"workflow": "ci", "sha": "f", "at": "2026-10-11T14:00:00Z", "conclusions": ["failure", "success"]})
        later = metrics.render(metrics.compute(raw), raw, first)
        self.assertIn("50% (1/2)", row(later, "2026-10-11"))


class CollectTest(unittest.TestCase):
    def test_runs_listing_is_windowed_paged_and_skips_unfinished_runs(self):
        calls = []
        runs = [{"id": i, "name": "ci", "head_sha": f"s{i}", "created_at": "2026-10-05T00:00:00Z",
                 "status": "completed", "conclusion": "success", "run_attempt": 1,
                 "head_repository": {"full_name": "o/r"}} for i in range(150)]
        runs[0]["status"], runs[0]["conclusion"] = "in_progress", None
        runs[1]["run_attempt"] = 2

        def api(repo, path, token):
            calls.append(path)
            if path.startswith("issues/") and path.split("/")[2].startswith("comments"):
                return []
            if path.startswith("pulls?"):
                return [{"number": 7, "merged_at": "2026-10-05T01:00:00Z", "body": ""},
                        {"number": 6, "merged_at": "2026-09-01T01:00:00Z", "body": ""}] if "page=1&" in path + "&" else []
            if path.startswith("pulls/7/reviews"):
                return [{"body": "## Lens review: fix-list", "submitted_at": "1", "author_association": "OWNER"},
                        {"body": "**L3 review. Verdict: accept.**", "submitted_at": "2", "author_association": "OWNER"}]
            if path.startswith("pulls/6/reviews"):
                return []
            if path.startswith("actions/runs?"):
                page = int(path.rsplit("page=", 1)[1])
                lo, hi = path.split("created=")[1].split("&")[0].split("..")
                hit = [r for r in runs if lo <= r["created_at"] <= hi]
                return {"workflow_runs": hit[(page - 1) * 100: page * 100]}
            if path == "actions/runs/1/attempts/1":
                return {"conclusion": "failure"}
            raise AssertionError(path)

        orig = metrics._api
        metrics._api = api
        try:
            pulls, got = metrics.collect_github("o/r", None)
            calls_all = list(calls)
            calls.clear()
            # Since a cutoff: older runs end the paging and old PRs' reviews are not fetched.
            for i, r in enumerate(runs):
                r["created_at"] = "2026-10-05T00:00:00Z" if i < 50 else "2026-09-01T00:00:00Z"
            pulls2, got2 = metrics.collect_github("o/r", None, since="2026-10-04T10:00:00Z")
        finally:
            metrics._api = orig
        self.assertEqual(len(got2), 49)
        self.assertNotIn("pulls/6/reviews?per_page=100&page=1", calls)
        self.assertEqual(sorted(p["number"] for p in pulls2 if p["verdicts"] is None), [6])
        one = [c for c in calls if c.startswith("actions/runs?")]
        self.assertEqual(len(one), 1)
        self.assertTrue(one[0].startswith("actions/runs?created=2026-10-04T10:00:00Z.."))
        calls = calls_all
        listing = [c for c in calls if c.startswith("actions/runs?")]
        self.assertEqual([c.split("&", 1)[1] for c in listing], ["per_page=100&page=1", "per_page=100&page=2"])
        self.assertEqual(len(got), 149)
        self.assertEqual(next(r for r in got if r["sha"] == "s1")["conclusions"], ["failure", "success"])
        # Only the L3 review counts as a verdict.
        self.assertEqual(next(p for p in pulls if p["number"] == 7)["verdicts"], ["accept"])


class StatesTest(unittest.TestCase):
    def test_collect_states_keeps_state_labels_added_to_work_item_issues(self):
        item = {"title": "SIM-x: Thing", "labels": [{"name": "work-item"}, {"name": "state:queued"}]}
        events = [
            {"event": "labeled", "created_at": "2", "label": {"name": "state:escalated"}, "issue": item},
            {"event": "labeled", "created_at": "1", "label": {"name": "state:queued"}, "issue": item},
            {"event": "unlabeled", "created_at": "3", "label": {"name": "state:queued"}, "issue": item},
            {"event": "labeled", "created_at": "4", "label": {"name": "tier:A"}, "issue": item},
            {"event": "labeled", "created_at": "5", "label": {"name": "state:merged"},
             "issue": dict(item, labels=[{"name": "bug"}])},  # not a work item
            {"event": "labeled", "created_at": "6", "label": {"name": "state:merged"},
             "issue": dict(item, pull_request={})},
        ]
        orig = metrics._api
        metrics._api = lambda repo, path, token: events if path.endswith("page=1") else []
        try:
            got = metrics.collect_states("o/r", None)
        finally:
            metrics._api = orig
        self.assertEqual(got, [{"at": "1", "id": "SIM-x", "state": "queued"},
                               {"at": "2", "id": "SIM-x", "state": "escalated"}])


class StatesCapTest(unittest.TestCase):
    """Brief ID MET-1b (local, not in SPEC.md): the issues/events feed ends at GitHub's page cap."""

    def _states(self, cap_pages, total_pages):
        item = {"title": "SIM-x: Thing", "labels": [{"name": "work-item"}]}
        def api(repo, path, token):
            page = int(path.rsplit("page=", 1)[1])
            if page > cap_pages:
                raise urllib.error.HTTPError(path, 422, "Unprocessable Entity", {}, None)
            if page > total_pages:
                return []
            return [{"event": "labeled", "created_at": f"{page:04d}-{i:03d}", "label": {"name": "state:queued"},
                     "issue": dict(item, title=f"SIM-{page}-{i}: Thing")} for i in range(100)]
        orig = metrics._api
        metrics._api = api
        try:
            return metrics.collect_states("o/r", None)
        finally:
            metrics._api = orig

    def test_page_cap_ends_the_feed_and_keeps_what_was_read(self):
        self.assertEqual(len(self._states(cap_pages=3, total_pages=9)), 300)

    def test_feed_shorter_than_the_cap_is_read_whole(self):
        self.assertEqual(len(self._states(cap_pages=3, total_pages=2)), 200)

    def test_a_422_on_the_first_page_still_fails(self):
        with self.assertRaises(urllib.error.HTTPError):
            self._states(cap_pages=0, total_pages=9)

    def test_other_listings_do_not_swallow_a_422(self):
        def api(repo, path, token):
            raise urllib.error.HTTPError(path, 422, "Unprocessable Entity", {}, None)
        orig = metrics._api
        metrics._api = api
        try:
            with self.assertRaises(urllib.error.HTTPError):
                list(metrics._pages("o/r", "pulls", None))
        finally:
            metrics._api = orig


class TrustTest(unittest.TestCase):
    """Security review 2, finding 8: on a public repository anyone can post a review or run
    a fork's CI, so only collaborators' reviews and this repository's own runs count."""

    def _capped_api(self, runs, report_total):
        """Fake GitHub: an unfiltered runs listing 422s past page 400, a created= listing returns
        at most 1,000 results (page 11 is a 422), and total_count is the full match count."""
        def api(repo, path, token):
            if path.startswith("pulls?") or path.startswith("issues/"):
                return []
            self.assertTrue(path.startswith("actions/runs?"), path)
            page = int(path.rsplit("page=", 1)[1])
            hit = runs
            if "created=" in path:
                lo, hi = path.split("created=")[1].split("&")[0].split("..")
                hit = [r for r in runs if lo <= r["created_at"] <= hi]
            limit = 10 if "created=" in path else 400
            if page > limit:
                raise urllib.error.HTTPError(path, 422, "Unprocessable Entity", {}, None)
            out = {"workflow_runs": hit[(page - 1) * 100: page * 100]}
            if report_total:
                out["total_count"] = len(hit)
            return out
        return api

    def test_runs_listing_splits_windows_past_the_1000_result_cap(self):
        # Brief ID MET-1a (local, not in SPEC.md): the daily metrics run must not stall on the runs cap
        start = dt.datetime(2026, 10, 1)
        stamp = lambda i: (start + dt.timedelta(seconds=i * 60)).strftime("%Y-%m-%dT%H:%M:%SZ")
        runs = [{"id": i, "name": "ci", "head_sha": f"s{i}", "created_at": stamp(i), "status": "completed",
                 "conclusion": "success", "run_attempt": 1, "head_repository": {"full_name": "o/r"}}
                for i in range(2600, -1, -1)]  # newest first, as GitHub lists them
        for report_total in (True, False):
            orig = metrics._api
            metrics._api = self._capped_api(runs, report_total)
            try:
                _, got = metrics.collect_github("o/r", None)
                _, got_since = metrics.collect_github("o/r", None, since=stamp(2000))
            finally:
                metrics._api = orig
            self.assertEqual(len(got), 2601, report_total)
            self.assertEqual(len({r["sha"] for r in got}), 2601, report_total)
            self.assertEqual(len(got_since), 601, report_total)

    def test_only_collaborator_reviews_and_own_runs_count(self):
        own = {"full_name": "o/R"}
        fork = {"full_name": "stranger/r"}
        runs = [{"id": 1, "name": "ci", "head_sha": "a", "created_at": "2026-10-05T00:00:00Z", "status": "completed",
                 "conclusion": "success", "run_attempt": 1, "head_repository": own},
                {"id": 2, "name": "ci", "head_sha": "a", "created_at": "2026-10-05T00:01:00Z", "status": "completed",
                 "conclusion": "failure", "run_attempt": 1, "head_repository": fork},
                {"id": 3, "name": "ci", "head_sha": "b", "created_at": "2026-10-05T00:02:00Z", "status": "completed",
                 "conclusion": "failure", "run_attempt": 1, "head_repository": None}]

        def api(repo, path, token):
            if path.startswith("issues/") and path.split("/")[2].startswith("comments"):
                return []
            if path.startswith("pulls?"):
                return [{"number": 7, "merged_at": "2026-10-05T01:00:00Z", "body": ""}] if "page=1&" in path + "&" else []
            if path.startswith("pulls/7/reviews"):
                return [{"body": "L3 review. Verdict: reject.\nCause: scope", "submitted_at": "1", "author_association": "NONE"},
                        {"body": "L3 review. Verdict: reject.", "submitted_at": "2", "author_association": "CONTRIBUTOR"},
                        {"body": "L3 review. Verdict: fix-list.\nCause: defect", "submitted_at": "3", "author_association": "OWNER"},
                        {"body": "L3 review. Verdict: accept.", "submitted_at": "4", "author_association": "COLLABORATOR"},
                        {"body": "L3 review. Verdict: accept.", "submitted_at": "5", "author_association": "MEMBER"}]
            if path.startswith("actions/runs?"):
                return {"workflow_runs": runs} if path.endswith("page=1") else {"workflow_runs": []}
            raise AssertionError(path)

        orig = metrics._api
        metrics._api = api
        try:
            pulls, got = metrics.collect_github("o/r", None)
        finally:
            metrics._api = orig
        self.assertEqual(pulls[0]["verdicts"], ["fix-list", "accept", "accept"])
        self.assertEqual(pulls[0]["causes"], ["defect"])
        # The fork's failure on the same commit would read as a flake; a run with no head
        # repository (deleted fork) is not known to be this repository's.
        self.assertEqual([(r["sha"], r["conclusions"]) for r in got], [("a", ["success"])])


class SinceTest(unittest.TestCase):
    def test_cutoff_follows_the_last_closed_recorded_week(self):
        raw = raw_fixture()
        md = metrics.render(metrics.compute(raw), raw)
        # 2026-10-04 is the last closed week; 2026-10-11 is "(current, ...)". 10-11 06:00 UTC-4 = 10:00Z.
        self.assertEqual(metrics._since(md, TZ), "2026-10-11T10:00:00Z")
        self.assertIsNone(metrics._since(None, TZ))
        # Old PRs (verdicts not collected) are not reported as missing a verdict.
        raw["pulls"][2]["verdicts"] = None
        self.assertEqual(sum((w["no_verdict"] for w in metrics.compute(raw)), []), [])


class GitHistoryTest(unittest.TestCase):
    def test_reads_trace_and_board_from_first_parent_history(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            env = git_env({"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
                           "PATH": "/usr/bin:/bin"})
            git = lambda *a, date="2026-10-05T12:00:00-04:00": subprocess.run(
                ["git", "-C", d, *a], check=True, capture_output=True,
                env={**env, "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date})
            git("init", "-q", "-b", "main")
            (root / "TRACE.md").write_text("Covered: 3 / 9 requirement IDs\n")
            (root / "BOARD.md").write_text("| ID | Package | State |\n|---|---|---|\n| P1-1 | J | building |\n")
            git("add", ".")
            git("commit", "-qm", "one")
            (root / "TRACE.md").write_text("Covered: 5 / 9 requirement IDs\n")
            git("commit", "-qam", "two", date="2026-10-06T12:00:00-04:00")
            trace, board = metrics.git_history(root, "HEAD")
            self.assertEqual([t["covered"] for t in trace], [3, 5])
            self.assertEqual(trace[1]["at"], "2026-10-06T12:00:00-04:00")
            self.assertEqual(board, [{"at": "2026-10-05T12:00:00-04:00", "states": {"P1-1": "building"}, "flags": {}}])


def conv_raw():
    """Synthetic data for D-086's convergence columns. Local time is UTC-4, so the baseline
    windows are 2026-09-25..10-02 and 10-02..10-09 (the two weeks before 2026-10-09)."""
    return {
        "now": "2026-10-20T12:00:00+00:00", "tz_hours": -4, "trace": [], "readings": [],
        "phases": [["P0", "10%", "x"]], "runs": [],
        "board": [
            {"at": "2026-09-28T12:00:00-04:00", "states": {"A": "merged"}, "flags": {}},
            {"at": "2026-10-05T12:00:00-04:00", "states": {"A": "merged", "B": "queued", "B-f1": "queued"},
             "flags": {"B-f1": "f"}},
            {"at": "2026-10-07T12:00:00-04:00",
             "states": {"A": "merged", "B": "queued", "B-f1": "queued", "C": "queued"}, "flags": {"B-f1": "f", "C": "p"}},
            {"at": "2026-10-12T12:00:00-04:00",
             "states": {"A": "merged", "B": "building", "B-f1": "in review", "C": "escalated", "D": "queued", "E": "queued", "F": "dropped"},
             "flags": {"B-f1": "f", "C": "p", "D": "f", "E": "p", "F": "fp"}},
            {"at": "2026-10-19T12:00:00-04:00",
             "states": {"A": "merged", "B": "merged", "B-f1": "merged", "C": "merged", "D": "queued", "E": "queued", "F": "dropped", "G": "queued"},
             "flags": {"B-f1": "f", "C": "p", "D": "f", "E": "p", "F": "fp", "G": "p"}},
        ],
        "pulls": [
            {"number": 1, "merged_at": "2026-09-30T10:00:00Z", "body": "", "verdicts": ["accept"]},
            {"number": 2, "merged_at": "2026-10-06T10:00:00Z", "body": "Defect: A", "verdicts": ["accept"]},
            {"number": 3, "merged_at": "2026-10-13T10:00:00Z", "body": "", "verdicts": ["accept"]},
            {"number": 4, "merged_at": "2026-10-14T10:00:00Z", "body": "", "verdicts": ["accept"]},
            {"number": 10, "merged_at": None, "state": "open", "draft": False, "updated_at": "2026-10-17T00:00:00Z", "body": ""},
            {"number": 11, "merged_at": None, "state": "open", "draft": True, "updated_at": "2026-10-01T00:00:00Z", "body": ""},
            {"number": 12, "merged_at": None, "state": "open", "draft": True, "updated_at": "2026-10-01T00:00:00Z", "body": ""},
            {"number": 13, "merged_at": None, "state": "open", "draft": False, "updated_at": "2026-10-01T00:00:00Z", "body": ""},
            {"number": 14, "merged_at": None, "state": "open", "draft": False, "updated_at": "2026-10-20T00:00:00Z", "body": "",
             "labels": ["lane:codex"]},
            {"number": 15, "merged_at": None, "state": "closed", "draft": False, "updated_at": "2026-10-01T00:00:00Z", "body": ""},
        ],
    }


def met_raw(now="2026-10-08T12:00:00+00:00"):
    """Week 2026-10-04: usage reading on day 2 (10-06), TRACE snapshots on day 2 and day 5."""
    return {
        "now": now, "tz_hours": -4, "runs": [], "pulls": [], "phases": [["P0", "10%", "x"]],
        "board": [{"at": "2026-10-05T12:00:00-04:00", "states": {"A": "queued"}}],
        "trace": [{"at": "2026-10-03T12:00:00-04:00", "covered": 5},
                  {"at": "2026-10-06T08:00:00-04:00", "covered": 8},    # day 2, before the reading
                  {"at": "2026-10-09T12:00:00-04:00", "covered": 20}],  # day 5
        "readings": [{"at": "2026-10-06T10:00", "all": 30.0, "fable": 10.0}],
    }


class MatchedWindowsTest(unittest.TestCase):
    # Brief ID MET-1a (local, not in SPEC.md)
    def test_ratio_uses_the_requirement_count_at_the_reading(self):
        w = {x["week"]: x for x in metrics.compute(met_raw("2026-10-12T12:00:00+00:00"))}["2026-10-04"]
        self.assertEqual(w["reqs"], 15)               # week total, to the day-5 snapshot
        self.assertEqual(w["reqs_at_reading"], 3)     # 8 at the reading minus 5 before the week
        self.assertAlmostEqual(w["usage_per_req"], 10.0)
        self.assertEqual(w["reading_at"], "2026-10-06T10:00")

    # Brief ID MET-1a (local, not in SPEC.md)
    def test_table_shows_the_reading_time_beside_the_ratio(self):
        raw = met_raw("2026-10-12T12:00:00+00:00")
        md = metrics.render(metrics.compute(raw), raw)
        self.assertIn("| 10.00 pts (reading 2026-10-06 10:00) |", md)

    # Brief ID MET-1a (local, not in SPEC.md)
    def test_no_trace_snapshot_at_or_before_the_reading_gives_no_ratio(self):
        raw = met_raw("2026-10-12T12:00:00+00:00")
        raw["readings"][0]["at"] = "2026-10-02T10:00"
        raw["readings"].append({"at": "2026-10-05T10:00", "all": 20.0, "fable": 5.0})
        w = {x["week"]: x for x in metrics.compute(raw)}["2026-10-04"]
        self.assertEqual(w["reqs_at_reading"], 0)     # carried-over count only
        self.assertIsNone(w["usage_per_req"])


class StalenessLabelTest(unittest.TestCase):
    row = staticmethod(lambda md: next(l for l in md.splitlines() if l.startswith("| 2026-10-04")))

    # Brief ID MET-1b (local, not in SPEC.md)
    def test_current_week_names_the_reading_and_the_age_of_the_newest_input(self):
        # Newest input is the day-5 TRACE snapshot, 10-09 16:00Z; now is 41 h later.
        raw = met_raw("2026-10-11T09:00:00+00:00")
        md = metrics.render(metrics.compute(raw), raw)
        self.assertIn("| 2026-10-04 (current, reading 2026-10-06 10:00; newest input 41 h old) |", self.row(md))
        self.assertNotIn("(to date)", md)

    # Brief ID MET-1b (local, not in SPEC.md)
    def test_no_age_label_within_36_hours(self):
        for now, tail in (("2026-10-11T04:00:00+00:00", ")"), ("2026-10-10T04:00:00+00:00", ")")):
            raw = met_raw(now)
            self.assertIn("(current, reading 2026-10-06 10:00)", self.row(metrics.render(metrics.compute(raw), raw)), now)
        raw = met_raw("2026-10-11T04:00:01+00:00")  # 36 h and 1 s after the 10-09 16:00Z snapshot
        self.assertIn("newest input 36 h old", self.row(metrics.render(metrics.compute(raw), raw)))

    # Brief ID MET-1b (local, not in SPEC.md)
    def test_current_week_without_a_reading_says_so(self):
        raw = met_raw("2026-10-08T12:00:00+00:00")
        raw["readings"] = []
        self.assertIn("(current, no reading", self.row(metrics.render(metrics.compute(raw), raw)))

    # Brief ID MET-1b (local, not in SPEC.md)
    def test_closed_weeks_carry_no_age_label(self):
        raw = met_raw("2026-10-20T12:00:00+00:00")
        self.assertIn("| 2026-10-04 |", self.row(metrics.render(metrics.compute(raw), raw)))


class ConvergenceColumnsTest(unittest.TestCase):
    # REQ CONV-0-1
    def setUp(self):
        self.raw = conv_raw()
        self.weeks = {w["week"]: w for w in metrics.compute(self.raw)}

    def test_flags_mark_follow_up_ids_release_follow_ups_and_promotions(self):
        board = (
            "| ID | Package | Needs | State |\n|---|---|---|---|\n"
            "| DEP-3-r1 | fix (release, tier A; L3 on #562 point 1) | x | building |\n"
            "| SR3-4-f4 | y | x | queued |\n"
            "| P3-4b-env-l1 | y | x | queued |\n"
            "| X-1 | thing (release, tier A; Security 4a point 1) | x | queued |\n"
            "| X-2 | thing (release, tier A; spec A4) | x | queued |\n"
            "| X-3 | promotes LATER SR3-4f-2 l4 (release) | x | queued |\n"
            "| X-4 | Which rows the first release needs is LATER.md. | x | queued |\n"
            "| X-5 | plain | x | queued |\n"
        )
        self.assertEqual(metrics.board_flags(board), {
            "DEP-3-r1": "f", "SR3-4-f4": "f", "P3-4b-env-l1": "f", "X-1": "f", "X-3": "p"})

    def test_open_rows_count_queued_building_in_review_escalated(self):
        # Week of 10-11 ends with B building, B-f1 in review, C escalated, D and E queued; A merged, F dropped.
        self.assertEqual(self.weeks["2026-10-11"]["open_rows"], 5)
        self.assertEqual(self.weeks["2026-10-18"]["open_rows"], 3)

    def test_follow_ups_and_promotions_count_rows_first_seen_that_week(self):
        w = self.weeks["2026-10-11"]
        self.assertEqual((w["followups"], w["promotions"]), (2, 2))  # D, F follow-ups; E, F promotions
        self.assertEqual(self.weeks["2026-10-04"]["followups"], 1)
        self.assertEqual(self.weeks["2026-10-04"]["promotions"], 1)
        self.assertEqual(self.weeks["2026-10-18"]["promotions"], 1)
        self.assertEqual(self.weeks["2026-10-18"]["followups"], 0)

    def test_follow_ups_per_merged_pr(self):
        self.assertEqual(self.weeks["2026-10-11"]["merged"], 2)
        self.assertAlmostEqual(self.weeks["2026-10-11"]["followups_per_pr"], 1.0)
        self.assertIsNone(self.weeks["2026-10-18"]["followups_per_pr"])  # no PR merged: not 0

    # Brief ID MET-1e (local, not in SPEC.md)
    def test_stale_open_prs_include_held_drafts(self):
        # #10 untouched 3.5 days; #11 and #12 drafts untouched; #13 untouched; #14 fresh; #15 closed.
        self.assertEqual(self.weeks["2026-10-18"]["stale"], [10, 11, 12, 13])
        self.assertIsNone(self.weeks["2026-10-11"]["stale"])  # only knowable at run time

    # Brief ID MET-1e (local, not in SPEC.md)
    def test_open_prs_are_counted_per_lane_against_the_cap(self):
        self.assertEqual(self.weeks["2026-10-18"]["lanes"], {"codex": 1, "peers": 4})
        self.assertIsNone(self.weeks["2026-10-11"]["lanes"])
        md = metrics.render(metrics.compute(self.raw), self.raw)
        row = next(l for l in md.splitlines() if l.startswith("| 2026-10-18"))
        self.assertIn("| codex 1, peers 4 (cap about 10) |", row)

    def test_columns_that_cannot_be_computed_print_n_a_never_zero(self):
        raw = conv_raw()
        for snap in raw["board"]:
            del snap["flags"]
        for p in raw["pulls"]:
            for k in ("state", "draft", "updated_at"):
                p.pop(k, None)
        md = metrics.render(metrics.compute(raw), raw)
        row = next(l for l in md.splitlines() if l.startswith("| 2026-10-18"))
        cells = [c.strip() for c in row.strip("|").split("|")]
        i = metrics.COLUMNS.index
        for col in ("Follow-up rows added", "Follow-ups per merged PR", "Promotions later to release", "Stale PRs (48 h)", "Open PRs by lane"):
            self.assertEqual(cells[i(col)], "n/a", col)
        self.assertEqual(cells[i("Open BOARD rows")], "3")


class RebaseDeltaTest(unittest.TestCase):
    """D-320 rule 5 (METRICS-rebase-delta): rebases that `premerge.py` reads as changed, with a delta review after."""

    def repo(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        root = pathlib.Path(d.name)
        env = git_env({"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
                       "PATH": "/usr/bin:/bin"})
        def git(*a):
            return subprocess.run(["git", "-C", d.name, *a], check=True, capture_output=True, text=True, env=env).stdout.strip()
        git("init", "-q", "-b", "main")
        for f in ("a", "b", "c"):
            (root / f).write_text("1\n2\n3\n")
        git("add", ".")
        git("commit", "-qm", "base")
        return root, git

    def timeline(self, extra_edit):
        """One PR head `old`, then `new`: main moved on, merged into the PR (plus `extra_edit` to c)."""
        root, git = self.repo()
        git("checkout", "-qb", "pr")
        (root / "a").write_text("1\nPR\n3\n")
        git("commit", "-qam", "pr change")
        old = git("rev-parse", "HEAD")
        git("checkout", "-q", "main")
        (root / "b").write_text("1\n2\nMAIN\n")
        git("commit", "-qam", "main moves")
        git("checkout", "-q", "pr")
        git("merge", "-q", "--no-edit", "main")
        if extra_edit:
            (root / "c").write_text("changed in the rebase\n")
            git("commit", "-qam", "edit while rebasing")
        return root, old, git("rev-parse", "HEAD")

    def test_a_clean_main_merge_reads_same_and_does_not_count(self):
        root, old, new = self.timeline(False)
        self.assertEqual(metrics.rebase_deltas(root, [(old, True), (new, True)], "main"), 0)

    def test_a_rebase_that_changed_a_file_counts_once(self):
        root, old, new = self.timeline(True)
        self.assertEqual(metrics.rebase_deltas(root, [(old, True), (new, True)], "main"), 1)

    def test_a_fix_push_on_an_unmoved_base_does_not_count(self):
        root, git = self.repo()
        git("checkout", "-qb", "pr")
        (root / "a").write_text("1\nPR\n3\n")
        git("commit", "-qam", "pr change")
        old = git("rev-parse", "HEAD")
        (root / "c").write_text("fix\n")
        git("commit", "-qam", "fix")
        self.assertEqual(metrics.rebase_deltas(root, [(old, True), (git("rev-parse", "HEAD"), True)], "main"), 0)

    def test_unknown_sha_and_single_head_do_not_count(self):
        root, old, new = self.timeline(True)
        self.assertEqual(metrics.rebase_deltas(root, [(old, True)], "main"), 0)
        self.assertEqual(metrics.rebase_deltas(root, [(old, True), ("0" * 40, True)], "main"), 0)

    def test_a_change_after_a_fix_list_head_does_not_count(self):
        # #5955: the comparison is against the last accepted head, so the delta review a fix-list owes
        # is not counted even when the fix push also merged main and edited a file.
        root, old, new = self.timeline(True)
        self.assertEqual(metrics.rebase_deltas(root, [(old, False), (new, True)], "main"), 0)

    def collect(self, root, l3):
        """`collect_github` over one merged PR whose L3 verdicts are `l3` = [(verdict, head)], oldest first."""
        reviews = [{"body": f"L3. Verdict: {v}.\nRecord: l3 head {h}", "author_association": "OWNER",
                    "submitted_at": f"2026-10-05T00:{10 + i:02d}:00Z"} for i, (v, h) in enumerate(l3)]

        def api(repo, path, token):
            if path.startswith("pulls?"):
                return [{"number": 7, "merged_at": "2026-10-05T01:00:00Z", "body": "", "merge_commit_sha": "x"}] \
                    if "page=1&" in path + "&" else []
            if path.startswith("pulls/7/reviews"):
                return reviews if path.endswith("page=1") else []
            if path.startswith("issues/7/comments") or path.startswith("actions/runs?"):
                return {"workflow_runs": []} if path.startswith("actions") else []
            raise AssertionError(path)
        orig, orig_rd = metrics._api, metrics.rebase_deltas
        metrics._api = api
        metrics.rebase_deltas = lambda r, heads, base: orig_rd(r, heads, "main") if base == "x^1" else -1
        try:
            pulls, _ = metrics.collect_github("o/r", None, root=root)
        finally:
            metrics._api, metrics.rebase_deltas = orig, orig_rd
        return pulls[0]["rebase_deltas"]

    def test_collect_counts_only_the_changed_rebase_of_the_two_prs(self):
        root, old, new = self.timeline(True)
        self.assertEqual(self.collect(root, [("accept", old), ("accept", new)]), 1)

    def test_collect_does_not_count_a_fix_plus_main_merge_after_a_fix_list(self):
        root, old, new = self.timeline(True)
        self.assertEqual(self.collect(root, [("fix-list", old), ("accept", new)]), 0)
        # An accept at the same head (short SHA) after its fix-list makes it an accepted head again.
        self.assertEqual(self.collect(root, [("fix-list", old), ("accept", old[:8]), ("accept", new)]), 1)

    def test_weekly_column_sums_merged_prs_and_old_data_is_n_a(self):
        raw = raw_fixture()
        raw["pulls"][0]["rebase_deltas"] = 1  # the same-reading PR carries 0, the changed one 1
        raw["pulls"][1]["rebase_deltas"] = 0
        md = metrics.render(metrics.compute(raw), raw)
        i = metrics.COLUMNS.index("Rebases needing a delta review")
        cell = lambda start: [c.strip() for c in next(l for l in md.splitlines() if l.startswith("| " + start)).strip("|").split("|")][i]
        self.assertEqual(cell("2026-10-04"), "1")
        self.assertEqual(cell("2026-10-11"), "n/a")  # PR 4 merged there, collected before the count existed


class BaselineAndGuardTest(unittest.TestCase):
    # REQ CONV-0-2
    def render(self, raw):
        return metrics.render(metrics.compute(raw), raw)

    def test_baseline_is_the_mean_of_the_two_weeks_before_the_decision(self):
        base = metrics.baseline(conv_raw())
        self.assertAlmostEqual(base["promotions"], 0.5)   # 0 and 1
        self.assertAlmostEqual(base["defects"], 0.5)      # 0 and 1
        self.assertAlmostEqual(base["followups"], 0.5)
        self.assertIsNone(base["stale"])                  # a point-in-time figure with no history
        md = self.render(conv_raw())
        self.assertIn("## Baseline", md)
        self.assertRegex(md, r"\| Promotions later to release \| 0\.5 \|")

    def test_windows_before_the_first_board_commit_count_as_zero_not_unknown(self):
        raw = conv_raw()
        raw["board"] = raw["board"][3:]  # history starts after the baseline windows
        base = metrics.baseline(raw)
        self.assertEqual((base["open_rows"], base["followups"], base["promotions"]), (0, 0, 0))

    def test_latest_two_full_weeks_above_baseline_trip_the_guard(self):
        raw = conv_raw()
        raw["now"] = "2026-10-26T12:00:00+00:00"   # week 2026-10-18 is now full
        md = self.render(raw)
        row = lambda wk: next(l for l in md.splitlines() if l.startswith(f"| {wk}"))
        self.assertIn("2 red", row("2026-10-11"))   # promotions 2 > 0.5
        self.assertIn("1 red", row("2026-10-18"))   # promotions 1 > 0.5
        self.assertNotIn("red", row("2026-10-04"))  # the decision's own week is not judged
        self.assertIn("D-086 guard tripped: items 2 to 4 are reverted by a new decision row (decisions/D-086.md)", md)
        self.assertIn("(both of the weeks starting 2026-10-11 and 2026-10-18 above baseline: promotions)", md)
        self.assertNotIn("D-085", md)
        self.assertTrue((pathlib.Path(__file__).resolve().parent.parent / "decisions" / "D-086.md").exists())

    def test_the_current_partial_week_never_counts(self):
        md = self.render(conv_raw())   # 2026-10-18 is current: only 10-04 and 10-11 are full
        self.assertIn("1 red", next(l for l in md.splitlines() if l.startswith("| 2026-10-18")))
        self.assertIn("D-086 guard clear: the weeks starting 2026-10-04 and 2026-10-11 are not both above baseline.", md)
        self.assertNotIn("guard tripped", md)

    def test_guard_clears_once_a_latest_full_week_is_back_under_baseline(self):
        raw = conv_raw()
        raw["now"] = "2026-11-02T12:00:00+00:00"
        raw["board"].append(dict(raw["board"][-1], at="2026-10-26T12:00:00-04:00"))  # 2026-10-25 adds nothing
        md = self.render(raw)
        self.assertIn("1 red", next(l for l in md.splitlines() if l.startswith("| 2026-10-18")))  # the old pair stays red
        self.assertIn("D-086 guard clear: the weeks starting 2026-10-18 and 2026-10-25", md)
        self.assertNotIn("guard tripped", md)

    def test_one_red_week_or_a_gap_does_not_trip_the_guard(self):
        raw = conv_raw()
        raw["now"] = "2026-10-26T12:00:00+00:00"
        raw["board"][-1]["flags"].pop("G")
        raw["board"][-1]["flags"]["F"] = "f"   # the last week adds no promotion
        md = self.render(raw)
        self.assertIn("2 red", next(l for l in md.splitlines() if l.startswith("| 2026-10-11")))
        self.assertNotIn("guard tripped", md)
        raw = conv_raw()
        raw["now"] = "2026-11-02T12:00:00+00:00"
        raw["board"][-1]["at"] = "2026-10-26T12:00:00-04:00"   # no data for week 2026-10-18
        self.assertIn("D-086 guard: not judged (needs two consecutive full weeks).", self.render(raw))

    def test_defects_are_judged_per_merged_pr(self):
        self.assertAlmostEqual(metrics.baseline(conv_raw())["defects_per_pr"], 0.5)   # 1 line over 2 merges
        raw = conv_raw()
        raw["pulls"][2]["body"] = "Defect: A"   # 1 line over 2 merges: at baseline, not above
        md = self.render(raw)
        row = next(l for l in md.splitlines() if l.startswith("| 2026-10-11"))
        self.assertTrue(row.endswith("| 0.50 (1/2) | n/a | n/a |"))
        self.assertIn("| Defects per merged PR | 0.50 |", md)
        for n in (3, 4):
            raw["pulls"][n - 1]["body"] = "Defect: A\nDefect: B"
        row = next(l for l in self.render(raw).splitlines() if l.startswith("| 2026-10-11"))
        self.assertIn("| 4 (A, A, B, B) |", row)   # the count cell carries no mark
        self.assertTrue(row.endswith("| 2.00 (4/2) red | n/a | n/a |"))

    def test_more_merges_with_a_lower_defect_rate_are_not_red(self):
        raw = conv_raw()
        # 4 lines, twice the baseline week's count, over 10 merges: 0.40 per PR, under 0.50.
        raw["pulls"] += [{"number": 100 + n, "merged_at": "2026-10-15T10:00:00Z", "body": "Defect: X" if n < 4 else "",
                          "verdicts": ["accept"]} for n in range(8)]
        row = next(l for l in self.render(raw).splitlines() if l.startswith("| 2026-10-11"))
        self.assertTrue(row.endswith("| 0.40 (4/10) | n/a | n/a |"))

    def test_a_recorded_red_on_the_frozen_defect_count_is_dropped(self):
        raw = conv_raw()
        raw["now"] = "2026-10-26T12:00:00+00:00"
        first = self.render(raw)
        old = first.replace("| 2026-10-11 | — | — | 0 | — | 100% (2/2) | 33% (1/3) | 0 |",
                            "| 2026-10-11 | — | — | 0 | — | 100% (2/2) | 33% (1/3) | 0 red |")
        self.assertNotEqual(old, first)
        self.assertEqual(self.render_from(raw, old), first)

    def render_from(self, raw, previous):
        return metrics.render(metrics.compute(raw), raw, previous)


class LedgerStaleTest(unittest.TestCase):
    # REQ CONV-0-4
    def first_line(self, now, readings):
        raw = conv_raw()
        raw["now"], raw["readings"] = now, readings
        return metrics.render(metrics.compute(raw), raw).splitlines()[0]

    def test_reading_over_36_hours_old_is_named_on_the_first_line(self):
        # 2026-10-04 19:50 local is 23:50Z; 36 h later is 10-06 11:50Z.
        line = self.first_line("2026-10-06T12:00:00+00:00", [{"at": "2026-10-04T19:50", "all": 23.0, "fable": 11.0}])
        self.assertIn("LEDGER.md", line)
        self.assertIn("2026-10-04 19:50", line)
        self.assertIn("36 hours", line)

    def test_fresh_reading_or_exactly_36_hours_leaves_the_owner_report_first(self):
        r = [{"at": "2026-10-04T19:50", "all": 23.0, "fable": 11.0}]
        self.assertTrue(self.first_line("2026-10-06T11:50:00+00:00", r).startswith("## Owner outcomes"))
        self.assertTrue(self.first_line("2026-10-05T12:00:00+00:00", r).startswith("## Owner outcomes"))

    def test_newest_reading_counts_and_no_reading_is_stale(self):
        r = [{"at": "2026-10-04T10:00", "all": 1.0, "fable": 0.0}, {"at": "2026-10-09T10:00", "all": 2.0, "fable": 0.0}]
        self.assertTrue(self.first_line("2026-10-10T10:00:00+00:00", r).startswith("## Owner outcomes"))
        self.assertIn("no reading", self.first_line("2026-10-10T10:00:00+00:00", []))


class CollectPullsTest(unittest.TestCase):
    # REQ CONV-0-1
    def test_collected_pulls_carry_state_draft_and_update_time(self):
        def api(repo, path, token):
            if path.startswith("issues/") and path.split("/")[2].startswith("comments"):
                return []
            if path.startswith("pulls?"):
                return [{"number": 7, "state": "open", "draft": True, "updated_at": "2026-10-05T00:00:00Z",
                         "merged_at": None, "body": None, "labels": [{"name": "lane:codex"}]}] if "page=1&" in path + "&" else []
            if path.startswith("actions/runs?"):
                return {"workflow_runs": []}
            raise AssertionError(path)
        orig = metrics._api
        metrics._api = api
        try:
            pulls, _ = metrics.collect_github("o/r", None)
        finally:
            metrics._api = orig
        self.assertEqual((pulls[0]["state"], pulls[0]["draft"], pulls[0]["updated_at"]), ("open", True, "2026-10-05T00:00:00Z"))
        self.assertEqual(pulls[0]["labels"], ["lane:codex"])


class GitFlagsTest(unittest.TestCase):
    # REQ CONV-0-1
    def test_history_snapshots_carry_flags(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            env = git_env({"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
                           "PATH": "/usr/bin:/bin"})
            subprocess.run(["git", "-C", d, "init", "-q", "-b", "main"], check=True, capture_output=True, env=env)
            (root / "BOARD.md").write_text("| ID | Package | Needs | State |\n|---|---|---|---|\n| P-1-r1 | J | x | queued |\n")
            subprocess.run(["git", "-C", d, "add", "."], check=True, capture_output=True, env=env)
            subprocess.run(["git", "-C", d, "commit", "-qm", "one"], check=True, capture_output=True, env=env)
            _, board = metrics.git_history(root, "HEAD")
            self.assertEqual(board[0]["flags"], {"P-1-r1": "f"})


class WorkflowTest(unittest.TestCase):
    # REQ CONV-0-3
    def test_runs_daily_from_main_only_with_the_same_permissions(self):
        text = (pathlib.Path(__file__).resolve().parent.parent / ".github/workflows/metrics.yml").read_text()
        crons = [l.split('"')[1] for l in text.splitlines() if l.strip().startswith("- cron:")]
        self.assertEqual(len(crons), 1)
        minute, hour, dom, month, dow = crons[0].split()
        self.assertEqual((dom, month, dow), ("*", "*", "*"))  # every day, not Sundays only
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("if: github.ref == 'refs/heads/main'", text)
        self.assertEqual(text.count("contents: write"), 1)  # only the commit job writes
        self.assertIn("pull-requests: read", text)
        self.assertIn("actions: read", text)


class CommentVerdictTest(unittest.TestCase):
    """MET-1 amendment 2026-10-13: L3 verdicts posted as conversation comments count."""

    def _collect(self, reviews, comments, since=None, merged="2026-10-05T01:00:00Z"):
        calls = []

        def api(repo, path, token):
            calls.append(path)
            if path.startswith("pulls?"):
                return [{"number": 7, "merged_at": merged, "body": ""}] if "page=1&" in path + "&" else []
            if path.startswith("pulls/7/reviews"):
                return reviews if path.endswith("page=1") else []
            if path.startswith("issues/7/comments"):
                page = int(path.rsplit("page=", 1)[1])
                return comments[(page - 1) * 100: page * 100]
            if path.startswith("actions/runs?"):
                return {"workflow_runs": []}
            raise AssertionError(path)
        orig = metrics._api
        metrics._api = api
        try:
            pulls, _ = metrics.collect_github("o/r", None, since=since)
        finally:
            metrics._api = orig
        return pulls[0], calls

    def test_comment_verdict_merges_chronologically_with_reviews(self):
        rev = [{"body": "L3. Verdict: accept.", "submitted_at": "2026-10-05T00:30:00Z", "author_association": "OWNER"}]
        com = [{"body": "L3 review\nVerdict: fix-list\nCause: defect", "created_at": "2026-10-05T00:10:00Z",
                "author_association": "OWNER"}]
        p, _ = self._collect(rev, com)
        self.assertEqual(p["verdicts"], ["fix-list", "accept"])
        self.assertEqual(p["causes"], ["defect"])

    def test_same_verdict_as_review_and_comment_counts_once(self):
        body = "Verdict: accept\nL3 review at abc123."
        rev = [{"body": body, "submitted_at": "2026-10-05T00:30:00Z", "author_association": "OWNER"}]
        com = [{"body": body + "\n", "created_at": "2026-10-05T00:31:00Z", "author_association": "OWNER"}]
        p, _ = self._collect(rev, com)
        self.assertEqual(p["verdicts"], ["accept"])

    def test_same_verdict_comment_then_review_counts_once(self):
        body = "Verdict: accept\nL3 review at abc123."
        rev = [{"body": body, "submitted_at": "2026-10-05T00:31:00Z", "author_association": "OWNER"}]
        com = [{"body": body, "created_at": "2026-10-05T00:30:00Z", "author_association": "OWNER"}]
        p, _ = self._collect(rev, com)
        self.assertEqual(p["verdicts"], ["accept"])

    def test_quoted_verdict_in_a_reply_does_not_count(self):
        com = [{"body": "> Verdict: accept\n> L3 review\nagreed", "created_at": "1", "author_association": "OWNER"}]
        p, _ = self._collect([], com)
        self.assertEqual(p["verdicts"], [])

    def test_comment_only_pr_is_not_no_verdict(self):
        com = [{"body": "Verdict: accept\nL3 review.", "created_at": "t", "author_association": "COLLABORATOR"}]
        p, _ = self._collect([], com)
        self.assertEqual(p["verdicts"], ["accept"])

    def test_untrusted_and_incidental_comments_do_not_count(self):
        com = [{"body": "L3 review. Verdict: reject.", "created_at": "1", "author_association": "NONE"},
               {"body": "L3 is owed; accept it once CI is green", "created_at": "2", "author_association": "OWNER"},
               {"body": "L3 verdict: accept, merging", "created_at": "4", "author_association": "OWNER"},
               {"body": "Verdict: accept (lens, no tier tag)", "created_at": "3", "author_association": "OWNER"}]
        p, _ = self._collect([], com)
        self.assertEqual(p["verdicts"], [])

    def test_comments_are_paginated(self):
        com = [{"body": "chatter", "created_at": "%03d" % i, "author_association": "OWNER"} for i in range(100)]
        com.append({"body": "Verdict: accept\nL3.", "created_at": "999", "author_association": "OWNER"})
        p, calls = self._collect([], com)
        self.assertEqual(p["verdicts"], ["accept"])
        self.assertIn("issues/7/comments?per_page=100&page=2", calls)

    def test_comments_of_pulls_merged_before_the_cutoff_are_not_fetched(self):
        com = [{"body": "Verdict: accept\nL3.", "created_at": "1", "author_association": "OWNER"}]
        p, calls = self._collect([], com, since="2026-10-06T00:00:00Z")
        self.assertIsNone(p["verdicts"])
        self.assertFalse([c for c in calls if c.startswith("issues/")])


class BlockerTagTest(unittest.TestCase):
    """#6008: each blocker's evidence tag sits second in its parentheses (OPERATING §4 example,
    `1. blocker (defect, judgment, DOC-4.2) path:line: ...`) and METRICS counts the tags per week."""

    def test_tags_parse_from_blocker_lines_and_untagged_blockers_count_as_none(self):
        body = ("Verdict: fix-list\nCause: defect\n\n"
                "1. blocker (defect, judgment, DOC-4.2) tools/index.py:42: skips the last entry.\n"
                "2. **blocker** (defect, Mutation, X-1) a.go:3: guard survives.\n"
                "3. blocker (defect, DOC-4.3) b.py:9: no tag.\n"
                "4. release (defect, ci, X-2) c.py:1: not a blocker.\n"
                "Finding blocker: fixed\n")
        self.assertEqual(metrics.blocker_tags([body]), ["judgment", "mutation", "none"])
        self.assertEqual(metrics.blocker_tags([None, ""]), [])

    def test_collect_counts_tags_from_trusted_verdicts_once(self):
        fix = ("Verdict: fix-list\nCause: defect\nRecord: PR #7 · package X · head abc1234\n<!-- record: l3 -->\n\n"
               "1. blocker (defect, ci, X-1) a.py:1: red. Repro: CI.\n2. blocker (defect, claim, X-2) a.py:2: wrong.")

        def api(repo, path, token):
            if path.startswith("pulls?"):
                return [{"number": 7, "merged_at": "2026-10-05T01:00:00Z", "body": ""}] if "page=1&" in path + "&" else []
            if path.startswith("pulls/7/reviews"):
                return [{"body": fix, "submitted_at": "1", "author_association": "OWNER"},
                        {"body": "Verdict: fix-list\n1. blocker (defect, corpus, X-3) b.py:1: x.",
                         "submitted_at": "2", "author_association": "NONE"}]
            if path.startswith("issues/7/comments"):
                return [{"body": fix, "created_at": "1", "author_association": "OWNER"},
                        {"body": "Finding blocker: fixed\n> 1. blocker (defect, ci, X-1) quoted\n"
                                 "1. blocker (defect, ci, X-1) restated unquoted", "created_at": "3",
                         "author_association": "OWNER"}] if "page=1&" in path + "&" else []
            if path.startswith("actions/runs?"):
                return {"workflow_runs": []}
            raise AssertionError(path)

        orig = metrics._api
        metrics._api = api
        try:
            pulls, _ = metrics.collect_github("o/r", None)
        finally:
            metrics._api = orig
        # The duplicate comment, the stranger's review and the builder's quoting reply add nothing.
        self.assertEqual(pulls[0]["tags"], ["ci", "claim"])

    def test_weekly_column_tallies_tags_and_old_data_is_n_a(self):
        raw = raw_fixture()
        raw["pulls"][0]["tags"] = ["judgment", "ci", "judgment"]
        raw["pulls"][1]["tags"] = []
        weeks = {w["week"]: w for w in metrics.compute(raw)}
        self.assertEqual(weeks["2026-10-04"]["tags"], ["ci", "judgment", "judgment"])
        self.assertIsNone(weeks["2026-10-11"]["tags"])  # #4 was collected before tags were parsed
        out = metrics.render(list(weeks.values()), raw)
        self.assertIn("| Blocker tags |", out)
        row = next(l for l in out.splitlines() if l.startswith("| 2026-10-04 |"))
        self.assertTrue(row.endswith("| ci 1, judgment 2 |"), row)
        row = next(l for l in out.splitlines() if l.startswith("| 2026-10-11 "))
        self.assertTrue(row.endswith("| n/a |"), row)


class OwnerOutcomesTest(unittest.TestCase):
    """Decisions 8 item 4: the owner's weekly report leads, a few numbers, its reading time counted."""

    def rec(self, **kw):
        r = {"week": "2026-11-01", "journeys_run": 5, "journeys_passed": 4, "errands": 12,
             "owner_seconds": 300, "silent_failures": 1}
        r.update(kw)
        return r

    def test_no_record_gives_one_line_before_the_agents_part(self):
        raw = raw_fixture()  # its newest reading is fresh, so no LEDGER banner
        md = metrics.render(metrics.compute(raw), raw)
        self.assertTrue(md.startswith("## Owner outcomes\n\nNo week on the real box is recorded yet."))
        self.assertLess(md.index("## Owner outcomes"), md.index("# METRICS"))
        self.assertEqual(md.index("# METRICS"), md.index("\n\n", md.index("No week")) + 2)

    def test_latest_week_shows_three_numbers_with_its_reading_time_in_the_owner_seconds(self):
        old = self.rec(week="2026-10-25", errands=1)
        section = "\n".join(metrics.owner_section([self.rec(), old]))
        self.assertIn("Week of 2026-11-01 on the real box.", section)
        self.assertIn("- Journeys passed: 4 of 5", section)
        self.assertIn("- Silent failures per 100 errands: 8.3", section)
        read_s = int(section.split("Reading to here takes ")[1].split(" s")[0])
        words = len(section.replace("- ", " ").replace("#", " ").split())
        self.assertEqual(read_s, -(-words * 60 // metrics.READ_WPM))
        self.assertLess(read_s, 20)  # a few numbers, not a table
        self.assertIn(f"- Owner seconds per errand: {format(round((300 + read_s) / 12, 1), 'g')} (12 errands", section)

    def test_a_stale_record_says_how_many_weeks_old_in_a_few_words(self):
        # MET-owner-f1 (#4951): the week 2026-11-01 ends 2026-11-08 06:00 local (10:00Z).
        fresh = "\n".join(metrics.owner_section([self.rec()], now="2026-11-15T09:59:00Z"))
        self.assertIn("Week of 2026-11-01 on the real box. Reading", fresh)
        self.assertNotIn("old", fresh)
        one = "\n".join(metrics.owner_section([self.rec()], now="2026-11-15T10:00:00Z"))
        self.assertIn("Week of 2026-11-01 on the real box (1 week old). Reading", one)
        three = "\n".join(metrics.owner_section([self.rec()], now="2026-11-29T10:00:00Z"))
        self.assertIn("(3 weeks old)", three)
        # The note's words are counted in the reading time like the rest.
        secs = lambda t: int(t.split("Reading to here takes ")[1].split(" s")[0])
        words = len(three.replace("- ", " ").replace("#", " ").split())
        self.assertEqual(secs(three), -(-words * 60 // metrics.READ_WPM))

    def test_render_passes_now_so_a_stale_record_is_flagged(self):
        raw = dict(raw_fixture(), owner=[self.rec(week="2026-09-20")])
        md = metrics.render(metrics.compute(raw), raw)
        self.assertIn("Week of 2026-09-20 on the real box (2 weeks old).", md)

    def test_the_ledger_banner_stays_first_and_its_reading_is_counted(self):
        banner = ["**LEDGER.md has no reading; take one (D-086).**", ""]
        plain = "\n".join(metrics.owner_section([]))
        both = "\n".join(metrics.owner_section([], banner))
        secs = lambda t: int(t.split("Reading this took ")[1].split(" s")[0])
        self.assertGreater(secs(both), secs(plain))

    def test_a_week_with_no_errands_prints_n_a_never_zero(self):
        section = "\n".join(metrics.owner_section([self.rec(errands=0, silent_failures=0, journeys_run=0,
                                                              journeys_passed=0)]))
        self.assertIn("- Journeys passed: none run", section)
        self.assertIn("- Owner seconds per errand: n/a", section)
        self.assertIn("- Silent failures per 100 errands: n/a", section)

    def test_records_are_checked_and_read_from_the_tree(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(metrics.owner_records(d), [])
            od = pathlib.Path(d, metrics.OWNER_DIR)
            od.mkdir(parents=True)
            (od / "2026-11-01.json").write_text(__import__("json").dumps(self.rec()))
            self.assertEqual(metrics.owner_records(d), [self.rec()])
        bad = [self.rec(week="2026-11-02"), self.rec(errands=-1), self.rec(errands=1.5), self.rec(errands=True),
               self.rec(journeys_passed=6), self.rec(silent_failures=13), dict(self.rec(), note="x"),
               {k: v for k, v in self.rec().items() if k != "errands"}]
        for r in bad:
            with self.assertRaises(ValueError, msg=r):
                metrics.check_owner_record(r, r.get("week"))
        with self.assertRaises(ValueError):
            metrics.check_owner_record(self.rec(), "2026-10-25")  # name differs from the week

    def test_committed_records_are_valid(self):
        # A malformed record fails its own PR here, not the daily metrics run.
        metrics.owner_records(metrics.ROOT)


if __name__ == "__main__":
    unittest.main()
