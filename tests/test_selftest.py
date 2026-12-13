"""
The evasion self-test (src/selftest.py, python3 src/main.py --self-test).

Run from the leonis/ folder:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import json
import unittest
from dataclasses import asdict, fields

import helpers

selftest = helpers.selftest
detection = helpers.detection
parsing = helpers.parsing

# The verdict of every scenario at the default thresholds, and the rule
# behind it: the rule of the most severe finding for CAUGHT, the rule of the
# closest near miss for ALMOST, None for MISSED.
#
# A changed verdict here means that the detection changed: a rule now
# catches, or no longer catches, an attack it did not before. That has to
# be looked at and understood. Do not "fix" this table to make the test
# pass without knowing why the verdict moved; if the change is wanted, say
# so in the commit message, and the README's Limits section may need it too.
VERDICTS_AT_DEFAULT_THRESHOLDS = {
    "control: plain brute force": ("CAUGHT", "Brute Force"),
    "control: plain spraying": ("CAUGHT", "Password Spraying"),
    "brute force one under": ("ALMOST", "Brute Force"),
    "brute force slower than the window": ("CAUGHT", "Slow Brute Force"),
    "brute force slower than the slow rule": ("MISSED", None),
    "brute force from rotating addresses": ("CAUGHT", "Distributed Brute Force"),
    "rotating addresses and slow": ("MISSED", None),
    "spraying one under": ("ALMOST", "Password Spraying"),
    "spraying slower than the window": ("MISSED", None),
    "spraying one user name per host": ("CAUGHT", "Password Spraying"),
    "spray that ends in a login": ("CAUGHT", "Suspicious Login Success"),
    "login one failure under": ("ALMOST", "Suspicious Login Success"),
    "Windows user name in mixed case": ("CAUGHT", "Brute Force"),
    "IPv4-mapped address on the IOC list": ("CAUGHT", "IOC Match"),
    "address inside an IOC range": ("CAUGHT", "IOC Match"),
    "key-only server": ("CAUGHT", "Password Spraying"),
    "forged source address in the user name": ("CAUGHT", "Brute Force"),
    "control: web login brute force": ("CAUGHT", "Web Login Brute Force"),
    "web login one under": ("ALMOST", "Web Login Brute Force"),
    "web login slower than the window": ("MISSED", None),
    "web login over two paths": ("ALMOST", "Web Login Brute Force"),
    "scanner with a browser user agent": ("CAUGHT", "Web Scanning"),
    "web scanning slower than the window": ("MISSED", None),
}


def doubled_thresholds() -> detection.Thresholds:
    """Return Thresholds with every number twice its default."""
    doubled = {}
    for name, value in asdict(detection.Thresholds()).items():
        doubled[name] = value * 2
    return detection.Thresholds(**doubled)


def verdict_and_rule(result: dict) -> tuple:
    """Shorten one scenario result to (verdict, the rule behind it or None)."""
    if result["caught_by"] is not None:
        return result["verdict"], result["caught_by"]["rule"]
    return result["verdict"], result["almost_by"]


class SelfTestVerdictTests(unittest.TestCase):
    maxDiff = None

    def test_every_verdict_at_the_default_thresholds(self):
        # See the comment above VERDICTS_AT_DEFAULT_THRESHOLDS before changing it.
        result = selftest.run_self_test(detection.Thresholds())
        found = {}
        for scenario in result["scenarios"]:
            found[scenario["name"]] = verdict_and_rule(scenario)
        self.assertEqual(found, VERDICTS_AT_DEFAULT_THRESHOLDS)
        self.assertEqual(result["summary"], {"caught": 13, "almost": 5, "missed": 5})

    def test_the_spray_that_ends_in_a_login_is_critical(self):
        # CRITICAL means "someone probably got in", which is what happened here.
        scenario = selftest.spray_then_login(detection.Thresholds())
        result = selftest.run_scenario(scenario, detection.Thresholds())
        self.assertEqual(result["caught_by"], {"rule": "Suspicious Login Success", "severity": "CRITICAL"})

    def test_the_framed_address_stays_clean(self):
        scenario = selftest.forged_source_address(detection.Thresholds())
        result = selftest.run_scenario(scenario, detection.Thresholds())
        self.assertEqual((result["framed_address"], result["framed_address_clean"]), ("10.0.0.5", True))

    def test_with_every_threshold_doubled_the_controls_are_still_caught(self):
        # Only that it finishes and that the plain attacks are still caught:
        # the other verdicts may move with the thresholds, which is the point.
        result = selftest.run_self_test(doubled_thresholds())
        controls = [scenario for scenario in result["scenarios"] if scenario["control"]]
        self.assertEqual(len(controls), 3)
        for scenario in controls:
            with self.subTest(scenario=scenario["name"]):
                self.assertEqual(scenario["verdict"], "CAUGHT")
        self.assertEqual(sum(result["summary"].values()), len(selftest.SCENARIOS))


class ScenarioTests(unittest.TestCase):
    def test_every_line_of_every_scenario_is_recognised(self):
        # A typo in a scenario line would be skipped by the parser, and the
        # scenario would be MISSED for the wrong reason.
        for thresholds in (detection.Thresholds(), doubled_thresholds()):
            for build_scenario in selftest.SCENARIOS:
                scenario = build_scenario(thresholds)
                with self.subTest(scenario=scenario["name"], bf_threshold=thresholds.bf_threshold):
                    skipped = []
                    parsing.parse_logs(scenario["lines"], skipped.append, selftest.SELF_TEST_YEAR)
                    self.assertEqual(skipped, [])
                    self.assertTrue(scenario["lines"])

    def test_every_scenario_has_a_name_of_its_own_and_every_field(self):
        expected_keys = {
            "name", "evades", "trick", "lines", "attacker_addresses",
            "attacker_account", "framed_address", "ioc_entries", "control",
        }
        names = []
        for build_scenario in selftest.SCENARIOS:
            scenario = build_scenario(detection.Thresholds())
            names.append(scenario["name"])
            with self.subTest(scenario=scenario["name"]):
                self.assertEqual(set(scenario), expected_keys)
                self.assertIn(scenario["evades"], detection.RULE_ORDER)
        self.assertEqual(len(names), len(set(names)))

    def test_scenarios_are_sized_from_the_thresholds(self):
        thresholds = detection.Thresholds(bf_threshold=8, spray_threshold=6)
        self.assertEqual(len(selftest.brute_force_one_under(thresholds)["lines"]), 7)
        self.assertEqual(len(selftest.spraying_one_under(thresholds)["lines"]), 5)
        self.assertEqual(len(selftest.plain_brute_force(thresholds)["lines"]), 8)
        thresholds = detection.Thresholds(web_login_threshold=7, web_scan_threshold=20)
        self.assertEqual(len(selftest.plain_web_login_brute_force(thresholds)["lines"]), 7)
        self.assertEqual(len(selftest.web_login_two_paths(thresholds)["lines"]), 12)
        self.assertEqual(len(selftest.web_scanner_with_browser_agent(thresholds)["lines"]), 20)

    def test_the_word_list_of_the_scanner_holds_no_sensitive_file(self):
        # Otherwise Sensitive File Request would catch the scanner, and the
        # scenario would no longer show what Web Scanning alone sees.
        for path in selftest.word_list_paths(60):
            with self.subTest(path=path):
                self.assertFalse(helpers.webrules.is_sensitive_path(helpers.webrules.matching_form(path)))
        self.assertEqual(len(set(selftest.word_list_paths(60))), 60)

    def test_the_paced_gap_keeps_every_window_under_the_limit(self):
        # Lines `gap` apart: a window of W seconds (both ends counted) holds
        # W // gap + 1 of them. It must stay under the limit, and one second
        # less of gap must not.
        for limit in range(2, 12):
            for window in (60, 300, 301, 86400):
                with self.subTest(limit=limit, window=window):
                    gap = selftest.gap_that_keeps_under(limit, window)
                    self.assertLess(window // gap + 1, limit)
                    if gap > 1:
                        self.assertGreaterEqual(window // (gap - 1) + 1, limit)


class SelfTestOutputTests(unittest.TestCase):
    maxDiff = None

    def test_the_text_explains_only_what_got_through(self):
        result = selftest.run_self_test(detection.Thresholds())
        text = selftest.text_report(result)
        self.assertIn("\n13 caught, 5 almost, 5 missed\n", text)
        for scenario in result["scenarios"]:
            with self.subTest(scenario=scenario["name"]):
                explained = f"  - {scenario['name']} ({scenario['verdict']}): {scenario['trick']}"
                if scenario["verdict"] == "CAUGHT":
                    self.assertNotIn(explained, text)
                else:
                    self.assertIn(explained, text)
        self.assertIn("the framed address 10.0.0.5 stayed clean", text)

    def test_the_command_line_runs_it_without_a_log(self):
        rc, stdout, stderr = helpers.run_cli(["--self-test"])
        self.assertEqual((rc, stderr), (0, ""))
        self.assertIn("=== EVASION SELF-TEST ===", stdout)
        self.assertIn("\n13 caught, 5 almost, 5 missed\n", stdout)

    def test_the_command_line_gives_json_with_the_thresholds_in_use(self):
        rc, stdout, stderr = helpers.run_cli(["--self-test", "--json", "--bf-threshold", "7"])
        self.assertEqual((rc, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertEqual(report["thresholds"]["bf_threshold"], 7)
        self.assertEqual(set(report), {"thresholds", "summary", "scenarios"})
        self.assertEqual(len(report["scenarios"]), len(selftest.SCENARIOS))
        # Every field of Thresholds is in the document.
        self.assertEqual(set(report["thresholds"]), {field.name for field in fields(detection.Thresholds)})

    def test_a_window_too_long_for_the_calendar_is_one_line_and_not_a_traceback(self):
        # The scenarios need real dates. Python refuses in two ways: a date
        # beyond the year 9999 (the first number), and a number of seconds too
        # large for its own arithmetic (the second). Both are OverflowError.
        for flag in ("--time-window-minutes", "--slow-window-hours"):
            for number in ("9999999999", "99999999999999999999"):
                with self.subTest(flag=flag, number=number):
                    rc, stdout, stderr = helpers.run_cli(["--self-test", flag, number])
                    self.assertEqual((rc, stderr), (1, ""))
                    self.assertEqual(
                        stdout,
                        "[!] The self-test cannot build its scenarios with a window this long: "
                        "use a smaller --time-window-minutes or --slow-window-hours\n",
                    )

    def test_with_json_the_line_about_a_window_too_long_goes_to_stderr(self):
        rc, stdout, stderr = helpers.run_cli(["--self-test", "--json", "--time-window-minutes", "9999999999"])
        self.assertEqual((rc, stdout), (1, ""))
        self.assertIn("The self-test cannot build its scenarios", stderr)
        self.assertNotIn("Traceback", stderr)


if __name__ == "__main__":
    unittest.main()
