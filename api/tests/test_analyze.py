"""
Tests for POST /api/analyze: the contract.

The contract is one sentence: for the same input, the API answers exactly
the document `python3 src/main.py --json` prints. It is checked three ways:
against the engine called directly (for every sample, with every kind of
setting), against the output of the command line that the core tests keep
in tests/golden/, and against the command line run now.
"""

import json
import os
import subprocess
import sys
import unittest
from dataclasses import fields

from api.tests import helpers

from api.app import SAMPLES

engine = helpers.engine

# Every threshold with a value that is not its default, as a form sends it: text.
CHANGED_THRESHOLDS = {
    "bf_threshold": "3",
    "spray_threshold": "2",
    "success_after_fail_threshold": "2",
    "time_window_minutes": "10",
    "multi_host_threshold": "2",
    "distributed_threshold": "3",
    "slow_threshold": "10",
    "slow_window_hours": "12",
    "near_miss_margin": "2",
    "web_login_threshold": "4",
    "web_scan_threshold": "10",
}


def as_numbers(texts: dict) -> dict:
    """Return the thresholds of a form ({name: text}) as the engine takes them ({name: number})."""
    return {name: int(text) for name, text in texts.items()}


class TheContract(unittest.TestCase):
    """For every sample log, the answer equals what the engine gives directly, value for value."""

    @classmethod
    def setUpClass(cls):
        """Build one application and one client for all the tests of this class."""
        cls.client = helpers.make_client()

    def check_sample(self, name: str, with_ioc: bool, thresholds: dict, sweep: bool) -> dict:
        """Upload one sample with these settings and compare the answer with the engine's own report."""
        sample = SAMPLES[name]
        fields_sent = dict(thresholds)
        if sample["year"] is not None:
            fields_sent["year"] = str(sample["year"])
        if sweep:
            fields_sent["sweep"] = "true"
        ioc_bytes = sample["ioc"].read_bytes() if with_ioc else None

        response = helpers.post_log(self.client, sample["log"].read_bytes(), ioc_bytes, fields_sent)
        self.assertEqual(response.status_code, 200, response.text)
        expected = helpers.direct_report(
            sample["log"],
            ioc_path=sample["ioc"] if with_ioc else None,
            numbers=as_numbers(thresholds),
            year=sample["year"],
            sweep=sweep,
        )
        self.assertEqual(response.json(), expected)
        return response.json()

    def test_every_sample_alone(self):
        for name in SAMPLES:
            with self.subTest(sample=name):
                self.check_sample(name, with_ioc=False, thresholds={}, sweep=False)

    def test_every_sample_with_the_sweep(self):
        for name in SAMPLES:
            with self.subTest(sample=name):
                report = self.check_sample(name, with_ioc=False, thresholds={}, sweep=True)
                self.assertIn("sweep", report)

    def test_every_sample_with_its_ioc_list(self):
        for name in SAMPLES:
            with self.subTest(sample=name):
                self.check_sample(name, with_ioc=True, thresholds={}, sweep=False)

    def test_every_sample_with_changed_thresholds(self):
        for name in SAMPLES:
            with self.subTest(sample=name):
                report = self.check_sample(name, with_ioc=False, thresholds=CHANGED_THRESHOLDS, sweep=False)
                self.assertEqual(report["thresholds"], as_numbers(CHANGED_THRESHOLDS))

    def test_every_sample_with_everything_at_once(self):
        for name in SAMPLES:
            with self.subTest(sample=name):
                self.check_sample(name, with_ioc=True, thresholds=CHANGED_THRESHOLDS, sweep=True)

    def test_the_changed_thresholds_of_these_tests_cover_every_threshold(self):
        # A threshold added to the engine must be added to CHANGED_THRESHOLDS,
        # or the tests above would no longer show that every field arrives.
        names = [field.name for field in fields(engine.detection.Thresholds)]
        self.assertEqual(list(CHANGED_THRESHOLDS), names)
        defaults = engine.detection.Thresholds()
        for name, text in CHANGED_THRESHOLDS.items():
            with self.subTest(threshold=name):
                self.assertNotEqual(int(text), getattr(defaults, name))

    def test_the_samples_really_have_findings(self):
        # Two empty reports would be equal too. Every sample flags something.
        for name in SAMPLES:
            with self.subTest(sample=name):
                report = self.check_sample(name, with_ioc=True, thresholds={}, sweep=False)
                self.assertGreater(report["summary"]["total_flagged_ips"], 0)


class TheCommandLinesOwnOutput(unittest.TestCase):
    """The answer equals what the command line printed (the golden files) and what it prints now."""

    @classmethod
    def setUpClass(cls):
        """Build one application and one client for all the tests of this class."""
        cls.client = helpers.make_client()

    def golden(self, case: str) -> dict:
        """Return the JSON the command line printed for one golden case of the core tests."""
        text = (helpers.CORE_TESTS_DIR / "golden" / f"{case}.stdout").read_text(encoding="utf-8")
        return json.loads(text)

    def test_auth_sample_as_the_command_line_saved_it(self):
        # tests/update_golden.py: -l sample_logs/auth.log -i iocs/bad_ips.txt --json --year 2026
        sample = SAMPLES["auth"]
        response = helpers.post_log(self.client, sample["log"].read_bytes(), sample["ioc"].read_bytes(), {"year": "2026"})
        self.assertEqual(response.json(), self.golden("auth_ioc_json"))

    def test_windows_sample_as_the_command_line_saved_it(self):
        # -l sample_logs/windows_auth.jsonl -i iocs/bad_ips.txt --json --year 2026
        sample = SAMPLES["windows"]
        response = helpers.post_log(self.client, sample["log"].read_bytes(), sample["ioc"].read_bytes(), {"year": "2026"})
        self.assertEqual(response.json(), self.golden("windows_ioc_json"))

    def test_web_sample_as_the_command_line_saved_it(self):
        # -l sample_logs/web_access.log -i iocs/demo_iocs.txt --json --sweep --year 2026
        sample = SAMPLES["web"]
        response = helpers.post_log(
            self.client, sample["log"].read_bytes(), sample["ioc"].read_bytes(), {"year": "2026", "sweep": "true"},
        )
        self.assertEqual(response.json(), self.golden("web_demo_json"))

    def test_modern_sample_as_the_command_line_prints_it_now(self):
        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        completed = subprocess.run(
            [
                sys.executable, "-B", "src/main.py",
                "-l", "sample_logs/modern_auth.log", "-i", "iocs/demo_iocs.txt",
                "--json", "--sweep", "--bf-threshold", "4", "--near-miss-margin", "2",
                "--web-login-path", "/portal/login",
            ],
            cwd=str(helpers.PROJECT_DIR), env=environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr.decode("utf-8"))

        sample = SAMPLES["modern"]
        response = helpers.post_log(
            self.client, sample["log"].read_bytes(), sample["ioc"].read_bytes(),
            {"sweep": "true", "bf_threshold": "4", "near_miss_margin": "2", "web_login_path": "/portal/login"},
        )
        self.assertEqual(response.json(), json.loads(completed.stdout.decode("utf-8")))


class TheSettingsReachTheEngine(unittest.TestCase):
    """Each kind of field changes the report the way its flag does on the command line."""

    @classmethod
    def setUpClass(cls):
        """Build one application and one client for all the tests of this class."""
        cls.client = helpers.make_client()

    def test_the_sweep_is_left_out_unless_asked_for(self):
        log = helpers.SSH_BRUTE_FORCE_LOG
        self.assertNotIn("sweep", helpers.post_log(self.client, log).json())
        self.assertNotIn("sweep", helpers.post_log(self.client, log, fields={"sweep": "false"}).json())
        self.assertIn("sweep", helpers.post_log(self.client, log, fields={"sweep": "true"}).json())

    def test_a_threshold_changes_what_is_flagged(self):
        log = helpers.SSH_BRUTE_FORCE_LOG
        flagged = helpers.post_log(self.client, log).json()
        self.assertEqual(flagged["summary"]["total_flagged_ips"], 1)
        quiet = helpers.post_log(self.client, log, fields={"bf_threshold": "7"}).json()
        self.assertEqual(quiet["summary"]["total_flagged_ips"], 0)
        self.assertEqual(quiet["thresholds"]["bf_threshold"], 7)

    def test_the_smallest_allowed_values_are_accepted(self):
        # 2 for distributed_threshold, 0 for near_miss_margin, 1 for the others.
        smallest = {"bf_threshold": "1", "distributed_threshold": "2", "near_miss_margin": "0"}
        report = helpers.post_log(self.client, helpers.SSH_BRUTE_FORCE_LOG, fields=smallest).json()
        self.assertEqual(report["thresholds"]["bf_threshold"], 1)
        self.assertEqual(report["thresholds"]["distributed_threshold"], 2)
        self.assertEqual(report["thresholds"]["near_miss_margin"], 0)

    def test_an_ioc_list_adds_its_finding_and_names_its_rejected_lines(self):
        ioc = b"203.0.113.5\nnot an address\n"
        report = helpers.post_log(self.client, helpers.SSH_BRUTE_FORCE_LOG, ioc).json()
        types = [finding["type"] for finding in report["results"]["203.0.113.5"]["findings"]]
        self.assertIn("IOC Match", types)
        self.assertEqual(report["input"]["ioc_rejected"], ["not an address"])

    def test_the_year_is_used_for_syslog_times(self):
        # Feb 29 exists in 2024 and not in 2025: with 2025 the lines have no
        # readable time, and a rule that counts inside a time window sees nothing.
        lines = [
            f"Feb 29 10:00:{second:02d} server sshd[1234]: Failed password for admin from 203.0.113.5 port 50000 ssh2"
            for second in (0, 10, 20, 30, 40)
        ]
        log = ("\n".join(lines) + "\n").encode("utf-8")
        log_path = helpers.write_temp_file(self, log)

        leap_year = helpers.post_log(self.client, log, fields={"year": "2024"}).json()
        self.assertEqual(leap_year, helpers.direct_report(log_path, year=2024))
        finding = leap_year["results"]["203.0.113.5"]["findings"][0]
        self.assertEqual(finding["first_seen"], "2024-02-29T10:00:00")

        other_year = helpers.post_log(self.client, log, fields={"year": "2025"}).json()
        self.assertEqual(other_year, helpers.direct_report(log_path, year=2025))
        self.assertEqual(other_year["results"], {})

    def web_posts(self, path: str) -> bytes:
        """Build five posts to one page, each answered 200, as an access log."""
        lines = [
            f'203.0.113.9 - - [10/Jul/2026:08:00:{second:02d} +0000] "POST {path} HTTP/1.1" 200 4512 "-" "Mozilla/5.0"'
            for second in (0, 10, 20, 30, 40)
        ]
        return ("\n".join(lines) + "\n").encode("utf-8")

    def test_a_web_login_path_makes_a_page_a_login_page(self):
        log = self.web_posts("/portal/sign-on")
        log_path = helpers.write_temp_file(self, log)

        without = helpers.post_log(self.client, log).json()
        self.assertEqual(without["results"], {})

        with_path = helpers.post_log(self.client, log, fields={"web_login_path": "/Portal/Sign-On/"}).json()
        self.assertEqual(with_path, helpers.direct_report(log_path, web_login_paths=("/portal/sign-on",)))
        finding = with_path["results"]["203.0.113.9"]["findings"][0]
        self.assertEqual(finding["type"], "Web Login Brute Force")

    def test_several_web_login_paths_can_be_sent(self):
        log = self.web_posts("/portal/sign-on") + self.web_posts("/staff/enter").replace(b"203.0.113.9", b"203.0.113.10")
        log_path = helpers.write_temp_file(self, log)
        paths = ["/portal/sign-on", "/staff/enter"]
        report = helpers.post_log(self.client, log, fields={"web_login_path": paths}).json()
        self.assertEqual(report, helpers.direct_report(log_path, web_login_paths=tuple(paths)))
        self.assertEqual(sorted(report["results"]), ["203.0.113.10", "203.0.113.9"])

    def test_a_field_sent_twice_counts_with_its_last_value(self):
        # As with a flag that is repeated on the command line.
        report = helpers.post_log(self.client, helpers.SSH_BRUTE_FORCE_LOG, fields={"bf_threshold": ["9", "2"]}).json()
        self.assertEqual(report["thresholds"]["bf_threshold"], 2)


class NamesThatUtf8CannotCarry(unittest.TestCase):
    """A log can hold a character that no UTF-8 text can carry. The answer still goes out, as the command line's does."""

    def test_half_a_surrogate_pair_in_a_user_name(self):
        # Written as the escape \\ud800 in a Windows JSON line, this is valid JSON
        # and gives a name that cannot be encoded as UTF-8. The command line
        # prints it as an escape again; so does the API.
        lines = []
        for second in (0, 10, 20, 30, 40):
            lines.append(
                '{"EventID": 4625, "IpAddress": "203.0.113.9", "TargetUserName": "adm\\ud800in", '
                f'"TimeCreated": "2026-07-10T08:00:{second:02d}", "Computer": "dc01"}}'
            )
        log = ("\n".join(lines) + "\n").encode("ascii")
        log_path = helpers.write_temp_file(self, log)

        response = helpers.post_log(helpers.make_client(), log)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), helpers.direct_report(log_path))
        finding = response.json()["results"]["203.0.113.9"]["findings"][0]
        self.assertEqual(finding["users"], ["adm\ud800in"])
        # The answer itself is plain ASCII, with the character as an escape.
        self.assertIn(b"adm\\ud800in", response.content)
        response.content.decode("ascii")


if __name__ == "__main__":
    unittest.main()
