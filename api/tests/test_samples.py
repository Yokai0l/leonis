"""
Tests for GET /api/samples/{name} (the built-in demo logs) and GET /api/self-test.
"""

import json
import os
import subprocess
import sys
import unittest
from dataclasses import asdict
from unittest import mock

from api.tests import helpers

from api.app import SAMPLES

engine = helpers.engine


def command_line_json(arguments: list) -> dict:
    """Run the real command line from the leonis/ folder and return the JSON document it prints."""
    environment = dict(os.environ)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = subprocess.run(
        [sys.executable, "-B", "src/main.py"] + arguments,
        cwd=str(helpers.PROJECT_DIR), env=environment, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
    )
    if completed.returncode != 0:
        raise AssertionError(f"the command line failed: {completed.stderr.decode('utf-8')}")
    return json.loads(completed.stdout.decode("utf-8"))


class TheFourSamples(unittest.TestCase):
    """Each demo log is analysed with its IOC list, its year and the sweep, as the engine does it directly."""

    @classmethod
    def setUpClass(cls):
        """Build one application and one client for all the tests of this class."""
        cls.client = helpers.make_client()

    def test_every_sample_equals_the_engines_own_report_with_the_sweep(self):
        for name, sample in SAMPLES.items():
            with self.subTest(sample=name):
                response = self.client.get(f"/api/samples/{name}")
                self.assertEqual(response.status_code, 200, response.text)
                expected = helpers.direct_report(sample["log"], sample["ioc"], year=sample["year"], sweep=True)
                self.assertEqual(response.json(), expected)

    def test_every_sample_has_findings_and_a_sweep(self):
        for name in SAMPLES:
            with self.subTest(sample=name):
                report = self.client.get(f"/api/samples/{name}").json()
                self.assertGreater(report["summary"]["total_flagged_ips"], 0)
                self.assertGreater(len(report["sweep"]), 0)
                self.assertEqual(report["thresholds"], asdict(engine.detection.Thresholds()))

    def test_the_names_that_answer_are_the_ones_the_rules_endpoint_lists(self):
        listed = [sample["name"] for sample in self.client.get("/api/rules").json()["samples"]]
        self.assertEqual(listed, ["auth", "windows", "modern", "web"])
        for name in listed:
            with self.subTest(sample=name):
                self.assertEqual(self.client.get(f"/api/samples/{name}").status_code, 200)

    def test_the_web_sample_is_what_the_command_line_saved(self):
        # tests/golden/web_demo_json.stdout: -l sample_logs/web_access.log -i iocs/demo_iocs.txt --json --sweep
        golden = (helpers.CORE_TESTS_DIR / "golden" / "web_demo_json.stdout").read_text(encoding="utf-8")
        self.assertEqual(self.client.get("/api/samples/web").json(), json.loads(golden))

    def test_the_auth_sample_is_what_the_command_line_prints_now(self):
        # Its syslog lines carry no year: the table gives it 2026, as the README's examples do.
        printed = command_line_json([
            "-l", "sample_logs/auth.log", "-i", "iocs/bad_ips.txt", "--json", "--sweep", "--year", "2026",
        ])
        answer = self.client.get("/api/samples/auth").json()
        self.assertEqual(answer, printed)
        first_finding = next(iter(answer["results"].values()))["findings"][0]
        self.assertTrue(first_finding["first_seen"].startswith("2026-"))

    def test_the_modern_and_windows_samples_are_what_the_command_line_prints_now(self):
        commands = {
            "modern": ["-l", "sample_logs/modern_auth.log", "-i", "iocs/demo_iocs.txt", "--json", "--sweep"],
            "windows": ["-l", "sample_logs/windows_auth.jsonl", "-i", "iocs/bad_ips.txt", "--json", "--sweep"],
        }
        for name, arguments in commands.items():
            with self.subTest(sample=name):
                self.assertEqual(self.client.get(f"/api/samples/{name}").json(), command_line_json(arguments))

    def test_a_sample_takes_no_settings(self):
        # Whatever is put behind the path, the answer is the same.
        plain = self.client.get("/api/samples/web").json()
        with_query = self.client.get("/api/samples/web?bf_threshold=1&sweep=false&year=1999").json()
        self.assertEqual(with_query, plain)


class NamesThatAreNoSample(unittest.TestCase):
    """Anything but the four names is 404, and no part of a name reaches the file system."""

    # As they are written into the URL. %2F is an encoded "/", %00 an encoded zero byte.
    UNKNOWN_NAMES = [
        "nothing",
        "AUTH",
        "auth.log",
        "auth%20",
        "sample_logs",
        "web_access.log",
        "..",
        "..%2F..%2Fetc%2Fpasswd",
        "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        "..%5C..%5Cwindows",
        "auth%00",
        "auth%0a",
        "__class__",
        "0",
        "x" * 3000,
        "../../etc/passwd",
        "auth/extra",
        "auth/..%2Fweb",
    ]

    @classmethod
    def setUpClass(cls):
        """Build one application and one client for all the tests of this class."""
        cls.client = helpers.make_client()

    def test_every_unknown_name_is_404_in_the_error_shape(self):
        for name in self.UNKNOWN_NAMES:
            with self.subTest(name=name[:40]):
                response = self.client.get(f"/api/samples/{name}", follow_redirects=False)
                self.assertEqual(response.status_code, 404, response.text)
                self.assertEqual(list(response.json()), ["error"])

    def test_a_single_unknown_name_gets_the_line_about_demo_logs(self):
        for name in ("nothing", "AUTH", "auth.log", "auth%20", "auth%00", "__class__"):
            with self.subTest(name=name):
                response = self.client.get(f"/api/samples/{name}")
                self.assertEqual(response.json(), {"error": "There is no demo log of this name."})

    def test_the_answer_does_not_repeat_the_name(self):
        response = self.client.get("/api/samples/a-name-nobody-knows")
        self.assertNotIn("a-name-nobody-knows", response.text)

    def test_the_engine_is_not_called_for_an_unknown_name(self):
        with mock.patch.object(engine.detection, "analyze") as analyze, \
                mock.patch.object(engine.detection, "load_iocs") as load_iocs:
            for name in self.UNKNOWN_NAMES:
                self.client.get(f"/api/samples/{name}", follow_redirects=False)
        analyze.assert_not_called()
        load_iocs.assert_not_called()

    def test_the_engine_only_ever_gets_the_files_of_the_table(self):
        # Every path the engine is given comes from SAMPLES, whatever the request says.
        table_logs = {sample["log"] for sample in SAMPLES.values()}
        table_iocs = {sample["ioc"] for sample in SAMPLES.values()}
        real_analyze = engine.detection.analyze
        real_load_iocs = engine.detection.load_iocs
        with mock.patch.object(engine.detection, "analyze", side_effect=real_analyze) as analyze, \
                mock.patch.object(engine.detection, "load_iocs", side_effect=real_load_iocs) as load_iocs:
            for name in list(SAMPLES) + self.UNKNOWN_NAMES:
                self.client.get(f"/api/samples/{name}", follow_redirects=False)
        self.assertEqual(analyze.call_count, len(SAMPLES))
        for call in analyze.call_args_list:
            self.assertIn(call.args[0], table_logs)
        for call in load_iocs.call_args_list:
            self.assertIn(call.args[0], table_iocs)

    def test_a_sample_cannot_be_posted_to(self):
        response = self.client.post("/api/samples/web")
        self.assertEqual(response.status_code, 405)
        self.assertEqual(list(response.json()), ["error"])

    def test_a_sample_file_that_is_missing_is_the_servers_fault_not_the_clients(self):
        # The engine's message for a missing file names its path on this
        # machine. That is not an answer 400 with the path in it: it is 500.
        client = helpers.make_client_that_sees_500()
        missing = dict(SAMPLES["web"])
        missing["log"] = helpers.PROJECT_DIR / "sample_logs" / "no_such_file.log"
        with mock.patch.dict(SAMPLES, {"web": missing}):
            response = client.get("/api/samples/web")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {"error": "The analysis failed unexpectedly."})
        self.assertNotIn("sample_logs", response.text)


class SelfTest(unittest.TestCase):
    """GET /api/self-test answers exactly what `python3 src/main.py --self-test --json` prints."""

    @classmethod
    def setUpClass(cls):
        """Build one application and ask for the self-test once, for all the tests of this class."""
        cls.client = helpers.make_client()
        cls.response = cls.client.get("/api/self-test")

    def test_it_equals_what_the_command_line_prints(self):
        self.assertEqual(self.response.status_code, 200)
        self.assertEqual(self.response.json(), command_line_json(["--self-test", "--json"]))

    def test_it_equals_the_engines_own_result(self):
        direct = engine.selftest.run_self_test(engine.detection.Thresholds())
        self.assertEqual(self.response.json(), json.loads(json.dumps(direct)))

    def test_it_runs_at_the_default_thresholds_whatever_the_request_says(self):
        answer = self.client.get("/api/self-test?bf_threshold=9&distributed_threshold=2").json()
        self.assertEqual(answer["thresholds"], asdict(engine.detection.Thresholds()))
        self.assertEqual(answer, self.response.json())

    def test_it_has_the_three_parts_and_one_result_per_scenario(self):
        answer = self.response.json()
        self.assertEqual(list(answer), ["thresholds", "summary", "scenarios"])
        self.assertEqual(len(answer["scenarios"]), len(engine.selftest.SCENARIOS))
        self.assertEqual(sum(answer["summary"].values()), len(answer["scenarios"]))


if __name__ == "__main__":
    unittest.main()
