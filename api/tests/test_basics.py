"""
Tests for the skeleton of the API: reaching the engine, GET /api/health and GET /api/rules,
and the promise that the engine and its tests need nothing the API needs.
"""

import os
import re
import subprocess
import sys
import unittest
from dataclasses import asdict
from pathlib import Path

from api.tests import helpers

from api import uploads
from api.app import SAMPLES

engine = helpers.engine


class ReachingTheEngine(unittest.TestCase):
    """The API runs the engine's own code, from src/, and holds no copy of it."""

    def test_every_engine_module_comes_from_the_src_folder(self):
        modules = [engine.detection, engine.parsing, engine.reporting, engine.selftest, engine.webrules, engine.cli]
        for module in modules:
            with self.subTest(module=module.__name__):
                self.assertEqual(Path(module.__file__).resolve().parent, helpers.SRC_DIR)

    def test_the_command_line_is_the_module_called_cli(self):
        self.assertEqual(Path(engine.cli.__file__).name, "main.py")

    def test_no_file_of_the_api_has_the_name_of_an_engine_file(self):
        # A file of the same name in api/ would be a copy waiting to drift apart.
        engine_names = {path.name for path in helpers.SRC_DIR.glob("*.py")}
        api_names = {path.name for path in (helpers.PROJECT_DIR / "api").glob("*.py")}
        self.assertEqual(engine_names & api_names, set())


class Health(unittest.TestCase):
    """GET /api/health."""

    def test_health_says_ok_and_names_the_version(self):
        response = helpers.make_client().get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok", "version": "1.0"})

    def test_the_answer_is_declared_as_json(self):
        response = helpers.make_client().get("/api/health")
        self.assertEqual(response.headers["content-type"], "application/json")


class Rules(unittest.TestCase):
    """GET /api/rules."""

    def setUp(self):
        """Ask for the rules once and keep the answer for the test."""
        response = helpers.make_client().get("/api/rules")
        self.assertEqual(response.status_code, 200)
        self.answer = response.json()

    def test_the_answer_has_exactly_these_four_parts(self):
        self.assertEqual(list(self.answer), ["rules", "thresholds", "limits", "samples"])

    def test_the_rule_names_are_the_engines_rule_order(self):
        names = [rule["name"] for rule in self.answer["rules"]]
        self.assertEqual(names, engine.detection.RULE_ORDER)

    def test_every_rule_carries_the_engines_attack_label(self):
        for rule in self.answer["rules"]:
            with self.subTest(rule=rule["name"]):
                self.assertEqual(list(rule), ["name", "mitre"])
                self.assertEqual(rule["mitre"], engine.detection.MITRE_ATTACK[rule["name"]])

    def test_a_rule_without_a_technique_has_null_and_one_with_has_id_and_name(self):
        by_name = {rule["name"]: rule["mitre"] for rule in self.answer["rules"]}
        self.assertIsNone(by_name["IOC Match"])
        self.assertEqual(by_name["Brute Force"], {"id": "T1110.001", "name": "Brute Force: Password Guessing"})

    def test_the_thresholds_are_the_defaults_of_the_engine(self):
        self.assertEqual(self.answer["thresholds"], asdict(engine.detection.Thresholds()))

    def test_the_limits_are_20_mib_for_the_log_and_1_mib_for_the_ioc_list(self):
        self.assertEqual(uploads.MAX_LOG_BYTES, 20 * 1024 * 1024)
        self.assertEqual(uploads.MAX_IOC_BYTES, 1024 * 1024)
        self.assertEqual(self.answer["limits"], {"max_log_bytes": 20971520, "max_ioc_bytes": 1048576})

    def test_the_limits_are_those_the_application_was_created_with(self):
        response = helpers.make_client(max_log_bytes=300, max_ioc_bytes=40).get("/api/rules")
        self.assertEqual(response.json()["limits"], {"max_log_bytes": 300, "max_ioc_bytes": 40})

    def test_the_four_samples_are_listed_by_name_with_a_title(self):
        self.assertEqual([sample["name"] for sample in self.answer["samples"]], ["auth", "windows", "modern", "web"])
        for sample in self.answer["samples"]:
            with self.subTest(sample=sample["name"]):
                self.assertEqual(list(sample), ["name", "title"])
                self.assertEqual(sample["title"], SAMPLES[sample["name"]]["title"])
                self.assertNotEqual(sample["title"].strip(), "")

    def test_the_answer_names_no_file_of_this_machine(self):
        # The samples table holds paths; only names and titles may leave the server.
        self.assertNotIn(str(helpers.PROJECT_DIR), helpers.make_client().get("/api/rules").text)

    def test_every_sample_file_exists(self):
        for name, sample in SAMPLES.items():
            with self.subTest(sample=name):
                self.assertTrue(sample["log"].is_file())
                self.assertTrue(sample["ioc"].is_file())


# A line that imports the API or one of the packages only the API may use.
API_IMPORT_RE = re.compile(r"^\s*(?:import|from)\s+(?:api|fastapi|starlette|uvicorn|httpx|multipart|python_multipart)\b")


class TheEngineNeedsNothingOfTheApi(unittest.TestCase):
    """src/ and tests/ stay free of the API and of everything it installs."""

    def test_no_engine_file_and_no_core_test_imports_the_api_or_its_packages(self):
        files = sorted(helpers.SRC_DIR.glob("*.py")) + sorted(helpers.CORE_TESTS_DIR.glob("*.py"))
        self.assertGreater(len(files), 10)
        found = []
        for path in files:
            for line in path.read_text(encoding="utf-8").splitlines():
                if API_IMPORT_RE.match(line):
                    found.append(f"{path.name}: {line.strip()}")
        self.assertEqual(found, [])

    def test_the_pattern_of_that_check_knows_an_import_of_the_api_when_it_sees_one(self):
        for line in ["import api", "from api import engine", "    import fastapi", "from starlette.requests import Request"]:
            with self.subTest(line=line):
                self.assertIsNotNone(API_IMPORT_RE.match(line))
        for line in ["import apiary", "import argparse", "# import api", "from pathlib import Path"]:
            with self.subTest(line=line):
                self.assertIsNone(API_IMPORT_RE.match(line))

    def run_without_installed_packages(self, arguments: list) -> subprocess.CompletedProcess:
        """
        Run this Python with -S, from the leonis/ folder.

        -S leaves out everything that was installed (the site-packages folder
        of the virtual environment), so only the standard library is there:
        the same as a machine on which nothing was ever installed.
        """
        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-S", "-B"] + arguments,
            cwd=str(helpers.PROJECT_DIR),
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=600,
        )

    def test_the_core_suite_passes_with_nothing_installed(self):
        # First the premise: run this way, the API's packages really cannot be imported.
        premise = self.run_without_installed_packages(["-c", "import fastapi"])
        self.assertNotEqual(premise.returncode, 0)
        self.assertIn("No module named 'fastapi'", premise.stderr.decode("utf-8"))

        completed = self.run_without_installed_packages(["-m", "unittest", "discover", "-s", "tests"])
        output = completed.stderr.decode("utf-8")
        self.assertEqual(completed.returncode, 0, output[-2000:])
        self.assertRegex(output, r"Ran [0-9]+ tests")
        self.assertIn("\nOK", output)


if __name__ == "__main__":
    unittest.main()
