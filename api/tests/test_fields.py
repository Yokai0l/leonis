"""
Tests for the text fields of POST /api/analyze: every value the command line would
refuse is refused here with 422, with the name of the field and the command line's own reason.
"""

import os
import subprocess
import sys
import unittest
from dataclasses import fields

from api.tests import helpers

from api import forms

engine = helpers.engine

LOG = helpers.SSH_BRUTE_FORCE_LOG

# Texts that are not a whole number as the command line reads one. int() would take some of them.
NOT_WHOLE_NUMBERS = ["abc", "", " ", "1.5", "5.0", " 5", "5 ", "+5", "1_0", "0x10", "1e3", "five"]


def command_line_refusal(arguments: list) -> str:
    """
    Run the real command line with arguments it refuses and return the reason it prints.

    argparse ends with exit code 2 and a last line such as
    "main.py: error: argument --bf-threshold: '0' is not a whole number of 1 or more".
    The reason is what follows the name of the flag.
    """
    environment = dict(os.environ)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHON_COLORS"] = "0"
    completed = subprocess.run(
        [sys.executable, "-B", "src/main.py", "--self-test"] + arguments,
        cwd=str(helpers.PROJECT_DIR), env=environment, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60,
    )
    if completed.returncode != 2:
        raise AssertionError(f"the command line was expected to refuse {arguments}, exit code {completed.returncode}")
    last_line = completed.stderr.decode("utf-8").strip().splitlines()[-1]
    return last_line.split(f"argument {arguments[0]}: ", 1)[1]


class FieldTests(unittest.TestCase):
    """What the test classes of this file share: one client, and the check of a refusal."""

    @classmethod
    def setUpClass(cls):
        """Build one application and one client for all the tests of this class."""
        cls.client = helpers.make_client()

    def assert_refused(self, response, field: str, reason: str) -> None:
        """Check that the answer is 422 in the error shape, naming this field with this reason."""
        self.assertEqual(response.status_code, 422, response.text)
        self.assertEqual(response.json(), {"error": f"{field}: {reason}", "field": field})


class Thresholds(FieldTests):
    """The threshold fields."""

    def test_every_threshold_refuses_what_is_not_a_whole_number(self):
        for field in fields(engine.detection.Thresholds):
            smallest = engine.detection.SMALLEST_ALLOWED.get(field.name, 1)
            for text in NOT_WHOLE_NUMBERS:
                with self.subTest(field=field.name, text=text):
                    response = helpers.post_log(self.client, LOG, fields={field.name: text})
                    self.assert_refused(response, field.name, f"{text!r} is not a whole number of {smallest} or more")

    def test_every_threshold_refuses_a_number_under_its_smallest(self):
        for field in fields(engine.detection.Thresholds):
            smallest = engine.detection.SMALLEST_ALLOWED.get(field.name, 1)
            for number in (smallest - 1, -1, -100):
                with self.subTest(field=field.name, number=number):
                    response = helpers.post_log(self.client, LOG, fields={field.name: str(number)})
                    self.assert_refused(response, field.name, f"'{number}' is not a whole number of {smallest} or more")

    def test_every_threshold_accepts_its_smallest_and_a_large_number(self):
        for field in fields(engine.detection.Thresholds):
            smallest = engine.detection.SMALLEST_ALLOWED.get(field.name, 1)
            for number in (smallest, 100000):
                with self.subTest(field=field.name, number=number):
                    response = helpers.post_log(self.client, LOG, fields={field.name: str(number)})
                    self.assertEqual(response.status_code, 200, response.text)
                    self.assertEqual(response.json()["thresholds"][field.name], number)

    def test_the_two_thresholds_with_another_smallest_value(self):
        self.assert_refused(
            helpers.post_log(self.client, LOG, fields={"distributed_threshold": "1"}),
            "distributed_threshold", "'1' is not a whole number of 2 or more",
        )
        self.assert_refused(
            helpers.post_log(self.client, LOG, fields={"near_miss_margin": "-1"}),
            "near_miss_margin", "'-1' is not a whole number of 0 or more",
        )
        self.assertEqual(helpers.post_log(self.client, LOG, fields={"near_miss_margin": "0"}).status_code, 200)

    def test_digits_of_another_script_are_refused(self):
        # Python's int() reads these three characters as 123. The command line does not.
        text = "\u0661\u0662\u0663"
        response = helpers.post_log(self.client, LOG, fields={"bf_threshold": text})
        self.assert_refused(response, "bf_threshold", f"{text!r} is not a whole number of 1 or more")

    def test_a_long_value_is_cut_in_the_message(self):
        response = helpers.post_log(self.client, LOG, fields={"bf_threshold": "9" * 39 + "x" * 5000})
        shown = "9" * 39 + "x" + "..."
        self.assert_refused(response, "bf_threshold", f"{shown!r} is not a whole number of 1 or more")

    def test_a_number_of_thousands_of_digits_is_refused_or_used_never_a_crash(self):
        # From Python 3.11 on int() refuses such a text; the command line's check knows that.
        response = helpers.post_log(self.client, LOG, fields={"bf_threshold": "9" * 6000})
        self.assertIn(response.status_code, (200, 422), response.text)

    def test_every_value_of_a_repeated_field_is_checked(self):
        response = helpers.post_log(self.client, LOG, fields={"bf_threshold": ["zero", "5"]})
        self.assert_refused(response, "bf_threshold", "'zero' is not a whole number of 1 or more")

    def test_the_first_field_at_fault_is_the_one_named(self):
        # Thresholds are checked in the engine's order, then year, sweep and the login paths.
        response = helpers.post_log(self.client, LOG, fields={"year": "0", "spray_threshold": "0", "sweep": "x"})
        self.assertEqual(response.json()["field"], "spray_threshold")


class Year(FieldTests):
    """The year field."""

    def test_what_is_not_a_year_is_refused(self):
        for text in ["0", "10000", "-2026", "abc", "", "2026.0", " 2026", "20_26"]:
            with self.subTest(text=text):
                response = helpers.post_log(self.client, LOG, fields={"year": text})
                self.assert_refused(response, "year", f"{text!r} is not a year from 1 to 9999")

    def test_the_first_and_the_last_year_are_accepted(self):
        for text in ["1", "2026", "9999"]:
            with self.subTest(text=text):
                self.assertEqual(helpers.post_log(self.client, LOG, fields={"year": text}).status_code, 200)


class Sweep(FieldTests):
    """The sweep field."""

    def test_only_true_and_false_are_accepted(self):
        for text in ["yes", "no", "True", "FALSE", "1", "0", "on", "", " true"]:
            with self.subTest(text=text):
                response = helpers.post_log(self.client, LOG, fields={"sweep": text})
                self.assert_refused(response, "sweep", f"{text!r} is not true or false")
        for text in ["true", "false"]:
            with self.subTest(text=text):
                self.assertEqual(helpers.post_log(self.client, LOG, fields={"sweep": text}).status_code, 200)


class WebLoginPath(FieldTests):
    """The web_login_path field."""

    def test_a_path_that_does_not_start_with_a_slash_is_refused(self):
        for text in ["login", "", "portal/login", "http://example.test/login"]:
            with self.subTest(text=text):
                response = helpers.post_log(self.client, LOG, fields={"web_login_path": text})
                self.assert_refused(response, "web_login_path", f"{text!r} is not a path that starts with /")

    def test_a_path_of_slashes_only_is_refused(self):
        for text in ["/", "//", "///"]:
            with self.subTest(text=text):
                response = helpers.post_log(self.client, LOG, fields={"web_login_path": text})
                self.assert_refused(
                    response, "web_login_path", f"{text!r} names no page; give the path of the login form",
                )

    def test_one_bad_path_among_good_ones_is_refused(self):
        response = helpers.post_log(self.client, LOG, fields={"web_login_path": ["/portal/login", "/", "/staff"]})
        self.assert_refused(response, "web_login_path", "'/' names no page; give the path of the login form")


class TheCommandLinesOwnReasons(FieldTests):
    """The reason in an answer is the one the real command line prints for the same value."""

    def test_the_reason_is_what_the_command_line_says(self):
        cases = [
            ("bf_threshold", "--bf-threshold", "0"),
            ("time_window_minutes", "--time-window-minutes", "1.5"),
            ("distributed_threshold", "--distributed-threshold", "1"),
            ("near_miss_margin", "--near-miss-margin", "-1"),
            ("web_scan_threshold", "--web-scan-threshold", "many"),
            ("year", "--year", "10000"),
            ("web_login_path", "--web-login-path", "login"),
            ("web_login_path", "--web-login-path", "//"),
        ]
        for field, flag, text in cases:
            with self.subTest(field=field, text=text):
                reason = command_line_refusal([flag, text])
                response = helpers.post_log(self.client, LOG, fields={field: text})
                self.assert_refused(response, field, reason)

    def test_every_threshold_has_a_flag_of_the_same_name_on_the_command_line(self):
        # The form names its fields after the engine's Thresholds; the flags
        # are the same names with dashes. If the two ever part, this fails.
        for field in fields(engine.detection.Thresholds):
            with self.subTest(field=field.name):
                flag = "--" + field.name.replace("_", "-")
                reason = command_line_refusal([flag, "x"])
                response = helpers.post_log(self.client, LOG, fields={field.name: "x"})
                self.assert_refused(response, field.name, reason)


class FieldsTheFormDoesNotHave(FieldTests):
    """A field under an unknown name is refused, as the command line refuses an unknown flag."""

    def test_a_misspelt_field_is_refused_by_name(self):
        response = helpers.post_log(self.client, LOG, fields={"bf_treshold": "3"})
        self.assert_refused(response, "bf_treshold", "the form has no field of this name")

    def test_a_flag_spelling_is_not_a_field_name(self):
        response = helpers.post_log(self.client, LOG, fields={"bf-threshold": "3"})
        self.assert_refused(response, "bf-threshold", "the form has no field of this name")

    def test_a_long_unknown_name_is_cut(self):
        response = helpers.post_log(self.client, LOG, fields={"x" * 300: "3"})
        self.assert_refused(response, "x" * 40 + "...", "the form has no field of this name")

    def test_control_characters_in_an_unknown_name_are_replaced(self):
        # The name is text the client chose. A line break in it would make
        # the error two lines, and "\x1b[31m" would turn a terminal red.
        response = self.client.post("/api/analyze", data={"first line\r\nsecond\x1b[31m\x00\x7f": "3"})
        self.assert_refused(response, "first line??second?[31m??", "the form has no field of this name")

    def test_an_upload_form_sent_as_another_kind_of_form_is_refused_in_one_line(self):
        # Read as the other kind of form (the one without files), the whole
        # upload is one long field name with line breaks in it.
        upload = helpers.raw_form([("log", b"a.log", LOG)])
        response = self.client.post(
            "/api/analyze", content=upload, headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(response.status_code, 422, response.text)
        self.assertEqual(response.json()["error"].splitlines(), [response.json()["error"]])
        self.assertTrue(response.json()["error"].endswith(": the form has no field of this name"))

    def test_an_unknown_file_field_is_refused_too(self):
        response = self.client.post("/api/analyze", files={"log": ("a.log", LOG), "logfile": ("b.log", LOG)})
        self.assert_refused(response, "logfile", "the form has no field of this name")

    def test_the_known_names_are_the_thresholds_and_five_more(self):
        names = [field.name for field in fields(engine.detection.Thresholds)]
        self.assertEqual(forms.threshold_field_names(), names)
        self.assertEqual(forms.known_field_names(), set(names) | {"log", "ioc", "year", "sweep", "web_login_path"})


class FilesAndTextInTheWrongPlace(FieldTests):
    """A file where text belongs, text where a file belongs, and no log at all."""

    def test_a_file_sent_as_a_text_field_is_refused(self):
        for field in ("bf_threshold", "year", "sweep", "web_login_path"):
            with self.subTest(field=field):
                response = self.client.post("/api/analyze", files={"log": ("a.log", LOG), field: ("x.txt", b"5")})
                self.assert_refused(response, field, "this field takes text, but a file was sent")

    def test_text_sent_as_the_log_is_refused(self):
        response = self.client.post("/api/analyze", files={"log": (None, "Failed password for root")})
        self.assert_refused(response, "log", "this field takes a file, but text was sent")

    def test_text_sent_as_the_ioc_list_is_refused(self):
        response = self.client.post("/api/analyze", files={"log": ("a.log", LOG), "ioc": (None, "203.0.113.5")})
        self.assert_refused(response, "ioc", "this field takes a file, but text was sent")

    def test_a_form_without_a_log_is_refused(self):
        response = self.client.post("/api/analyze", files={"bf_threshold": (None, "3")})
        self.assert_refused(response, "log", "no file was sent; this field is required")

    def test_an_ioc_list_alone_is_refused_for_the_missing_log(self):
        response = self.client.post("/api/analyze", files={"ioc": ("iocs.txt", b"203.0.113.5\n")})
        self.assert_refused(response, "log", "no file was sent; this field is required")

    def test_a_request_that_is_no_upload_form_is_refused_for_the_missing_log(self):
        bodies = [
            {"data": {"bf_threshold": "3"}},                                           # a form without files
            {"content": b'{"log": "x"}', "headers": {"Content-Type": "application/json"}},
            {"content": b"Failed password", "headers": {"Content-Type": "text/plain"}},
            {"content": b""},
        ]
        for body in bodies:
            with self.subTest(body=body):
                response = self.client.post("/api/analyze", **body)
                self.assert_refused(response, "log", "no file was sent; this field is required")


if __name__ == "__main__":
    unittest.main()
