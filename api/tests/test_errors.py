"""
Tests for the error shapes: whatever goes wrong, the answer is JSON in one shape,
{"error": "<one line>"} with "field" when one form field is at fault.

The refusals of POST /api/analyze itself (a bad field, a file over its limit,
a raw .evtx file, a file the engine cannot read) are tested with that
endpoint, in test_fields.py and test_uploads.py. Here are the errors of the
web framework and the unexpected ones.
"""

import gc
import json
import logging
import os
import unittest
import warnings
from unittest import mock

from fastapi.exceptions import RequestValidationError

from api.tests import helpers

from api import app as app_module
from api import uploads

engine = helpers.engine

LOG = helpers.SSH_BRUTE_FORCE_LOG


class ErrorTests(unittest.TestCase):
    """What the test classes of this file share: one client, and the check of the shape."""

    @classmethod
    def setUpClass(cls):
        """Build one application and one client for all the tests of this class."""
        cls.client = helpers.make_client()

    def assert_error_shape(self, response) -> None:
        """Check that an answer is JSON with "error" (one line of text) and, at most, "field" besides it."""
        self.assertEqual(response.headers["content-type"], "application/json")
        body = response.json()
        self.assertIn(list(body), (["error"], ["error", "field"]), body)
        self.assertIsInstance(body["error"], str)
        self.assertNotEqual(body["error"].strip(), "")
        self.assertNotIn("\n", body["error"])
        if "field" in body:
            self.assertIsInstance(body["field"], str)
            self.assertTrue(body["error"].startswith(body["field"] + ": "))


class ErrorsOfTheFramework(ErrorTests):
    """A path nothing answers, a method a path does not take, a form that cannot be read."""

    def test_a_path_nothing_answers_is_404_in_the_shape(self):
        for path in ("/api/nothing", "/api", "/api/", "/api/health/extra", "/api/rules.json"):
            with self.subTest(path=path):
                response = self.client.get(path, follow_redirects=False)
                self.assertEqual(response.status_code, 404)
                self.assert_error_shape(response)

    def test_a_method_a_path_does_not_take_is_405_in_the_shape(self):
        requests = [("POST", "/api/health"), ("DELETE", "/api/rules"), ("PUT", "/api/analyze")]
        for method, path in requests:
            with self.subTest(method=method, path=path):
                response = self.client.request(method, path)
                self.assertEqual(response.status_code, 405)
                self.assertEqual(response.json(), {"error": "Method Not Allowed"})
                self.assert_error_shape(response)

    def test_a_405_still_names_the_methods_the_path_takes(self):
        response = self.client.post("/api/health")
        self.assertEqual(response.headers["allow"], "GET")

    def post_as_form(self, body: bytes, content_type: str):
        """
        Send bytes to POST /api/analyze under a content type the test chooses.

        The form reader writes a warning to the log when it meets bytes it
        cannot read. Logging is switched off for the moment of the request,
        so that the warning does not land in the output of the tests.
        """
        logging.disable(logging.WARNING)
        try:
            return self.client.post("/api/analyze", content=body, headers={"Content-Type": content_type})
        finally:
            logging.disable(logging.NOTSET)

    def test_a_form_that_is_not_one_is_400_in_the_shape(self):
        boundary = f"multipart/form-data; boundary={helpers.FORM_BOUNDARY}"
        response = self.post_as_form(b"this is no form at all", boundary)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"error": "Invalid multipart data."})

        response = self.post_as_form(b"x", "multipart/form-data")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"error": "Missing boundary in multipart."})

    def test_a_form_that_stops_in_the_middle_is_never_analysed_as_if_it_were_whole(self):
        # A file whose part of the form never ended is not handed to the API
        # at all, so half a log is refused as a missing log and no report is
        # made from it. A real server cannot even get this far: it waits for
        # the bytes the request promised. The test client sends what it has.
        whole = helpers.raw_form([("log", b"a.log", LOG)])
        content_type = f"multipart/form-data; boundary={helpers.FORM_BOUNDARY}"
        with warnings.catch_warnings():
            # The form reader leaves the temporary file of the unfinished
            # part for Python to close, and Python warns about that.
            warnings.simplefilter("ignore", ResourceWarning)
            for cut in (10, 90, len(whole) // 2, len(whole) - 30, len(whole) - 5):
                with self.subTest(cut=cut):
                    response = self.post_as_form(whole[:cut], content_type)
                    self.assertEqual(response.status_code, 422, response.text)
                    self.assertEqual(response.json()["field"], "log")
                    self.assert_error_shape(response)
            gc.collect()
        self.assertEqual(self.post_as_form(whole, content_type).status_code, 200)

    def test_a_text_field_larger_than_the_form_reader_allows_is_400_in_the_shape(self):
        # The reader of the form takes a text field of at most 1 MiB.
        response = helpers.post_log(self.client, LOG, fields={"bf_threshold": "9" * (1024 * 1024 + 1)})
        self.assertEqual(response.status_code, 400)
        self.assert_error_shape(response)

    def test_more_fields_than_the_form_reader_allows_is_400_in_the_shape(self):
        parts = [("log", b"a.log", LOG)] + [("web_login_path", None, b"/login")] * 1001
        response = helpers.post_raw_form(self.client, parts)
        self.assertEqual(response.status_code, 400)
        self.assert_error_shape(response)

    def test_a_file_name_too_long_for_the_form_reader_is_400_in_the_shape(self):
        response = helpers.post_log(self.client, LOG, log_name="a" * 5000)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"error": "Invalid multipart data."})


class ValidationErrorsOfFastApi(unittest.TestCase):
    """
    FastAPI's own validation answers are turned into the shape.

    The endpoints of this API declare nothing FastAPI could find invalid:
    the form is checked by forms.py. So no request can cause this error
    today, and the function is called directly, with errors as FastAPI
    builds them. It is there so that an endpoint added later answers in the
    one shape from its first day.
    """

    def answer_for(self, problems: list):
        """Return (status, body) of the answer to a RequestValidationError with these problems."""
        response = app_module.validation_error_answer(None, RequestValidationError(problems))
        return response.status_code, json.loads(response.body)

    def test_a_missing_field_names_the_field(self):
        problems = [{"type": "missing", "loc": ("body", "log"), "msg": "Field required", "input": None}]
        self.assertEqual(self.answer_for(problems), (422, {"error": "log: Field required", "field": "log"}))

    def test_only_the_first_problem_is_answered(self):
        problems = [
            {"type": "int_parsing", "loc": ("query", "limit"), "msg": "Input should be a valid integer", "input": "x"},
            {"type": "missing", "loc": ("body", "log"), "msg": "Field required", "input": None},
        ]
        status, body = self.answer_for(problems)
        self.assertEqual(body, {"error": "limit: Input should be a valid integer", "field": "limit"})

    def test_a_place_that_is_a_position_gives_no_field(self):
        problems = [{"type": "json_invalid", "loc": ("body", 17), "msg": "JSON decode error", "input": {}}]
        self.assertEqual(self.answer_for(problems), (422, {"error": "JSON decode error"}))

    def test_no_problem_at_all_is_still_an_answer(self):
        self.assertEqual(self.answer_for([]), (422, {"error": "The request is not valid."}))


class UnexpectedErrors(ErrorTests):
    """Anything nobody expected is 500 with one fixed line; what went wrong is for the server's log only."""

    SECRET = "secret detail: /private/path/of/this/machine, line 12 of the log"

    def test_an_error_inside_the_engine_is_500_with_the_fixed_line(self):
        client = helpers.make_client_that_sees_500()
        with mock.patch.object(engine.detection, "analyze", side_effect=RuntimeError(self.SECRET)):
            response = helpers.post_log(client, LOG)
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {"error": "The analysis failed unexpectedly."})
        self.assert_error_shape(response)

    def test_the_answer_says_nothing_about_what_went_wrong(self):
        client = helpers.make_client_that_sees_500()
        with mock.patch.object(engine.detection, "analyze", side_effect=RuntimeError(self.SECRET)):
            response = helpers.post_log(client, LOG)
        for hidden in ("secret", "/private", "Traceback", "RuntimeError", "line 12", "detection.py"):
            with self.subTest(hidden=hidden):
                self.assertNotIn(hidden, response.text)

    def test_the_error_is_passed_on_to_the_server_which_logs_it(self):
        # The ordinary test client raises what the application passes on.
        # uvicorn, in its place, writes it to its log with the traceback.
        with mock.patch.object(engine.detection, "analyze", side_effect=RuntimeError(self.SECRET)):
            with self.assertRaises(RuntimeError) as raised:
                helpers.post_log(self.client, LOG)
        self.assertEqual(str(raised.exception), self.SECRET)

    def test_the_private_folder_is_gone_after_an_unexpected_error(self):
        folders = helpers.record_private_folders(self)
        client = helpers.make_client_that_sees_500()
        with mock.patch.object(engine.detection, "analyze", side_effect=RuntimeError(self.SECRET)):
            response = helpers.post_log(client, LOG)
        self.assertEqual(response.status_code, 500)
        self.assertEqual(len(folders.made), 1)
        self.assertFalse(os.path.exists(folders.made[0]))

    def test_an_error_outside_the_analysis_is_500_in_the_same_shape(self):
        client = helpers.make_client_that_sees_500()
        with mock.patch.object(app_module, "rule_list", side_effect=KeyError("a rule without a label")):
            response = client.get("/api/rules")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {"error": "The analysis failed unexpectedly."})

    def test_an_error_of_the_engine_about_a_file_is_not_an_unexpected_one(self):
        # AnalyzerError is the engine saying "this file cannot be read": 400, with its text.
        response = helpers.post_log(self.client, b"\xff\xfe\x00\x00")
        self.assertEqual(response.status_code, 400)
        self.assert_error_shape(response)


class AClientThatGoesAway(unittest.TestCase):
    """
    A client that leaves in the middle of its upload is no failure of the application.

    A browser tab closed during an upload is the everyday case. What the
    application passes on as an error, the server writes to its log with a
    traceback (see UnexpectedErrors above). This is not worth one.
    """

    def setUp(self):
        """Watch the private folders, and play a client that sends half of an upload and then is gone."""
        self.folders = helpers.record_private_folders(self)
        application = app_module.create_app(dashboard_dir=helpers.NO_DASHBOARD_DIR)
        # Before this case had an answer of its own, this very call raised
        # ClientDisconnect: the application passed it on as "unexpected".
        self.sent = helpers.send_half_an_upload(application, helpers.raw_form([("log", b"a.log", LOG)]))

    def test_the_request_ends_with_an_answer_of_its_own_not_with_the_one_for_unexpected_errors(self):
        # Nobody is left to read the answer; a real server drops it.
        kinds = [message["type"] for message in self.sent]
        self.assertEqual(kinds, ["http.response.start", "http.response.body"])
        self.assertEqual(self.sent[0]["status"], 400)
        self.assertEqual(json.loads(self.sent[1]["body"]), {"error": app_module.CLIENT_GONE_TEXT})

    def test_no_private_folder_was_made_for_half_an_upload(self):
        self.assertEqual(self.folders.made, [])


class EveryRefusalHasTheShape(ErrorTests):
    """One request for every kind of refusal of this API: each answer has the one shape."""

    def test_the_shape_of_every_kind_of_error(self):
        small = helpers.make_client(max_log_bytes=100, max_ioc_bytes=10)
        too_much = 100 + 10 + uploads.FORM_ALLOWANCE_BYTES + 1
        answers = {
            "400 engine": (400, helpers.post_log(self.client, b"\xff\xff not text")),
            "400 form": (400, self.client.post(
                "/api/analyze", content=b"x", headers={"Content-Type": "multipart/form-data"},
            )),
            "404": (404, self.client.get("/api/nothing")),
            "405": (405, self.client.post("/api/health")),
            "413 log": (413, helpers.post_log(small, b"x" * 101)),
            "413 ioc": (413, helpers.post_log(small, b"x", b"y" * 11)),
            "413 request": (413, helpers.post_log(small, b"x" * too_much)),
            "415": (415, helpers.post_log(self.client, b"ElfFile\x00")),
            "422 value": (422, helpers.post_log(self.client, LOG, fields={"year": "0"})),
            "422 unknown": (422, helpers.post_log(self.client, LOG, fields={"colour": "red"})),
            "422 missing": (422, self.client.post("/api/analyze")),
        }
        for label, (status, response) in answers.items():
            with self.subTest(kind=label):
                self.assertEqual(response.status_code, status, response.text)
                self.assert_error_shape(response)
                self.assertNotIn("detail", response.json())


if __name__ == "__main__":
    unittest.main()
