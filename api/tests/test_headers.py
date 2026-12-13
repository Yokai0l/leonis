"""
Tests for the headers of the API: every answer carries "nosniff" and "no-store",
and no answer gives a page of another address permission to read it (no CORS).
"""

import unittest
from unittest import mock

from api.tests import helpers

from api import app as app_module
from api import uploads

engine = helpers.engine

LOG = helpers.SSH_BRUTE_FORCE_LOG


class HeaderTests(unittest.TestCase):
    """What the test classes of this file share: the check of the two standard headers."""

    def assert_standard_headers(self, response) -> None:
        """Check that an answer carries each of the two headers exactly once, with its value."""
        self.assertEqual(response.headers.get_list("x-content-type-options"), ["nosniff"])
        self.assertEqual(response.headers.get_list("cache-control"), ["no-store"])


class OnEveryAnswer(HeaderTests):
    """The two standard headers are on every answer: reports, errors, and the dashboard's files."""

    def test_on_every_answer_that_worked(self):
        client = helpers.make_client()
        answers = {
            "health": client.get("/api/health"),
            "rules": client.get("/api/rules"),
            "analyze": helpers.post_log(client, LOG),
            "sample": client.get("/api/samples/auth"),
            "self-test": client.get("/api/self-test"),
            "hint": client.get("/"),
        }
        for label, response in answers.items():
            with self.subTest(answer=label):
                self.assertEqual(response.status_code, 200, response.text)
                self.assert_standard_headers(response)

    def test_on_every_kind_of_error(self):
        client = helpers.make_client(max_log_bytes=100, max_ioc_bytes=10)
        too_much = 100 + 10 + uploads.FORM_ALLOWANCE_BYTES + 1
        answers = {
            400: helpers.post_log(client, b"\xff\xff not text"),
            404: client.get("/api/nothing"),
            405: client.post("/api/health"),
            413: helpers.post_log(client, b"x" * 101),
            415: helpers.post_log(client, b"ElfFile\x00"),
            422: helpers.post_log(client, b"x", fields={"year": "0"}),
        }
        for status, response in answers.items():
            with self.subTest(status=status):
                self.assertEqual(response.status_code, status, response.text)
                self.assert_standard_headers(response)

        with self.subTest(status="413 for the whole request"):
            response = helpers.post_log(client, b"x" * too_much)
            self.assertEqual(response.status_code, 413)
            self.assert_standard_headers(response)

        with self.subTest(status="400 for a broken form"):
            response = client.post("/api/analyze", content=b"x", headers={"Content-Type": "multipart/form-data"})
            self.assertEqual(response.status_code, 400)
            self.assert_standard_headers(response)

        with self.subTest(status="404 for an unknown sample"):
            response = client.get("/api/samples/nothing")
            self.assertEqual(response.status_code, 404)
            self.assert_standard_headers(response)

    def test_on_an_unexpected_error(self):
        # This answer is made outside the layer that adds the headers to all the others.
        client = helpers.make_client_that_sees_500()
        with mock.patch.object(engine.detection, "analyze", side_effect=RuntimeError("unexpected")):
            response = helpers.post_log(client, LOG)
        self.assertEqual(response.status_code, 500)
        self.assert_standard_headers(response)

    def test_on_the_files_of_the_dashboard(self):
        client = helpers.make_client(dashboard_dir=helpers.make_stand_in_dashboard(self))
        for path in ("/", "/main-ABC123.js", "/styles-DEF456.css", "/assets/logo.svg", "/results"):
            with self.subTest(path=path):
                response = client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assert_standard_headers(response)

    def test_an_endpoint_cannot_forget_them(self):
        # The headers are added in front of the application, not by each
        # endpoint: one that answers without any header of its own has them too.
        def plain_endpoint() -> dict:
            """Answer the way FastAPI's own examples do: a dict, and not one header."""
            return {"plain": True}

        application = app_module.create_app(dashboard_dir=helpers.NO_DASHBOARD_DIR)
        application.router.routes.clear()
        application.add_api_route("/plain", plain_endpoint, methods=["GET"])
        response = helpers.client_for(application).get("/plain")
        self.assertEqual(response.json(), {"plain": True})
        self.assert_standard_headers(response)

    def test_the_values_are_the_two_of_the_design(self):
        self.assertEqual(
            app_module.STANDARD_HEADERS,
            {"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
        )


class NoPermissionForOtherAddresses(HeaderTests):
    """Requests from pages of other addresses are not enabled: no answer carries a CORS header."""

    FOREIGN = {"Origin": "https://attacker.example"}

    def assert_no_cors_headers(self, response) -> None:
        """Check that no header of an answer starts with "access-control-"."""
        cors_headers = [name for name in response.headers if name.lower().startswith("access-control-")]
        self.assertEqual(cors_headers, [])

    def test_a_request_with_a_foreign_origin_gets_no_permission(self):
        client = helpers.make_client(dashboard_dir=helpers.make_stand_in_dashboard(self))
        answers = [
            client.get("/api/health", headers=self.FOREIGN),
            client.get("/api/rules", headers=self.FOREIGN),
            client.get("/api/samples/web", headers=self.FOREIGN),
            client.get("/api/nothing", headers=self.FOREIGN),
            client.get("/", headers=self.FOREIGN),
            client.post("/api/analyze", files={"log": ("a.log", LOG)}, headers=self.FOREIGN),
        ]
        for response in answers:
            with self.subTest(url=str(response.request.url), method=response.request.method):
                self.assert_no_cors_headers(response)
                self.assertNotIn("attacker.example", str(response.headers))

    def test_the_question_a_browser_asks_first_is_refused(self):
        # Before a request that is not a simple one, a browser asks with
        # OPTIONS whether the other address may send it. Nothing answers
        # yes. On a path of the API the question itself is refused, since it
        # names the other address (403, see test_foreign_pages.py). On a
        # path of the dashboard it is the method that nothing takes (405).
        client = helpers.make_client()
        headers = dict(self.FOREIGN)
        headers["Access-Control-Request-Method"] = "POST"
        headers["Access-Control-Request-Headers"] = "content-type"
        for path, status in (("/api/analyze", 403), ("/api/health", 403), ("/", 405)):
            with self.subTest(path=path):
                response = client.options(path, headers=headers)
                self.assertEqual(response.status_code, status)
                self.assert_no_cors_headers(response)
                self.assert_standard_headers(response)

    def test_no_cors_middleware_is_installed(self):
        application = app_module.create_app()
        names = [middleware.cls.__name__ for middleware in application.user_middleware]
        self.assertEqual(sorted(names), ["NoForeignPages", "RequestSizeLimit", "StandardHeaders"])


if __name__ == "__main__":
    unittest.main()
