"""
Tests for who may ask (NoForeignPages in app.py): the application answers only
requests addressed to this machine, and its API refuses what a page of another
site made a browser send. A program on this machine (curl, a script) still gets
its answer, and a refused request costs nothing.
"""

import json
import unittest
from unittest import mock

from api.tests import helpers

from api import app as app_module

engine = helpers.engine

LOG = helpers.SSH_BRUTE_FORCE_LOG

# The two refusals, word for word.
HOST_REFUSAL = {"error": "This server answers only at an address of this machine (127.0.0.1 or localhost)."}
PAGE_REFUSAL = {"error": "The API answers only its own dashboard, not a request that a page of another site sent."}

# What a browser sends with a request that a page of another site caused.
FROM_ANOTHER_SITE = {"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}
# What a browser sends with an upload from the dashboard this server serves.
FROM_THE_DASHBOARD = {"Origin": helpers.BASE_URL, "Sec-Fetch-Site": "same-origin"}

# One request to every endpoint of the API, and two to paths the API does not have.
API_REQUESTS = [
    ("GET", "/api/health"),
    ("GET", "/api/rules"),
    ("GET", "/api/samples/web"),
    ("GET", "/api/self-test"),
    ("POST", "/api/analyze"),
    ("GET", "/api/nothing"),
    ("GET", "/api"),
]


class RefusalTests(unittest.TestCase):
    """What the test classes of this file share: a client, and the check of a refusal."""

    def setUp(self):
        """Build an application that serves a stand-in dashboard, and a client for it."""
        self.client = helpers.make_client(dashboard_dir=helpers.make_stand_in_dashboard(self))

    def assert_refused(self, response, refusal: dict) -> None:
        """Check that an answer is the given refusal: 403, in the API's error shape, with the standard headers."""
        self.assertEqual(response.status_code, 403, response.text)
        self.assertEqual(response.json(), refusal)
        self.assertEqual(response.headers["content-type"], "application/json")
        self.assertEqual(response.headers.get_list("x-content-type-options"), ["nosniff"])
        self.assertEqual(response.headers.get_list("cache-control"), ["no-store"])
        cors_headers = [name for name in response.headers if name.lower().startswith("access-control-")]
        self.assertEqual(cors_headers, [])


class TheHostHeader(RefusalTests):
    """Every path: the Host header must name this machine. Anything else is 403."""

    LOCAL = [
        "127.0.0.1:8000", "127.0.0.1", "127.0.0.1:4200", "127.0.0.1:65535",
        "localhost:8000", "localhost", "LOCALHOST:8000", "LocalHost",
        "[::1]:8000", "[::1]",
    ]
    FOREIGN = [
        "evil.example", "evil.example:8000",
        # Names that only start or end like a name of this machine.
        "127.0.0.1.evil.example", "localhost.evil.example:8000", "evil.localhost", "notlocalhost",
        "127.0.0.1:8000.evil.example", "localhost:evil.example", "127.0.0.1:8000:8000",
        # Something behind the name that is no port.
        "127.0.0.1:", "127.0.0.1:80a", "127.0.0.1:-1", "127.0.0.1 :8000", "localhost.", "[::1]x",
        # Other addresses, also ones a machine may have of its own.
        "127.0.0.2", "0.0.0.0:8000", "192.168.1.10:8000", "::1", "[::2]:8000",
    ]

    def test_a_name_of_this_machine_is_accepted_with_or_without_a_port(self):
        for host in self.LOCAL:
            with self.subTest(host=host):
                self.assertEqual(self.client.get("/api/health", headers={"Host": host}).status_code, 200)
                self.assertEqual(self.client.get("/", headers={"Host": host}).status_code, 200)

    def test_any_other_name_is_refused(self):
        for host in self.FOREIGN:
            with self.subTest(host=host):
                self.assert_refused(self.client.get("/api/health", headers={"Host": host}), HOST_REFUSAL)

    def test_it_is_refused_on_every_path_also_the_dashboards(self):
        # A page that points its own name at 127.0.0.1 would be "the same
        # site" for the browser. It gets nothing at all, not even the dashboard.
        headers = {"Host": "evil.example:8000"}
        paths = ["/", "/index.html", "/results", "/main-ABC123.js", "/assets/logo.svg"]
        requests = API_REQUESTS + [("GET", path) for path in paths]
        for method, path in requests:
            with self.subTest(method=method, path=path):
                self.assert_refused(self.client.request(method, path, headers=headers), HOST_REFUSAL)

    def test_the_host_is_checked_first(self):
        # A foreign Host on a request that a page of this server seems to have sent.
        headers = {"Host": "evil.example:8000", "Origin": "http://evil.example:8000", "Sec-Fetch-Site": "same-origin"}
        self.assert_refused(self.client.get("/api/health", headers=headers), HOST_REFUSAL)

    def test_a_request_without_a_host_header_is_refused(self):
        # The test client always sends one, so the application is called as a server calls it.
        application = app_module.create_app(dashboard_dir=helpers.NO_DASHBOARD_DIR)
        sent, asked = helpers.call_as_a_server_does(application, "GET", "/api/health", [], [])
        self.assertEqual(sent[0]["status"], 403)
        self.assertEqual(json.loads(sent[1]["body"]), HOST_REFUSAL)

    def test_two_host_headers_are_refused_whatever_they_say(self):
        application = app_module.create_app(dashboard_dir=helpers.NO_DASHBOARD_DIR)
        for hosts in (["127.0.0.1:8000", "evil.example"], ["evil.example", "127.0.0.1:8000"], ["localhost", "localhost"]):
            with self.subTest(hosts=hosts):
                headers = [("Host", host) for host in hosts]
                sent, asked = helpers.call_as_a_server_does(application, "GET", "/api/health", headers, [])
                self.assertEqual(sent[0]["status"], 403)
                self.assertEqual(json.loads(sent[1]["body"]), HOST_REFUSAL)

    def test_a_port_in_digits_of_another_script_is_refused(self):
        # "\u00b2" is the raised two, the small 2 of "square metres". It is
        # written as an escape because the source files are pure ASCII.
        # Python's isdigit says yes to it, and a header can carry it; it is
        # still no port.
        application = app_module.create_app(dashboard_dir=helpers.NO_DASHBOARD_DIR)
        headers = [("Host", "127.0.0.1:80\u00b2")]
        sent, asked = helpers.call_as_a_server_does(application, "GET", "/api/health", headers, [])
        self.assertEqual(sent[0]["status"], 403)

    def test_the_test_clients_own_default_address_is_refused(self):
        # Why helpers.client_for gives every client of these tests the address
        # 127.0.0.1:8000: the check is not weakened for the tests.
        application = app_module.create_app(dashboard_dir=helpers.NO_DASHBOARD_DIR)
        client = helpers.TestClient(application)
        self.assertEqual(str(client.base_url), "http://testserver")
        self.assert_refused(client.get("/api/health"), HOST_REFUSAL)

    def test_the_refusal_does_not_repeat_the_name(self):
        response = self.client.get("/api/health", headers={"Host": "evil.example"})
        self.assertNotIn("evil", response.text)
        self.assertNotIn("evil", str(response.headers))


class PagesOfOtherSites(RefusalTests):
    """The paths of the API: a request that the browser marked as sent by a page of another site is 403."""

    FOREIGN_ORIGINS = [
        "https://evil.example",
        "http://evil.example:8000",
        # What a browser writes for a page without an address, or when it keeps the address to itself.
        "null",
        # Another port of this machine is another page: any program here can serve one.
        "http://127.0.0.1:9000",
        "http://127.0.0.1",
        # This machine under its other name. The dashboard's own requests
        # always carry the name the page was opened with.
        "http://localhost:8000",
        # Nearly the server's own.
        "https://127.0.0.1:8000",
        "http://127.0.0.1:8000/",
        "HTTP://127.0.0.1:8000",
        "http://127.0.0.1:8000.evil.example",
        "",
    ]

    def test_a_request_marked_as_from_another_site_is_refused_on_every_path_of_the_api(self):
        for fetch_site in ("cross-site", "same-site"):
            for method, path in API_REQUESTS:
                with self.subTest(fetch_site=fetch_site, method=method, path=path):
                    response = self.client.request(method, path, headers={"Sec-Fetch-Site": fetch_site})
                    self.assert_refused(response, PAGE_REFUSAL)

    def test_a_mark_no_browser_writes_is_refused_too(self):
        for fetch_site in ("", "SAME-ORIGIN", "same-origin, cross-site", "anything"):
            with self.subTest(fetch_site=fetch_site):
                response = self.client.get("/api/health", headers={"Sec-Fetch-Site": fetch_site})
                self.assert_refused(response, PAGE_REFUSAL)

    def test_a_foreign_origin_is_refused_on_every_path_of_the_api(self):
        for method, path in API_REQUESTS:
            with self.subTest(method=method, path=path):
                response = self.client.request(method, path, headers={"Origin": "https://evil.example"})
                self.assert_refused(response, PAGE_REFUSAL)

    def test_every_origin_but_the_servers_own_is_refused(self):
        for origin in self.FOREIGN_ORIGINS:
            with self.subTest(origin=origin):
                self.assert_refused(self.client.get("/api/health", headers={"Origin": origin}), PAGE_REFUSAL)

    def test_one_mark_of_another_site_is_enough(self):
        cases = {
            "own origin, marked cross-site": [("Origin", helpers.BASE_URL), ("Sec-Fetch-Site", "cross-site")],
            "marked same-origin, foreign origin": [("Origin", "https://evil.example"), ("Sec-Fetch-Site", "same-origin")],
            "two origins, one of them foreign": [("Origin", helpers.BASE_URL), ("Origin", "https://evil.example")],
            "two marks, one of them cross-site": [("Sec-Fetch-Site", "same-origin"), ("Sec-Fetch-Site", "cross-site")],
        }
        for label, headers in cases.items():
            with self.subTest(case=label):
                self.assert_refused(self.client.get("/api/health", headers=headers), PAGE_REFUSAL)

    def test_the_dashboard_this_server_serves_passes(self):
        # A page loaded from this server sends "same-origin", and with an
        # upload also its own address as the Origin.
        self.assertEqual(self.client.get("/api/health", headers={"Sec-Fetch-Site": "same-origin"}).status_code, 200)
        response = self.client.post("/api/analyze", files={"log": ("a.log", LOG)}, headers=FROM_THE_DASHBOARD)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["summary"]["total_flagged_ips"], 1)

    def test_the_dashboard_opened_under_the_name_localhost_passes(self):
        application = app_module.create_app(dashboard_dir=helpers.NO_DASHBOARD_DIR)
        client = helpers.client_for(application, base_url="http://localhost:8000")
        headers = {"Origin": "http://localhost:8000", "Sec-Fetch-Site": "same-origin"}
        response = client.post("/api/analyze", files={"log": ("a.log", LOG)}, headers=headers)
        self.assertEqual(response.status_code, 200, response.text)

    def test_an_address_the_user_typed_passes(self):
        # "none": no page sent the request, the user opened the address.
        response = self.client.get("/api/health", headers={"Sec-Fetch-Site": "none"})
        self.assertEqual(response.json(), {"status": "ok", "version": "1.0"})

    def test_the_dashboards_development_server_passes(self):
        # "ng serve" on port 4200 hands a request for /api on as the browser
        # sent it: the Host header and the Origin both name port 4200.
        headers = {"Host": "127.0.0.1:4200", "Origin": "http://127.0.0.1:4200", "Sec-Fetch-Site": "same-origin"}
        response = self.client.post("/api/analyze", files={"log": ("a.log", LOG)}, headers=headers)
        self.assertEqual(response.status_code, 200, response.text)

    def test_a_development_server_that_rewrites_the_host_is_refused(self):
        # What "changeOrigin" in dashboard/proxy.conf.json would do: the
        # Host header then names port 8000, and the Origin still port 4200.
        headers = {"Host": "127.0.0.1:8000", "Origin": "http://127.0.0.1:4200", "Sec-Fetch-Site": "same-origin"}
        response = self.client.post("/api/analyze", files={"log": ("a.log", LOG)}, headers=headers)
        self.assert_refused(response, PAGE_REFUSAL)

    def test_a_program_on_this_machine_passes(self):
        # curl and scripts send none of the headers a browser writes. The
        # check is against other web pages, not against them.
        health = self.client.get("/api/health")
        upload = helpers.post_log(self.client, LOG)
        for response in (health, upload):
            with self.subTest(url=str(response.request.url)):
                self.assertEqual(response.status_code, 200, response.text)
                self.assertNotIn("origin", response.request.headers)
                self.assertNotIn("sec-fetch-site", response.request.headers)

    def test_a_link_from_another_page_still_opens_the_dashboard(self):
        # Only the API is closed to other sites. A link to the dashboard on
        # another page (a README on a code hosting site) must still work.
        for path in ("/", "/index.html", "/results", "/rules", "/apix"):
            with self.subTest(path=path):
                response = self.client.get(path, headers=FROM_ANOTHER_SITE)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.content, helpers.STAND_IN_FILES["index.html"])
        response = self.client.get("/main-ABC123.js", headers=FROM_ANOTHER_SITE)
        self.assertEqual(response.content, helpers.STAND_IN_FILES["main-ABC123.js"])

    def test_another_spelling_of_a_path_of_the_api_is_refused_like_the_plain_one(self):
        # A server reads "%61" as "a" before anything looks at the path.
        for path in ("/%61pi/health", "/api/%68ealth", "/api%2Fhealth"):
            with self.subTest(path=path):
                self.assert_refused(self.client.get(path, headers=FROM_ANOTHER_SITE), PAGE_REFUSAL)

    def test_a_path_that_only_looks_like_one_of_the_api_reaches_no_endpoint(self):
        # These are no paths of the API, so the check lets them pass, and
        # none of them is answered by an endpoint either.
        for path in ("//api/health", "/API/health", "/x/api/health"):
            with self.subTest(path=path):
                response = self.client.get(path, headers=FROM_ANOTHER_SITE)
                self.assertEqual(response.content, helpers.STAND_IN_FILES["index.html"])


class ARefusalCostsNothing(unittest.TestCase):
    """A refused request is answered before any of its body is read, so nothing is stored or analysed."""

    def setUp(self):
        """Build an application, and a whole upload the way a server would deliver it."""
        self.application = app_module.create_app(dashboard_dir=helpers.NO_DASHBOARD_DIR)
        body = helpers.raw_form([("log", b"a.log", LOG)])
        self.pieces = [{"type": "http.request", "body": body, "more_body": False}]
        self.form_headers = [
            ("Host", helpers.LOCAL_HOST),
            ("Content-Type", f"multipart/form-data; boundary={helpers.FORM_BOUNDARY}"),
        ]

    def upload(self, more_headers: list) -> tuple:
        """Hand the upload to the application; return the status of the answer and how often the body was asked for."""
        headers = self.form_headers + more_headers
        sent, asked = helpers.call_as_a_server_does(self.application, "POST", "/api/analyze", headers, self.pieces)
        return sent[0]["status"], asked

    def test_the_body_of_an_accepted_upload_is_asked_for(self):
        # The other tests of this class mean something only if this count works.
        status, asked = self.upload([])
        self.assertEqual(status, 200)
        self.assertGreaterEqual(asked, 1)

    def test_the_body_of_an_upload_from_another_page_is_never_asked_for(self):
        for label, header in (("origin", ("Origin", "https://evil.example")), ("mark", ("Sec-Fetch-Site", "cross-site"))):
            with self.subTest(header=label):
                self.assertEqual(self.upload([header]), (403, 0))

    def test_the_body_of_an_upload_to_a_foreign_host_is_never_asked_for(self):
        headers = [("Host", "evil.example"), self.form_headers[1]]
        sent, asked = helpers.call_as_a_server_does(self.application, "POST", "/api/analyze", headers, self.pieces)
        self.assertEqual((sent[0]["status"], asked), (403, 0))

    def test_nothing_is_stored_and_the_engine_is_not_called(self):
        folders = helpers.record_private_folders(self)
        client = helpers.client_for(self.application)
        with mock.patch.object(engine.detection, "analyze") as analyze:
            response = client.post("/api/analyze", files={"log": ("a.log", LOG)}, headers=FROM_ANOTHER_SITE)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(folders.made, [])
        analyze.assert_not_called()

    def test_the_servers_own_start_and_stop_pass_through(self):
        # Entering the "with" sends the application what a server sends when
        # it starts and stops. That is no request and has no headers to check.
        with helpers.client_for(self.application) as client:
            self.assertEqual(client.get("/api/health").status_code, 200)


if __name__ == "__main__":
    unittest.main()
