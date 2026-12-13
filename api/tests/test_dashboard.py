"""
Tests for serving the built dashboard, with a stand-in folder in the place of the real build:
the files, the answer for a path inside the app, the headers of a dashboard answer,
paths that try to leave the folder, and what happens while nothing has been built.
"""

import os
import unittest
from pathlib import Path

from api.tests import helpers

from api import app as app_module

EXPECTED_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)


class DashboardTests(unittest.TestCase):
    """What the test classes of this file share: a stand-in dashboard and a client for it."""

    def setUp(self):
        """Write the stand-in dashboard and build an application that serves it."""
        self.folder = helpers.make_stand_in_dashboard(self)
        self.client = helpers.make_client(dashboard_dir=self.folder)

    def assert_is_index(self, response) -> None:
        """Check that an answer is the stand-in index.html, served as a page."""
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.content, helpers.STAND_IN_FILES["index.html"])
        self.assertEqual(response.headers["content-type"], "text/html; charset=utf-8")


class ServingTheFiles(DashboardTests):
    """The files of the build are served under their own paths, each as the kind it is."""

    def test_the_root_is_index_html(self):
        self.assert_is_index(self.client.get("/"))

    def test_index_html_by_its_name(self):
        self.assert_is_index(self.client.get("/index.html"))

    def test_each_file_is_served_with_its_content_and_its_kind(self):
        kinds = {
            "main-ABC123.js": "text/javascript; charset=utf-8",
            "styles-DEF456.css": "text/css; charset=utf-8",
            "favicon.ico": "image/x-icon",
            "assets/logo.svg": "image/svg+xml",
        }
        for path, kind in kinds.items():
            with self.subTest(path=path):
                response = self.client.get("/" + path)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.content, helpers.STAND_IN_FILES[path])
                self.assertEqual(response.headers["content-type"], kind)

    def test_a_file_of_an_unknown_kind_is_sent_as_plain_bytes(self):
        response = self.client.get("/assets/notes.xyz")
        self.assertEqual(response.content, b"NOTES-MARK")
        self.assertEqual(response.headers["content-type"], "application/octet-stream")

    def test_the_kind_does_not_depend_on_the_letter_case_of_the_ending(self):
        (self.folder / "SHOUT.JS").write_bytes(b"1;")
        self.assertEqual(self.client.get("/SHOUT.JS").headers["content-type"], "text/javascript; charset=utf-8")

    def test_the_api_still_answers_next_to_the_dashboard(self):
        self.assertEqual(self.client.get("/api/health").json(), {"status": "ok", "version": "1.0"})
        report = helpers.post_log(self.client, helpers.SSH_BRUTE_FORCE_LOG).json()
        self.assertEqual(report["summary"]["total_flagged_ips"], 1)


class WholeFilesOnly(DashboardTests):
    """A file is sent whole or not at all, and no answer on a dashboard path is one the web framework wrote itself."""

    def test_a_request_for_a_part_of_a_file_gets_the_whole_file(self):
        # A "Range" header asks for some bytes of a file. The answer does not
        # depend on it. The web framework's own answer for files did: it sent
        # parts, and it refused a range it could not read with status 400 or
        # 416 and a line of plain text, outside the one shape of this API.
        ranges = ("bytes=0-3", "bytes=-5", "bytes=0-1,4-5", "bytes=999999-", "bytes=5-2", "lines=1-2", "nonsense")
        for wanted in ranges:
            with self.subTest(range=wanted):
                response = self.client.get("/main-ABC123.js", headers={"Range": wanted})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.content, helpers.STAND_IN_FILES["main-ABC123.js"])
                self.assertEqual(response.headers["content-type"], "text/javascript; charset=utf-8")
                self.assertEqual(response.headers.get_list("content-security-policy"), [EXPECTED_POLICY])

    def test_a_page_of_the_app_does_not_depend_on_it_either(self):
        self.assert_is_index(self.client.get("/results", headers={"Range": "lines=1-2"}))

    def test_a_file_that_cannot_be_read_is_an_unexpected_error_not_half_an_answer(self):
        # Sent the framework's way, this answer started as "200, 27 bytes
        # follow", and then no byte followed.
        locked = self.folder / "main-ABC123.js"
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o644)
        try:
            locked.read_bytes()
        except PermissionError:
            pass
        else:
            self.skipTest("this user may read a file whatever its permissions say")

        client = helpers.make_client_that_sees_500(dashboard_dir=self.folder)
        response = client.get("/main-ABC123.js")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {"error": "The analysis failed unexpectedly."})


class PathsInsideTheApp(DashboardTests):
    """A path that is no file is a page inside the app: the answer is index.html, so a reload works."""

    def test_the_pages_of_the_app_answer_index_html(self):
        for path in ("/results", "/self-test", "/rules", "/results/", "/some/deeper/page", "/assets", "/assets/"):
            with self.subTest(path=path):
                self.assert_is_index(self.client.get(path, follow_redirects=False))

    def test_a_missing_file_answers_index_html_too(self):
        self.assert_is_index(self.client.get("/main-OLD999.js"))

    def test_a_query_behind_the_path_changes_nothing(self):
        self.assert_is_index(self.client.get("/results?rule=Brute%20Force"))

    def test_fastapis_own_pages_are_not_there(self):
        # /docs and the like are switched off, so they are paths like any other.
        for path in ("/docs", "/redoc", "/openapi.json"):
            with self.subTest(path=path):
                self.assert_is_index(self.client.get(path))


class ApiPathsStayJson(DashboardTests):
    """A path under /api never answers the dashboard's page."""

    def test_an_unknown_api_path_is_404_json(self):
        for path in ("/api/nothing", "/api", "/api/", "/api/health/", "/api/samples/", "/api/index.html"):
            with self.subTest(path=path):
                response = self.client.get(path, follow_redirects=False)
                self.assertEqual(response.status_code, 404)
                self.assertEqual(response.headers["content-type"], "application/json")
                self.assertEqual(response.json(), {"error": "Nothing answers a GET request at this path."})

    def test_get_on_the_upload_endpoint_is_404_json(self):
        # /api/analyze takes POST only. A GET finds nothing there.
        response = self.client.get("/api/analyze")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json(), {"error": "Nothing answers a GET request at this path."})

    def test_a_path_that_only_starts_like_api_belongs_to_the_dashboard(self):
        for path in ("/apiary", "/api-docs", "/API/health"):
            with self.subTest(path=path):
                self.assert_is_index(self.client.get(path))

    def test_other_methods_are_405_json(self):
        for method, path in (("POST", "/"), ("POST", "/results"), ("DELETE", "/main-ABC123.js"), ("POST", "/api/nothing")):
            with self.subTest(method=method, path=path):
                response = self.client.request(method, path)
                self.assertEqual(response.status_code, 405)
                self.assertEqual(response.json(), {"error": "Method Not Allowed"})


class HeadersOfTheDashboard(DashboardTests):
    """Every answer that serves the dashboard carries the content security policy and "no-referrer"."""

    def test_the_policy_is_the_one_of_the_design(self):
        self.assertEqual(app_module.CONTENT_SECURITY_POLICY, EXPECTED_POLICY)

    def test_every_dashboard_answer_carries_both_headers(self):
        for path in ("/", "/index.html", "/main-ABC123.js", "/styles-DEF456.css", "/assets/logo.svg", "/results"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.headers.get_list("content-security-policy"), [EXPECTED_POLICY])
                self.assertEqual(response.headers.get_list("referrer-policy"), ["no-referrer"])

    def test_no_answer_asks_the_browser_to_save_a_file(self):
        for path in ("/", "/main-ABC123.js", "/assets/notes.xyz"):
            with self.subTest(path=path):
                self.assertNotIn("content-disposition", self.client.get(path).headers)


class LeavingTheFolder(DashboardTests):
    """A file is served only when its resolved path lies inside the dashboard folder."""

    # As written into the URL: %2e is ".", %2f is "/", %5c is a backslash, %00 a zero byte.
    ESCAPES = [
        "/%2e%2e/outside.txt",
        "/%2e%2e%2foutside.txt",
        "/..%2foutside.txt",
        "/assets/%2e%2e/%2e%2e/outside.txt",
        "/assets/..%2f..%2foutside.txt",
        "/assets%2f..%2f..%2foutside.txt",
        "/..%5coutside.txt",
        "/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
        "//etc/passwd",
        "/%2fetc%2fpasswd",
        "/outside.txt",
        "/index.html%00.js",
        "/%00",
        "/" + "a" * 3000,
        "/" + "a/" * 600,
    ]

    def test_the_file_next_to_the_folder_really_exists(self):
        outside = self.folder.parent / helpers.OUTSIDE_FILE_NAME
        self.assertEqual(outside.read_bytes(), helpers.OUTSIDE_MARK)

    def test_no_path_gets_out(self):
        for path in self.ESCAPES:
            with self.subTest(path=path[:60]):
                response = self.client.get(path, follow_redirects=False)
                # Whatever the path says, the answer is the app's page (or a clean refusal), never another file.
                self.assertIn(response.status_code, (200, 404), response.text)
                self.assertNotIn(helpers.OUTSIDE_MARK, response.content)
                self.assertNotIn(b"root:", response.content)
                if response.status_code == 200:
                    self.assert_is_index(response)

    def test_the_lookup_refuses_every_way_out(self):
        # The same, asked of the function itself, where no client tidies the path up first.
        outside_paths = [
            "../outside.txt",
            "assets/../../outside.txt",
            "./../outside.txt",
            str(self.folder.parent / helpers.OUTSIDE_FILE_NAME),
            "/etc/passwd",
            "..",
            "",
            ".",
            "assets",
            "no-such-file.js",
            "index.html\x00",
            "a" * 3000,
        ]
        for requested in outside_paths:
            with self.subTest(requested=requested[:60]):
                self.assertIsNone(app_module.dashboard_file(self.folder, requested))

    def test_the_lookup_finds_the_files_that_are_inside(self):
        for relative_path in helpers.STAND_IN_FILES:
            with self.subTest(path=relative_path):
                found = app_module.dashboard_file(self.folder, relative_path)
                self.assertEqual(found, (self.folder / relative_path).resolve())
        # A path that goes out and comes back in stays inside, and is fine.
        self.assertIsNotNone(app_module.dashboard_file(self.folder, "assets/../index.html"))

    def test_a_link_inside_the_folder_that_points_outside_is_not_followed_out(self):
        link = self.folder / "linked.txt"
        try:
            os.symlink(self.folder.parent / helpers.OUTSIDE_FILE_NAME, link)
        except (OSError, NotImplementedError):
            self.skipTest("this system does not let the test make a symbolic link")
        self.assertEqual(link.read_bytes(), helpers.OUTSIDE_MARK)

        self.assertIsNone(app_module.dashboard_file(self.folder, "linked.txt"))
        response = self.client.get("/linked.txt")
        self.assertNotIn(helpers.OUTSIDE_MARK, response.content)
        self.assert_is_index(response)

    def test_a_dashboard_folder_given_through_a_link_still_works(self):
        # The folder itself is resolved too, so a build folder reached through a link is fine.
        link = self.folder.parent / "link-to-browser"
        try:
            os.symlink(self.folder, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("this system does not let the test make a symbolic link")
        client = helpers.make_client(dashboard_dir=link)
        self.assertEqual(client.get("/main-ABC123.js").content, helpers.STAND_IN_FILES["main-ABC123.js"])
        self.assertNotIn(helpers.OUTSIDE_MARK, client.get("/%2e%2e/outside.txt").content)


class WhileNothingIsBuilt(unittest.TestCase):
    """Without a built dashboard, "/" answers a hint and every other path is 404, all as JSON."""

    def setUp(self):
        """Build an application whose dashboard folder does not exist."""
        self.client = helpers.make_client()

    def test_the_root_answers_a_hint_on_how_to_build(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-type"], "application/json")
        self.assertEqual(list(response.json()), ["hint"])
        hint = response.json()["hint"]
        self.assertNotIn("\n", hint)
        for word in ("dashboard/", "npm ci", "npm run build", "/api/health"):
            with self.subTest(word=word):
                self.assertIn(word, hint)

    def test_every_other_path_is_404_json(self):
        for path in ("/results", "/index.html", "/main.js", "/docs", "/openapi.json", "/favicon.ico"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 404)
                self.assertEqual(response.json(), {"error": "Nothing answers a GET request at this path."})

    def test_the_hint_carries_no_dashboard_headers(self):
        response = self.client.get("/")
        self.assertNotIn("content-security-policy", response.headers)

    def test_a_folder_without_index_html_counts_as_not_built(self):
        folder = helpers.make_stand_in_dashboard(self)
        (folder / "index.html").unlink()
        client = helpers.make_client(dashboard_dir=folder)
        self.assertEqual(list(client.get("/").json()), ["hint"])
        # Its other files are not served either: without the page there is no dashboard.
        self.assertEqual(client.get("/main-ABC123.js").status_code, 404)

    def test_a_build_is_picked_up_without_starting_the_server_again(self):
        folder = helpers.make_stand_in_dashboard(self)
        index = folder / "index.html"
        page = index.read_bytes()
        index.unlink()
        client = helpers.make_client(dashboard_dir=folder)
        self.assertEqual(list(client.get("/").json()), ["hint"])

        index.write_bytes(page)
        self.assertEqual(client.get("/").content, page)
        self.assertEqual(client.get("/results").content, page)


class TheRealBuildFolder(unittest.TestCase):
    """The one constant that names where the Angular build puts its files."""

    def test_it_is_dashboard_dist_dashboard_browser_in_the_project(self):
        expected = helpers.PROJECT_DIR / "dashboard" / "dist" / "dashboard" / "browser"
        self.assertEqual(app_module.DASHBOARD_DIR, expected)

    def test_the_application_uses_it_unless_told_otherwise(self):
        self.assertEqual(app_module.create_app().state.settings.dashboard_dir, app_module.DASHBOARD_DIR)
        self.assertEqual(app_module.app.state.settings.dashboard_dir, app_module.DASHBOARD_DIR)
        other = Path("somewhere") / "else"
        self.assertEqual(app_module.create_app(dashboard_dir=other).state.settings.dashboard_dir, other)


if __name__ == "__main__":
    unittest.main()
