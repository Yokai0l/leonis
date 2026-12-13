"""
The web rules (src/webrules.py): what the tool finds in web server access logs.

Each rule is tested where it starts to fire and one step before that, at the
edge of its time window, and for what a finding reports about itself. Times
are seconds after helpers.BASE_TIME (2026-07-10 08:00:00); a list of test
lines is numbered from 1, so the evidence of a finding is the positions of
its lines in the list. The defaults: Web Login Brute Force 5 posts, Possible
Web Login Success 3 failed-looking answers, window 5 minutes (300 seconds,
both ends counted).

Run from the leonis/ folder:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import json
import time
import unittest

import helpers
from helpers import detection, ssh_fail, ssh_ok, web_line, web_post, webrules

EXTERNAL_IP = "203.0.113.5"
INTERNAL_IP = "10.0.0.5"


def analyze(lines: list, ioc=None, web_login_paths=(), **thresholds) -> dict:
    """Parse the lines (every one must be read) and analyse them. Returns the whole analysis."""
    events = helpers.parse(lines)
    return detection.analyze_events(events, ioc, detection.Thresholds(**thresholds), web_login_paths)


def findings_of(analysis: dict, ip: str, finding_type: str) -> list:
    """Return the findings of one type for one source ([] when there is none)."""
    if ip not in analysis["ip_results"]:
        return []
    return [finding for finding in analysis["ip_results"][ip]["findings"] if finding["type"] == finding_type]


def only_finding(analysis: dict, ip: str, finding_type: str) -> dict:
    """Return the one finding of this type for this source; fail when there is none or more than one."""
    found = findings_of(analysis, ip, finding_type)
    if len(found) != 1:
        raise AssertionError(f"expected one {finding_type} finding for {ip}, found {len(found)}")
    return found[0]


def near_misses_of(analysis: dict, finding_type: str) -> list:
    """Return (subject, details) of every near miss of one rule."""
    return [
        (near_miss["subject"], near_miss["details"])
        for near_miss in analysis["near_misses"]
        if near_miss["type"] == finding_type
    ]


def types_of(analysis: dict, ip: str) -> list:
    """Return the finding types of one source, in report order."""
    if ip not in analysis["ip_results"]:
        return []
    return [finding["type"] for finding in analysis["ip_results"][ip]["findings"]]


def posts(seconds_list, ip=EXTERNAL_IP, target="/wp-login.php", status=200) -> list:
    """Return one POST line per time in seconds_list."""
    return [web_post(seconds, ip, target, status) for seconds in seconds_list]


class PathTests(unittest.TestCase):
    def test_the_matching_form_is_decoded_once_in_small_letters_without_a_trailing_slash(self):
        self.assertEqual(webrules.matching_form("/WP-Login.php/"), "/wp-login.php")
        self.assertEqual(webrules.matching_form("/wp%2Dlogin.php"), "/wp-login.php")
        # Once only: %252D is %2D after one round, and stays so.
        self.assertEqual(webrules.matching_form("/wp%252Dlogin.php"), "/wp%2dlogin.php")
        self.assertEqual(webrules.matching_form("/"), "")
        # Every "/" at the end goes, not only the last one.
        self.assertEqual(webrules.matching_form("/wp-login.php//"), "/wp-login.php")
        self.assertEqual(webrules.matching_form("//"), "")

    def test_a_login_path_with_two_slashes_at_its_end_is_a_login_path(self):
        lines = posts((0, 10, 20, 30, 40), target="/wp-login.php//")
        finding = only_finding(analyze(lines), EXTERNAL_IP, "Web Login Brute Force")
        self.assertEqual(finding["path"], "/wp-login.php//")

    def test_web_events_are_sorted_by_time_then_by_line(self):
        events = helpers.parse([web_line(5, EXTERNAL_IP, "/a"), web_line(0, EXTERNAL_IP, "/b"), web_line(0, EXTERNAL_IP, "/c")])
        ordered = sorted(events, key=detection.time_and_line_order)
        self.assertEqual([event["path"] for event in ordered], ["/b", "/c", "/a"])

    def test_a_path_is_shown_as_logged_and_cut_at_80_characters(self):
        self.assertEqual(webrules.shown_path("/A%2D"), "/A%2D")
        long_path = "/" + "a" * 100
        self.assertEqual(webrules.shown_path(long_path), long_path[:80] + "...")
        self.assertEqual(webrules.shown_path(long_path[:80]), long_path[:80])

    def test_every_login_path_of_the_table_is_a_login_attempt_when_posted(self):
        table = webrules.login_path_table(())
        for ending, kind in webrules.LOGIN_PATHS:
            with self.subTest(path=ending):
                event = helpers.parse([web_post(0, EXTERNAL_IP, "/site" + ending.upper())])[0]
                self.assertEqual(webrules.login_answer(event, table), "failed")
                event = helpers.parse([web_line(0, EXTERNAL_IP, ending)])[0]
                self.assertIsNone(webrules.login_answer(event, table))

    def test_a_path_that_only_ends_in_the_same_letters_is_no_login_page(self):
        table = webrules.login_path_table(())
        event = helpers.parse([web_post(0, EXTERNAL_IP, "/mylogin")])[0]
        self.assertIsNone(webrules.login_answer(event, table))


class WebLoginBruteForceTests(unittest.TestCase):
    maxDiff = None

    def test_five_failed_looking_posts_within_five_minutes_fire(self):
        analysis = analyze(posts((0, 10, 20, 30, 40)))
        finding = only_finding(analysis, EXTERNAL_IP, "Web Login Brute Force")
        self.assertEqual(
            finding["details"],
            "5 posts to '/wp-login.php' answered like failed logins (status 200) within 5 minutes",
        )
        self.assertEqual((finding["severity"], finding["count"]), ("HIGH", 5))
        self.assertEqual(finding["mitre"], {"id": "T1110", "name": "Brute Force"})
        self.assertEqual((finding["hosts"], finding["users"]), (["web"], []))
        self.assertEqual((finding["path"], finding["statuses"]), ("/wp-login.php", {"200": 5}))
        self.assertEqual((finding["evidence"], finding["evidence_total"]), ([1, 2, 3, 4, 5], 5))
        self.assertEqual((finding["first_seen"], finding["last_seen"]), ("2026-07-10T08:00:00", "2026-07-10T08:00:40"))

    def test_four_posts_are_a_near_miss(self):
        analysis = analyze(posts((0, 10, 20, 30)))
        self.assertEqual(analysis["ip_results"], {})
        self.assertEqual(near_misses_of(analysis, "Web Login Brute Force"), [
            (EXTERNAL_IP, "4 of 5 posts to '/wp-login.php' answered like failed logins within 5 minutes"),
        ])

    def test_more_posts_are_counted_in_the_busiest_window(self):
        analysis = analyze(posts((0, 10, 20, 30, 40, 50, 60, 1000)))
        self.assertEqual(only_finding(analysis, EXTERNAL_IP, "Web Login Brute Force")["count"], 7)

    def test_the_window_includes_both_ends(self):
        inside = analyze(posts((0, 100, 200, 250, 300)))
        self.assertEqual(only_finding(inside, EXTERNAL_IP, "Web Login Brute Force")["count"], 5)
        outside = analyze(posts((0, 100, 200, 250, 301)))
        self.assertEqual(types_of(outside, EXTERNAL_IP), [])

    def test_the_threshold_can_be_changed(self):
        analysis = analyze(posts((0, 10, 20)), web_login_threshold=3)
        self.assertEqual(types_of(analysis, EXTERNAL_IP), ["Web Login Brute Force"])

    def test_only_failed_looking_answers_to_posts_count(self):
        lines = posts((0,), status=200) + posts((10,), status=401) + posts((20,), status=403)
        lines += posts((30, 40), status=302)                             # look like successes
        lines += posts((50,), status=404) + posts((60,), status=500)    # no answer of a login form
        lines += [web_line(70, EXTERNAL_IP, "/wp-login.php"), web_line(80, EXTERNAL_IP, "/wp-login.php")]
        # (The three failures and the redirect behind them are a Possible Web Login Success.)
        self.assertEqual(findings_of(analyze(lines), EXTERNAL_IP, "Web Login Brute Force"), [])

        lines += posts((90, 100), status=200)
        finding = only_finding(analyze(lines), EXTERNAL_IP, "Web Login Brute Force")
        self.assertEqual(finding["details"], (
            "5 posts to '/wp-login.php' answered like failed logins (status 200, 401, 403) within 5 minutes"))
        self.assertEqual(finding["statuses"], {"200": 3, "401": 1, "403": 1})
        self.assertEqual(finding["evidence"], [1, 2, 3, 10, 11])

    def test_every_post_to_xmlrpc_counts_and_the_finding_says_one_can_carry_many_guesses(self):
        lines = posts((0, 10, 20), target="/xmlrpc.php", status=200)
        lines += posts((30,), target="/xmlrpc.php", status=500) + posts((40,), target="/xmlrpc.php", status=302)
        finding = only_finding(analyze(lines), EXTERNAL_IP, "Web Login Brute Force")
        self.assertEqual(
            finding["details"],
            "5 posts to '/xmlrpc.php' within 5 minutes; one post can carry many password guesses",
        )
        self.assertEqual(finding["statuses"], {"200": 3, "302": 1, "500": 1})

        analysis = analyze(lines[:4])
        self.assertEqual(near_misses_of(analysis, "Web Login Brute Force"), [
            (EXTERNAL_IP, "4 of 5 posts to '/xmlrpc.php' within 5 minutes"),
        ])

    def test_spellings_of_one_page_are_counted_together_and_shown_as_first_logged(self):
        lines = posts((0,), target="/WP-Login.php") + posts((10,), target="/wp%2dlogin.php")
        lines += posts((20, 30), target="/wp-login.php/") + posts((40,), target="/wp-login.php?redirect_to=x")
        finding = only_finding(analyze(lines), EXTERNAL_IP, "Web Login Brute Force")
        self.assertEqual(finding["count"], 5)
        self.assertEqual(finding["path"], "/WP-Login.php")

    def test_two_pages_are_counted_apart(self):
        lines = posts((0, 10, 20), target="/wp-login.php") + posts((30, 40), target="/user/login")
        self.assertEqual(types_of(analyze(lines), EXTERNAL_IP), [])

    def test_two_sources_are_counted_apart(self):
        lines = posts((0, 10, 20), ip=EXTERNAL_IP) + posts((30, 40), ip=INTERNAL_IP)
        self.assertEqual(analyze(lines)["ip_results"], {})

    def test_a_long_path_is_cut_in_the_finding(self):
        target = "/" + "x" * 90 + "/login"
        finding = only_finding(analyze(posts((0, 10, 20, 30, 40), target=target)), EXTERNAL_IP, "Web Login Brute Force")
        self.assertEqual(finding["path"], target[:80] + "...")
        self.assertIn(f"posts to '{target[:80]}...' answered", finding["details"])

    def test_it_is_high_from_inside_and_from_outside(self):
        for ip in (EXTERNAL_IP, INTERNAL_IP):
            with self.subTest(ip=ip):
                finding = only_finding(analyze(posts((0, 10, 20, 30, 40), ip=ip)), ip, "Web Login Brute Force")
                self.assertEqual(finding["severity"], "HIGH")


class WebLoginPathTests(unittest.TestCase):
    def test_a_page_of_its_own_is_counted_only_when_named(self):
        lines = posts((0, 10, 20, 30, 40), target="/Portal/Auth")
        self.assertEqual(analyze(lines)["ip_results"], {})
        for given in ("/portal/auth", "/Portal/Auth/"):
            with self.subTest(given=given):
                finding = only_finding(analyze(lines, web_login_paths=(given,)), EXTERNAL_IP, "Web Login Brute Force")
                self.assertEqual(finding["path"], "/Portal/Auth")

    def test_the_command_line_flag_reaches_the_rules(self):
        log_text = "\n".join(posts((0, 10, 20, 30, 40), target="/portal/auth")) + "\n"
        path = helpers.write_temp_file(self, log_text.encode("utf-8"))
        rc, stdout, stderr = helpers.run_cli(["-l", str(path), "--json"])
        self.assertEqual((rc, stderr), (0, ""))
        self.assertEqual(json.loads(stdout)["results"], {})
        rc, stdout, stderr = helpers.run_cli(
            ["-l", str(path), "--json", "--web-login-path", "/other", "--web-login-path", "/PORTAL/auth/"])
        self.assertEqual((rc, stderr), (0, ""))
        findings = json.loads(stdout)["results"][EXTERNAL_IP]["findings"]
        self.assertEqual([finding["type"] for finding in findings], ["Web Login Brute Force"])
        # The paths are no threshold.
        self.assertNotIn("web_login_path", json.loads(stdout)["thresholds"])

    def test_the_flag_wants_a_path_that_starts_with_a_slash(self):
        for bad_value in ("portal/login", "", "/", "//"):
            with self.subTest(bad_value=bad_value):
                rc, stdout, stderr = helpers.run_cli(["-l", "sample_logs/auth.log", "--web-login-path", bad_value])
                self.assertEqual((rc, stdout), (2, ""))
                self.assertIn("--web-login-path", stderr)

    def test_the_argument_is_written_as_the_table_holds_it(self):
        self.assertEqual(helpers.cli.web_login_path_argument("/Portal/Login/"), "/portal/login")


class PossibleWebLoginSuccessTests(unittest.TestCase):
    maxDiff = None

    def test_three_failed_looking_answers_then_a_redirect(self):
        lines = posts((0, 10, 20)) + posts((30,), status=302)
        finding = only_finding(analyze(lines), EXTERNAL_IP, "Possible Web Login Success")
        self.assertEqual(finding["details"], (
            "A post to '/wp-login.php' was answered 302 after 3 answers that look like failed logins "
            "within 5 minutes: the login may have succeeded (inferred from status codes, the log cannot confirm it)"
        ))
        self.assertEqual((finding["severity"], finding["count"]), ("HIGH", 3))
        self.assertEqual(finding["mitre"], {"id": "T1078", "name": "Valid Accounts"})
        self.assertEqual((finding["users"], finding["evidence"]), ([], [1, 2, 3, 4]))

    def test_two_are_a_near_miss(self):
        analysis = analyze(posts((0, 10)) + posts((30,), status=303))
        self.assertEqual(analysis["ip_results"], {})
        self.assertEqual(near_misses_of(analysis, "Possible Web Login Success"), [
            (EXTERNAL_IP, "2 of 3 answers that look like failed logins, then a post to '/wp-login.php' answered 303"),
        ])

    def test_the_failures_must_be_within_the_window_before_the_success(self):
        inside = analyze(posts((0, 100, 200)) + posts((300,), status=302))
        self.assertEqual(types_of(inside, EXTERNAL_IP), ["Possible Web Login Success"])
        outside = analyze(posts((0, 100, 200)) + posts((301,), status=302))
        self.assertEqual(types_of(outside, EXTERNAL_IP), [])

    def test_at_the_same_instant_the_failed_looking_answer_comes_first(self):
        # The success is written first in the log, in the same second as the third failure.
        lines = posts((0, 10)) + posts((20,), status=302) + posts((20,))
        self.assertEqual(types_of(analyze(lines), EXTERNAL_IP), ["Possible Web Login Success"])

    def test_the_success_must_be_on_the_same_page_and_a_post(self):
        lines = posts((0, 10, 20)) + posts((30,), target="/login", status=302)
        lines.append(web_line(40, EXTERNAL_IP, "/wp-login.php", status=302))
        self.assertEqual(types_of(analyze(lines), EXTERNAL_IP), [])

    def test_never_for_xmlrpc(self):
        lines = posts((0, 10, 20, 30), target="/xmlrpc.php") + posts((40,), target="/xmlrpc.php", status=302)
        self.assertNotIn("Possible Web Login Success", types_of(analyze(lines), EXTERNAL_IP))

    def test_the_first_success_that_qualifies_is_reported(self):
        lines = posts((0, 10, 20)) + posts((30,), status=302) + posts((40, 50, 60, 70)) + posts((80,), status=303)
        finding = only_finding(analyze(lines), EXTERNAL_IP, "Possible Web Login Success")
        self.assertIn("was answered 302 after 3 answers", finding["details"])
        self.assertEqual(finding["evidence"], [1, 2, 3, 4])
        # The count is the most failed-looking answers before any success, for the sweep.
        self.assertEqual(finding["count"], 7)

    def test_it_is_high_also_from_an_internal_address(self):
        lines = posts((0, 10, 20), ip=INTERNAL_IP) + posts((30,), ip=INTERNAL_IP, status=302)
        finding = only_finding(analyze(lines), INTERNAL_IP, "Possible Web Login Success")
        self.assertEqual(finding["severity"], "HIGH")

    def test_with_a_threshold_of_one_the_sentence_is_singular(self):
        lines = posts((0,)) + posts((10,), status=302)
        analysis = analyze(lines, success_after_fail_threshold=1)
        finding = only_finding(analysis, EXTERNAL_IP, "Possible Web Login Success")
        self.assertIn("after 1 answer that looks like a failed login within", finding["details"])


def missing_pages(seconds_list, ip=EXTERNAL_IP, status=404, agent=helpers.BROWSER_AGENT) -> list:
    """Return one request for a different missing page per time in seconds_list: /page0.php, /page1.php, ..."""
    return [
        web_line(seconds, ip, f"/page{number}.php", status, agent=agent)
        for number, seconds in enumerate(seconds_list)
    ]


class WebScanningTests(unittest.TestCase):
    maxDiff = None

    def test_fifteen_different_missing_paths_within_five_minutes_fire(self):
        analysis = analyze(missing_pages(range(0, 150, 10)))
        finding = only_finding(analysis, EXTERNAL_IP, "Web Scanning")
        self.assertEqual(finding["details"], (
            "15 different paths answered 'not found', 'forbidden' or 'bad request' within 5 minutes, "
            "for example: /page0.php, /page1.php, /page2.php, /page3.php, /page4.php"
        ))
        self.assertEqual((finding["severity"], finding["count"]), ("MEDIUM", 15))
        self.assertEqual(finding["mitre"], {"id": "T1595.003", "name": "Active Scanning: Wordlist Scanning"})
        self.assertEqual(finding["sample_paths"], [f"/page{number}.php" for number in range(10)])
        self.assertEqual(finding["statuses"], {"404": 15})
        self.assertEqual(finding["evidence"], list(range(1, 16)))

    def test_fourteen_are_a_near_miss(self):
        analysis = analyze(missing_pages(range(0, 140, 10)))
        self.assertEqual(analysis["ip_results"], {})
        self.assertEqual(near_misses_of(analysis, "Web Scanning"), [
            (EXTERNAL_IP,
             "14 of 15 different paths answered 'not found', 'forbidden' or 'bad request' within 5 minutes"),
        ])

    def test_the_same_missing_path_again_and_again_is_one_path(self):
        lines = [web_line(second, EXTERNAL_IP, "/favicon.ico", 404) for second in range(0, 200, 10)]
        lines += [web_line(205, EXTERNAL_IP, "/FAVICON.ICO", 404), web_line(206, EXTERNAL_IP, "/favicon.ico/", 404)]
        analysis = analyze(lines)
        self.assertEqual((analysis["ip_results"], analysis["near_misses"]), ({}, []))

    def test_the_window_includes_both_ends(self):
        seconds = [0] + [300 - number for number in range(14)]
        self.assertEqual(types_of(analyze(missing_pages(seconds)), EXTERNAL_IP), ["Web Scanning"])
        seconds = [0] + [301 - number for number in range(14)]
        self.assertEqual(types_of(analyze(missing_pages(seconds)), EXTERNAL_IP), [])

    def test_only_bad_request_forbidden_and_not_found_count(self):
        lines = missing_pages(range(0, 50, 10), status=400) + [
            web_line(60 + number, EXTERNAL_IP, f"/forbidden{number}", 403) for number in range(5)
        ]
        lines += [web_line(70 + number, EXTERNAL_IP, f"/other{number}", 404) for number in range(5)]
        lines += [web_line(80 + number, EXTERNAL_IP, f"/fine{number}", 200) for number in range(5)]
        lines += [web_line(90 + number, EXTERNAL_IP, f"/broken{number}", 500) for number in range(5)]
        finding = only_finding(analyze(lines), EXTERNAL_IP, "Web Scanning")
        self.assertEqual(finding["count"], 15)
        self.assertEqual(finding["statuses"], {"400": 5, "403": 5, "404": 5})

    def test_from_an_internal_address_it_is_high(self):
        finding = only_finding(analyze(missing_pages(range(15), ip=INTERNAL_IP)), INTERNAL_IP, "Web Scanning")
        self.assertEqual(finding["severity"], "HIGH")

    def test_the_threshold_can_be_changed(self):
        analysis = analyze(missing_pages(range(3)), web_scan_threshold=3)
        self.assertEqual(types_of(analysis, EXTERNAL_IP), ["Web Scanning"])

    def test_a_percent_encoded_control_character_never_reaches_a_finding(self):
        lines = [web_line(number, EXTERNAL_IP, f"/%1b[31m{number}", 404) for number in range(15)]
        finding = only_finding(analyze(lines), EXTERNAL_IP, "Web Scanning")
        self.assertIn("/%1b[31m0", finding["details"])
        self.assertNotIn("\x1b", json.dumps(finding, ensure_ascii=False))


class SensitiveFileRequestTests(unittest.TestCase):
    maxDiff = None

    def test_one_request_for_dot_env_answered_404(self):
        finding = only_finding(analyze([web_line(0, EXTERNAL_IP, "/.env", 404)]), EXTERNAL_IP, "Sensitive File Request")
        self.assertEqual(finding["details"], "Requested 1 sensitive path (/.env); none was answered 200")
        self.assertEqual((finding["severity"], finding["count"]), ("MEDIUM", 1))
        self.assertEqual(finding["mitre"], {"id": "T1595.003", "name": "Active Scanning: Wordlist Scanning"})
        self.assertEqual((finding["paths"], finding["answered_200"]), (["/.env"], []))

    def test_a_file_answered_200_with_something_in_it_is_high(self):
        lines = [web_line(0, EXTERNAL_IP, "/.env", 404), web_line(10, EXTERNAL_IP, "/.git/config", 200, size="92")]
        finding = only_finding(analyze(lines), EXTERNAL_IP, "Sensitive File Request")
        self.assertEqual(
            finding["details"], "Requested 2 sensitive paths (/.env, /.git/config); 1 answered 200: /.git/config")
        self.assertEqual((finding["severity"], finding["answered_200"]), ("HIGH", ["/.git/config"]))

    def test_an_answer_200_with_nothing_in_it_does_not_count_as_answered(self):
        for size in ("0", "-"):
            with self.subTest(size=size):
                lines = [web_line(0, EXTERNAL_IP, "/.git/config", 200, size=size)]
                finding = only_finding(analyze(lines), EXTERNAL_IP, "Sensitive File Request")
                self.assertEqual((finding["severity"], finding["answered_200"]), ("MEDIUM", []))

    def test_from_an_internal_address_it_is_high(self):
        finding = only_finding(analyze([web_line(0, INTERNAL_IP, "/.env", 404)]), INTERNAL_IP, "Sensitive File Request")
        self.assertEqual(finding["severity"], "HIGH")

    def test_the_count_is_requests_and_the_sentence_counts_different_paths(self):
        lines = [web_line(second, EXTERNAL_IP, path, 404) for second, path in (
            (0, "/.env"), (10, "/.ENV"), (20, "/.env/"), (30, "/a/.git/HEAD"), (40, "/b/.env.bak"),
            (50, "/c/.env.local"), (60, "/d/.env.prod"), (70, "/e/id_rsa"),
        )]
        finding = only_finding(analyze(lines), EXTERNAL_IP, "Sensitive File Request")
        self.assertEqual(finding["count"], 8)
        self.assertEqual(finding["details"], (
            "Requested 6 sensitive paths (/.env, /a/.git/HEAD, /b/.env.bak, /c/.env.local, /d/.env.prod); "
            "none was answered 200"
        ))
        self.assertEqual(len(finding["paths"]), 6)

    def test_the_paths_answered_200_are_written_out_like_the_others_five_at_most(self):
        paths = ["/.env", "/a/.env", "/b/.env", "/c/.env", "/d/.env", "/e/.env", "/f/.env"]
        lines = [web_line(second * 10, EXTERNAL_IP, path, 200) for second, path in enumerate(paths)]
        finding = only_finding(analyze(lines), EXTERNAL_IP, "Sensitive File Request")
        self.assertEqual(finding["details"], (
            "Requested 7 sensitive paths (/.env, /a/.env, /b/.env, /c/.env, /d/.env); "
            "7 answered 200: /.env, /a/.env, /b/.env, /c/.env, /d/.env"
        ))
        self.assertEqual(finding["answered_200"], paths)

    def test_which_paths_are_sensitive(self):
        sensitive = [
            "/.env", "/app/.env", "/.env.production", "/.ENV.local", "/%2eenv", "/.git/config", "/x/.svn/entries",
            "/home/.ssh/authorized_keys", "/.aws/credentials", "/root/.aws/credentials", "/id_rsa", "/x/id_rsa",
            "/.htpasswd", "/phpinfo.php", "/server-status", "/wp-config.php.bak", "/wp-config.php~",
            "/blog/wp-config.php.swp", "/wp-config.php.old", "/wp-config.php.save", "/wp-config.php.txt",
            "/backup.sql", "/dump.zip", "/database.tar.gz", "/db.gz", "/old/backup.zip",
        ]
        not_sensitive = [
            "/", "/index.html", "/environment", "/.envy", "/my.env", "/.git", "/.git/", "/.ssh", "/.aws",
            "/.aws/config", "/credentials", "/id_rsa.pub", "/phpinfo", "/wp-config.php", "/wp-config.php.gz",
            "/backup", "/backup.sql.txt", "/mybackup.sql", "/db.tar", "/server-status-page",
        ]
        for path in sensitive:
            with self.subTest(path=path):
                self.assertTrue(webrules.is_sensitive_path(webrules.matching_form(path)))
        for path in not_sensitive:
            with self.subTest(path=path):
                self.assertFalse(webrules.is_sensitive_path(webrules.matching_form(path)))

    def test_a_percent_encoded_control_character_never_reaches_a_finding(self):
        analysis = analyze([web_line(0, EXTERNAL_IP, "/.env.%1b", 404)])
        finding = only_finding(analysis, EXTERNAL_IP, "Sensitive File Request")
        self.assertEqual(finding["paths"], ["/.env.%1b"])
        self.assertNotIn("\x1b", json.dumps(finding, ensure_ascii=False))

    def test_it_gives_no_near_miss(self):
        self.assertEqual(analyze([web_line(0, EXTERNAL_IP, "/.env", 404)])["near_misses"], [])


class ScannerToolSeenTests(unittest.TestCase):
    maxDiff = None

    def test_a_nikto_user_agent(self):
        agent = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000003)"
        finding = only_finding(analyze([web_line(0, EXTERNAL_IP, "/", 404, agent=agent)]), EXTERNAL_IP,
                               "Scanner Tool Seen")
        self.assertEqual(finding["details"], "User agent names a scanning tool (nikto) on 1 request")
        self.assertEqual((finding["severity"], finding["count"], finding["tools"]), ("MEDIUM", 1, ["nikto"]))
        self.assertEqual(finding["mitre"], {"id": "T1595.002", "name": "Active Scanning: Vulnerability Scanning"})

    def test_several_tools_in_any_letter_case_are_named_sorted(self):
        lines = [
            web_line(0, EXTERNAL_IP, "/", agent="sqlmap/1.8.2#stable (https://sqlmap.org)"),
            web_line(10, EXTERNAL_IP, "/a", agent="Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org)"),
            web_line(20, EXTERNAL_IP, "/b", agent=helpers.BROWSER_AGENT),
            web_line(30, EXTERNAL_IP, "/c", agent="SQLMAP"),
        ]
        finding = only_finding(analyze(lines), EXTERNAL_IP, "Scanner Tool Seen")
        self.assertEqual(
            finding["details"], "User agent names a scanning tool (nmap scripting engine, sqlmap) on 3 requests")
        self.assertEqual(finding["evidence"], [1, 2, 4])

    def test_every_tool_of_the_list_is_recognised(self):
        for tool in webrules.SCANNER_TOOLS:
            with self.subTest(tool=tool):
                self.assertEqual(webrules.scanner_tools_in(f"x {tool.upper()}/1.0"), [tool])

    def test_from_an_internal_address_it_is_high(self):
        lines = [web_line(0, INTERNAL_IP, "/", agent="Nuclei - Open-source project (github.com/projectdiscovery)")]
        self.assertEqual(only_finding(analyze(lines), INTERNAL_IP, "Scanner Tool Seen")["severity"], "HIGH")

    def test_an_ordinary_browser_is_no_scanner(self):
        self.assertEqual(analyze([web_line(0, EXTERNAL_IP, "/")])["ip_results"], {})


class WebFindingShapeTests(unittest.TestCase):
    def test_every_web_finding_has_the_keys_of_every_finding_then_the_extras_of_its_rule(self):
        lines = posts((0, 10, 20, 30, 40)) + posts((50,), status=302)
        lines += [web_line(60, EXTERNAL_IP, "/.env", 404, agent="nikto")]
        lines += missing_pages(range(70, 85))
        findings = analyze(lines)["ip_results"][EXTERNAL_IP]["findings"]
        common = [
            "type", "severity", "details", "mitre", "hosts", "users",
            "count", "first_seen", "last_seen", "evidence", "evidence_total",
        ]
        extras_by_type = {
            "Web Login Brute Force": ["path", "statuses"],
            "Web Scanning": ["sample_paths", "statuses"],
            "Sensitive File Request": ["paths", "answered_200"],
            "Scanner Tool Seen": ["tools"],
        }
        self.assertEqual(sorted(finding["type"] for finding in findings), sorted(webrules.WEB_RULES))
        for finding in findings:
            with self.subTest(finding_type=finding["type"]):
                self.assertEqual(list(finding), common + extras_by_type.get(finding["type"], []))
                self.assertEqual((finding["hosts"], finding["users"]), (["web"], []))


class IocMatchOfWebRequestsTests(unittest.TestCase):
    maxDiff = None

    def test_web_requests_are_counted_apart_from_logins(self):
        lines = [ssh_fail(0, EXTERNAL_IP, "admin"), ssh_ok(10, EXTERNAL_IP, "admin")]
        lines += [web_line(seconds, EXTERNAL_IP, "/") for seconds in (20, 30, 40)]
        finding = only_finding(analyze(lines, [EXTERNAL_IP]), EXTERNAL_IP, "IOC Match")
        self.assertEqual(finding["details"], (
            f"Address is on the IOC list (entry {EXTERNAL_IP}): 2 login events, 1 successful; "
            "3 web requests; hosts: server, web"
        ))
        self.assertEqual((finding["severity"], finding["count"]), ("CRITICAL", 5))
        self.assertEqual(finding["evidence"], [1, 2, 3, 4, 5])

    def test_an_address_seen_only_in_web_requests(self):
        # Even a login page that answers with a redirect is no login the log confirms: HIGH, not CRITICAL.
        lines = posts((0, 10, 20)) + posts((30,), status=302)
        finding = only_finding(analyze(lines, ["203.0.113.0/24"]), EXTERNAL_IP, "IOC Match")
        self.assertEqual(finding["details"], (
            "Address is on the IOC list (entry 203.0.113.0/24): 0 login events, 0 successful; "
            "4 web requests; hosts: web"
        ))
        self.assertEqual((finding["severity"], finding["count"], finding["users"]), ("HIGH", 4, []))

    def test_one_web_request_is_written_in_the_singular(self):
        finding = only_finding(analyze([web_line(0, EXTERNAL_IP)], [EXTERNAL_IP]), EXTERNAL_IP, "IOC Match")
        self.assertIn(": 0 login events, 0 successful; 1 web request; hosts: web", finding["details"])

    def test_without_web_requests_the_sentence_is_as_before(self):
        analysis = analyze([ssh_fail(0, EXTERNAL_IP, "admin")], [EXTERNAL_IP])
        self.assertEqual(
            only_finding(analysis, EXTERNAL_IP, "IOC Match")["details"],
            f"Address is on the IOC list (entry {EXTERNAL_IP}): 1 login event, 0 successful; hosts: server",
        )


class WebSweepTests(unittest.TestCase):
    def test_the_three_counting_rules_are_in_the_sweep_behind_the_others(self):
        sweep = analyze([])["sweep"]
        self.assertEqual(list(sweep), [
            "Brute Force", "Password Spraying", "Multi-Host Targeting", "Suspicious Login Success",
            "Distributed Brute Force", "Web Login Brute Force", "Web Scanning", "Possible Web Login Success",
        ])
        self.assertEqual(
            [(sweep[rule]["flag"], sweep[rule]["current"]) for rule in list(sweep)[5:]],
            [("--web-login-threshold", 5), ("--web-scan-threshold", 15), ("--success-after-fail-threshold", 3)],
        )

    def test_each_source_counts_once_with_its_largest_count(self):
        # Two sources post to the login page: 6 times and 2 times. The first
        # also tries a second page 3 times; only its larger count counts.
        lines = posts(range(0, 60, 10)) + posts((100, 110, 120), target="/login")
        lines += posts((0, 10), ip=INTERNAL_IP)
        sweep = analyze(lines)["sweep"]["Web Login Brute Force"]
        flagged = {step["threshold"]: step["flagged"] for step in sweep["steps"]}
        self.assertEqual(flagged, {1: 2, 2: 2, 3: 1, 4: 1, 5: 1, 6: 1, 7: 0})

    def test_scanning_and_a_success_after_failures_are_swept(self):
        lines = missing_pages(range(0, 40, 2)) + posts((100, 110)) + posts((120,), status=302)
        sweep = analyze(lines)["sweep"]
        scanning = {step["threshold"]: step["flagged"] for step in sweep["Web Scanning"]["steps"]}
        self.assertEqual((scanning[20], scanning[21]), (1, 0))
        success = {step["threshold"]: step["flagged"] for step in sweep["Possible Web Login Success"]["steps"]}
        self.assertEqual(success, {1: 1, 2: 1, 3: 0, 4: 0})


class WebSpeedTests(unittest.TestCase):
    """
    Web logs are large. Reading and analysing must grow with the number of lines, never with its square.

    200,000 lines from 5,000 addresses took about 5 seconds to read and 1 to
    analyse on the machine this was written on (Python 3.14, and a little
    more on 3.10). The limit of 30 seconds leaves room for a slower machine
    and still fails at once if a loop ever goes quadratic.
    """

    def test_200000_web_lines_from_5000_addresses(self):
        lines = []
        for number in range(200000):
            address_number = number % 5000
            address = f"10.{address_number // 250}.{address_number % 250}.1"
            seconds = number // 40
            # Every address gets every kind of request in turn.
            kind = (number // 5000) % 4
            if kind == 0:
                lines.append(web_line(seconds, address, f"/page{number % 97}.html"))
            elif kind == 1:
                lines.append(web_line(seconds, address, f"/missing{number % 31}", 404))
            elif kind == 2:
                lines.append(web_post(seconds, address))
            else:
                lines.append(web_line(seconds, address, "/.env", 404, agent="nikto/2.5.0"))

        started = time.perf_counter()
        events = helpers.parsing.parse_logs(lines, assume_year=2026)
        analysis = detection.analyze_events(events)
        elapsed = time.perf_counter() - started

        self.assertEqual(len(events), 200000)
        self.assertEqual(len(analysis["ip_results"]), 5000)
        self.assertLess(elapsed, 30)


class RuleOrderTests(unittest.TestCase):
    def test_the_order_of_the_rules_inside_one_source(self):
        self.assertEqual(detection.RULE_ORDER, [
            "IOC Match", "Suspicious Login Success", "Possible Web Login Success", "Brute Force",
            "Slow Brute Force", "Web Login Brute Force", "Password Spraying", "Multi-Host Targeting",
            "Log Injection Attempt", "Sensitive File Request", "Web Scanning", "Scanner Tool Seen",
            "Distributed Brute Force",
        ])
        self.assertEqual(sorted(detection.MITRE_ATTACK), sorted(detection.RULE_ORDER))

    def test_equally_severe_web_findings_come_in_rule_order(self):
        # All four are HIGH from an internal address.
        lines = [web_line(0, INTERNAL_IP, "/.env", 404, agent="sqlmap/1.8")]
        lines += missing_pages(range(10, 25), ip=INTERNAL_IP)
        lines += posts((30, 40, 50, 60, 70), ip=INTERNAL_IP) + posts((80,), ip=INTERNAL_IP, status=302)
        self.assertEqual(types_of(analyze(lines, [INTERNAL_IP]), INTERNAL_IP), [
            "IOC Match", "Possible Web Login Success", "Web Login Brute Force",
            "Sensitive File Request", "Web Scanning", "Scanner Tool Seen",
        ])


class KindsStayApartTests(unittest.TestCase):
    """No web event reaches a login rule, and no login event reaches a web rule."""

    def test_ssh_failures_and_web_posts_from_one_source_are_counted_apart(self):
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30)]
        lines += posts((5, 15, 25, 35))
        analysis = analyze(lines)
        self.assertEqual(analysis["ip_results"], {})
        self.assertEqual(
            sorted(near_miss["type"] for near_miss in analysis["near_misses"]),
            ["Brute Force", "Web Login Brute Force"],
        )

    def test_an_ssh_login_is_no_success_after_web_failures_and_the_other_way_round(self):
        lines = posts((0, 10, 20)) + [ssh_ok(30, EXTERNAL_IP, "admin")]
        self.assertEqual(analyze(lines)["ip_results"], {})
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20)] + posts((30,), status=302)
        self.assertEqual(analyze(lines)["ip_results"], {})

    def test_findings_of_both_kinds_for_one_source_in_rule_order(self):
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30, 40)]
        lines += posts((5, 15, 25, 35, 45)) + posts((50,), status=302)
        self.assertEqual(types_of(analyze(lines), EXTERNAL_IP), [
            "Possible Web Login Success", "Brute Force", "Web Login Brute Force",
        ])


if __name__ == "__main__":
    unittest.main()
