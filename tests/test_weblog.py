"""
The reader of web server access logs (src/weblog.py), and how parse_logs and
analyze() count its lines.

The client writes the request line, the referer and the user agent, and an
attacker can put anything into them. Most tests here are about that: the
status and the size are found by their place in the line, never by searching
the client's text, and a line that does not fit is not read in part.

Run from the leonis/ folder:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import locale
import time
import unittest
from datetime import datetime

import helpers
from helpers import detection, parsing, weblog, web_line

# The example line of the format notes: a POST to the WordPress login page.
EXAMPLE_LINE = (
    '198.51.100.23 - - [12/Dec/2026:10:15:32 +0000] "POST /wp-login.php HTTP/1.1" 200 4512 '
    '"https://shop.example.test/wp-login.php" "Mozilla/5.0 (X11; Linux x86_64)"'
)

# The front of a line, up to the opening quote of the request.
FRONT = '203.0.113.9 - - [12/Dec/2026:10:15:32 +0000] "'


def read(line: str) -> dict | None:
    """Read one line with the web reader alone."""
    return weblog.web_event_from_line(line)


def read_with_parse_logs(lines: list) -> tuple:
    """Read lines with parse_logs as the command line does. Returns (events, the messages about skipped lines)."""
    skipped = []
    events = parsing.parse_logs(lines, skipped.append, assume_year=2026)
    return events, skipped


class WebLineTests(unittest.TestCase):
    maxDiff = None

    def test_the_example_line_gives_this_event(self):
        events, skipped = read_with_parse_logs([EXAMPLE_LINE])
        self.assertEqual(skipped, [])
        self.assertEqual(events, [{
            "kind": "web",
            "timestamp": "12/Dec/2026:10:15:32 +0000",
            "parsed_time": datetime(2026, 12, 12, 10, 15, 32),
            "ip": "198.51.100.23",
            "ip_context": "external",
            "host": "web",
            "service": "http",
            "log_type": "web",
            "method": "POST",
            "path": "/wp-login.php",
            "query": "",
            "status_code": 200,
            "size": 4512,
            "referer": "https://shop.example.test/wp-login.php",
            "user_agent": "Mozilla/5.0 (X11; Linux x86_64)",
            "remote_user": None,
            "line_no": 1,
        }])

    def test_a_web_event_has_none_of_the_keys_of_a_login(self):
        event = read(EXAMPLE_LINE)
        for key in ("status", "username", "auth_method"):
            with self.subTest(key=key):
                self.assertNotIn(key, event)

    def test_the_query_is_kept_apart_from_the_path(self):
        event = read(web_line(0, "203.0.113.9", "/search?q=a?b&page=2"))
        self.assertEqual((event["path"], event["query"]), ("/search", "q=a?b&page=2"))

    def test_the_common_format_has_no_referer_and_no_user_agent(self):
        event = read('203.0.113.9 - - [12/Dec/2026:10:15:32 +0000] "GET /index.html HTTP/1.0" 200 2326')
        self.assertEqual((event["status_code"], event["size"]), (200, 2326))
        self.assertEqual((event["referer"], event["user_agent"]), ("", ""))

    def test_a_size_of_dash_means_nothing_was_sent(self):
        self.assertIsNone(read(web_line(0, "203.0.113.9", size="-"))["size"])
        self.assertEqual(read(web_line(0, "203.0.113.9", size="0"))["size"], 0)

    def test_a_dash_as_referer_or_user_agent_is_kept_as_logged(self):
        event = read(web_line(0, "203.0.113.9", referer="-", agent="-"))
        self.assertEqual((event["referer"], event["user_agent"]), ("-", "-"))

    def test_the_user_name_of_basic_authentication(self):
        line = '203.0.113.9 - alice [12/Dec/2026:10:15:32 +0000] "GET /private/ HTTP/1.1" 401 381 "-" "curl/8.5.0"'
        self.assertEqual(read(line)["remote_user"], "alice")
        self.assertIsNone(read(EXAMPLE_LINE)["remote_user"])

    def test_a_user_name_with_a_space_makes_the_line_unrecognised(self):
        # The fields are cut at spaces. Such a line is not read at all rather than read wrongly.
        line = '203.0.113.9 - alice smith [12/Dec/2026:10:15:32 +0000] "GET / HTTP/1.1" 401 381 "-" "curl/8.5.0"'
        events, skipped = read_with_parse_logs([line])
        self.assertEqual((events, skipped), ([], [f"[!] Unsupported log line skipped: {line}"]))

    def test_an_ipv6_client_address_in_its_standard_spelling(self):
        event = read(web_line(0, "2001:DB8:0:0:0:0:0:7"))
        self.assertEqual((event["ip"], event["ip_context"]), ("2001:db8::7", "external"))
        event = read(web_line(0, "::ffff:10.0.0.5"))
        self.assertEqual((event["ip"], event["ip_context"]), ("10.0.0.5", "internal"))

    def test_a_host_name_in_place_of_the_address_is_kept_as_text(self):
        event = read(web_line(0, "crawler.example.test"))
        self.assertEqual((event["ip"], event["ip_context"]), ("crawler.example.test", "unknown"))

    def test_a_method_in_small_letters_is_written_in_capitals(self):
        self.assertEqual(read(web_line(0, "203.0.113.9", method="post"))["method"], "POST")


class RequestLineTests(unittest.TestCase):
    """Scanners send request lines that are not requests. The line is still a web request, with method None."""

    def test_an_empty_request(self):
        event = read(FRONT + '-" 400 0 "-" "-"')
        self.assertEqual((event["method"], event["path"], event["query"], event["status_code"]), (None, "-", "", 400))

    def test_binary_garbage_in_the_request(self):
        # nginx writes bytes it cannot print as \xXX, so the line itself stays readable.
        event = read(FRONT + '\\x16\\x03\\x01\\x00\\xA5\\x01" 400 157 "-" "-"')
        garbage = "\\x16\\x03\\x01\\x00\\xA5\\x01"
        self.assertEqual((event["method"], event["path"], event["status_code"]), (None, garbage, 400))

    def test_a_request_without_a_protocol(self):
        event = read(FRONT + 'GET /" 400 157 "-" "-"')
        self.assertEqual((event["method"], event["path"]), (None, "GET /"))

    def test_a_question_mark_in_a_request_that_is_not_one_starts_no_query(self):
        # The whole text is the path, so "GET /a?b=1" and "GET /a?b=2" stay two different paths.
        event = read(FRONT + 'GET /a?b=1" 400 157 "-" "-"')
        self.assertEqual((event["method"], event["path"], event["query"]), (None, "GET /a?b=1", ""))

    def test_a_target_with_a_space(self):
        event = read(FRONT + 'GET /a b HTTP/1.1" 400 157 "-" "-"')
        self.assertEqual((event["method"], event["path"]), (None, "GET /a b HTTP/1.1"))

    def test_an_empty_part_makes_the_request_line_not_one(self):
        # Two spaces in a row, or a space at either end, leave an empty part.
        # "GET  HTTP/1.1" has three parts, but its target is empty.
        for request in ("GET  / HTTP/1.1", " GET / HTTP/1.1", "GET / HTTP/1.1 ", "GET  HTTP/1.1"):
            with self.subTest(request=request):
                event = read(FRONT + request + '" 400 157 "-" "-"')
                self.assertEqual((event["method"], event["path"], event["query"]), (None, request, ""))


class ClientTextTests(unittest.TestCase):
    """The request line, the referer and the user agent are written by the client."""

    maxDiff = None

    def test_both_servers_ways_of_writing_a_quote(self):
        # Apache writes a quote inside a field as \", nginx as \x22.
        for quote in ('\\"', "\\x22"):
            with self.subTest(quote=quote):
                line = (
                    f'{FRONT}GET /say{quote}hi{quote} HTTP/1.1" 404 153 '
                    f'"-" "Agent {quote}quoted{quote}"'
                )
                event = read(line)
                self.assertEqual(event["path"], f"/say{quote}hi{quote}")
                self.assertEqual(event["user_agent"], f"Agent {quote}quoted{quote}")
                self.assertEqual(event["status_code"], 404)

    def test_text_shaped_like_status_and_size_in_the_request_is_not_taken_for_them(self):
        # The client asks for a path that holds  " 200 512 "  so that a careless
        # reader takes 200 for the status. The status is taken by its place.
        for quote in ('\\"', "\\x22"):
            with self.subTest(quote=quote):
                line = f'{FRONT}GET /x{quote} 200 512 {quote}y HTTP/1.1" 404 0 "-" "-"'
                event = read(line)
                self.assertEqual((event["status_code"], event["size"]), (404, 0))
                # A target with spaces is no proper request line: the whole text is kept as the path.
                self.assertEqual((event["method"], event["path"]), (None, f"GET /x{quote} 200 512 {quote}y HTTP/1.1"))

    def test_an_unescaped_quote_makes_the_line_unrecognised(self):
        # No server writes this. Read from the left, the line does not fit,
        # so it is not read at all, not read with the forged status.
        line = f'{FRONT}GET /x" 200 512 "y HTTP/1.1" 404 0 "-" "-"'
        self.assertIsNone(read(line))

    def test_referer_and_user_agent_with_spaces_brackets_and_quotes(self):
        line = (
            f'{FRONT}GET / HTTP/1.1" 200 512 '
            '"https://a.example.test/?q=[1] 2 \\"x\\"" '
            '"Mozilla/5.0 (Windows NT 10.0) [FB_IAB] \\"quoted\\" 200 512"'
        )
        event = read(line)
        self.assertEqual(event["referer"], 'https://a.example.test/?q=[1] 2 \\"x\\"')
        self.assertEqual(event["user_agent"], 'Mozilla/5.0 (Windows NT 10.0) [FB_IAB] \\"quoted\\" 200 512')
        self.assertEqual((event["status_code"], event["size"]), (200, 512))

    def test_a_backslash_at_the_end_of_a_field_is_escaped_by_the_server(self):
        # Apache writes a backslash as \\, so \\" is a backslash and then the end of the field.
        event = read(f'{FRONT}GET /a\\\\ HTTP/1.1" 404 0 "-" "x\\\\"')
        self.assertEqual((event["path"], event["user_agent"]), ("/a\\\\", "x\\\\"))

    def test_a_percent_encoded_control_character_stays_as_logged(self):
        # %1b is the escape character once decoded. The event keeps the text as logged.
        event = read(web_line(0, "203.0.113.9", "/%1b%5b2J?x=%07", status=404))
        self.assertEqual((event["path"], event["query"]), ("/%1b%5b2J", "x=%07"))

    def test_control_characters_are_replaced_in_every_text(self):
        # A server that does not escape them (Apache can be set up that way).
        line = (
            '203.0.113.9 - bob\x1b [12/Dec/2026:10:15:32 +0000] "GET /a\x07b?c\x00 HTTP/1.1" 200 1 '
            '"ref\x1b[2J" "agent\x7f"'
        )
        event = read(line)
        self.assertEqual(
            (event["remote_user"], event["path"], event["query"], event["referer"], event["user_agent"]),
            ("bob?", "/a?b", "c?", "ref?[2J", "agent?"),
        )

    def test_the_second_block_of_control_characters_and_the_separators_are_replaced_too(self):
        # U+0080 to U+009F and the two line separators U+2028 and U+2029
        # (see parsing.replace_control_characters).
        line = (
            '203.0.113.9 - bob\u0085 [12/Dec/2026:10:15:32 +0000] "GET /a\u009bb?c\u2028 HTTP/1.1" 200 1 '
            '"ref\u2029" "agent\u009b31m"'
        )
        event = read(line)
        self.assertEqual(
            (event["remote_user"], event["path"], event["query"], event["referer"], event["user_agent"]),
            ("bob?", "/a?b", "c?", "ref?", "agent?31m"),
        )

    def test_a_line_of_one_mebibyte_is_read_quickly(self):
        # A hostile line: one huge request field full of backslashes and
        # quotes, then the same with no closing quote at all. Each character
        # is looked at once, so either answer comes at once.
        filler = ('a\\"' * 350000)[:1024 * 1024]
        lines = [
            f'{FRONT}GET /{filler} HTTP/1.1" 404 0 "-" "{filler}"',
            f'{FRONT}GET /{filler}',
            f'{FRONT}GET / HTTP/1.1" 200 0 "-" "{"a" * (1024 * 1024)}" trailing',
        ]
        started = time.perf_counter()
        results = [read(line) for line in lines]
        elapsed = time.perf_counter() - started
        self.assertEqual(results[0]["status_code"], 404)
        self.assertEqual(results[1:], [None, None])
        self.assertLess(elapsed, 3.0)


class NotAWebLineTests(unittest.TestCase):
    def test_lines_that_do_not_fit_are_not_read_in_part(self):
        good = web_line(0, "203.0.113.9")
        self.assertIsNotNone(read(good))
        not_web_lines = {
            "no identd field": '203.0.113.9 - [10/Jul/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-"',
            "no bracket": '203.0.113.9 - - 10/Jul/2026:08:00:00 +0000 "GET / HTTP/1.1" 200 5 "-" "-"',
            "a month that does not exist": good.replace("/Jul/", "/Jux/"),
            "a month in small letters": good.replace("/Jul/", "/jul/"),
            "day 32": good.replace("[10/Jul", "[32/Jul"),
            "a zone of 24 hours": good.replace("+0000", "+2400"),
            "a time without a zone": good.replace(" +0000]", "]"),
            "status 600": good.replace('" 200 512', '" 600 512'),
            "status 099": good.replace('" 200 512', '" 099 512'),
            "status of two digits": good.replace('" 200 512', '" 20 512'),
            "a size that is not a number": good.replace(" 512 ", " 5x2 "),
            "a size of 21 digits": good.replace(" 512 ", " " + "9" * 21 + " "),
            "no size": good.replace(" 512 ", " "),
            "no closing quote on the user agent": good[:-1],
            "text behind the user agent": good + " extra",
            "only the referer": good.rsplit(' "', 1)[0],
            "an empty line": "",
        }
        for reason, line in not_web_lines.items():
            with self.subTest(reason=reason):
                self.assertIsNone(read(line))

    def test_an_sshd_line_and_a_windows_record_are_not_web_lines(self):
        self.assertIsNone(read(helpers.ssh_fail(0, "203.0.113.9", "admin")))
        self.assertIsNone(read(helpers.win_fail(0, "203.0.113.9", "admin")))


class AccessTimeTests(unittest.TestCase):
    def test_every_month_name(self):
        for number, name in enumerate(helpers.MONTH_NAMES, start=1):
            with self.subTest(month=name):
                self.assertEqual(weblog.read_access_time(f"05/{name}/2026:07:08:09 +0000"),
                                 datetime(2026, number, 5, 7, 8, 9))

    def test_every_month_name_under_another_language_setting(self):
        # Python's strptime("%b") would read month names in the language of
        # the machine. The tool's own table does not care.
        for name in ("de_DE.UTF-8", "fr_FR.UTF-8", "de_DE", "fr_FR"):
            try:
                previous = locale.setlocale(locale.LC_TIME)
                locale.setlocale(locale.LC_TIME, name)
            except locale.Error:
                continue
            self.addCleanup(locale.setlocale, locale.LC_TIME, previous)
            break
        else:
            self.skipTest("no German or French language setting on this machine")
        for number, name in enumerate(helpers.MONTH_NAMES, start=1):
            with self.subTest(month=name):
                self.assertEqual(weblog.read_access_time(f"05/{name}/2026:07:08:09 +0000"),
                                 datetime(2026, number, 5, 7, 8, 9))

    def test_a_zone_offset_is_converted_to_utc_and_may_change_the_date(self):
        self.assertEqual(weblog.read_access_time("01/Jan/2027:01:30:00 +0200"), datetime(2026, 12, 31, 23, 30))
        self.assertEqual(weblog.read_access_time("31/Dec/2026:22:00:00 -0500"), datetime(2027, 1, 1, 3, 0))
        self.assertEqual(weblog.read_access_time("29/Feb/2028:12:00:00 +0530"), datetime(2028, 2, 29, 6, 30))

    def test_a_date_that_does_not_exist(self):
        self.assertIsNone(weblog.read_access_time("29/Feb/2026:12:00:00 +0000"))
        self.assertIsNone(weblog.read_access_time("10/Jul/2026:24:00:00 +0000"))


class MixedLogTests(unittest.TestCase):
    """A file with SSH lines, Windows records and web requests together."""

    LINES = [
        helpers.ssh_fail(0, "203.0.113.5", "admin"),
        web_line(5, "198.51.100.23"),
        helpers.win_fail(10, "203.0.113.5", "Administrator"),
        "Jul 10 08:00:15 server CRON[999]: (root) CMD (run-parts /etc/cron.hourly)",
        web_line(20, "198.51.100.23", "/favicon.ico", status=404),
        web_line(25, "2001:db8::7", "/"),
        "not a log line at all",
    ]

    def test_each_line_is_read_by_its_own_reader(self):
        events, skipped = read_with_parse_logs(self.LINES)
        self.assertEqual(
            [(event["kind"], event["log_type"], event["line_no"]) for event in events],
            [("login", "ssh", 1), ("web", "web", 2), ("login", "windows", 3), ("web", "web", 5), ("web", "web", 6)],
        )
        self.assertEqual(len(skipped), 2)

    def test_the_header_counts_add_up(self):
        path = helpers.write_temp_file(self, ("\n".join(self.LINES) + "\n").encode("utf-8"))
        analysis = detection.analyze(path, assume_year=2026)
        self.assertEqual(analysis["input"], {
            "unit": "line",
            "read": 7,
            "events": 2,
            "web_requests": 3,
            "not_recognised": 2,
            "ioc_rejected": [],
        })
        counts = analysis["input"]
        self.assertEqual(counts["events"] + counts["web_requests"] + counts["not_recognised"], counts["read"])
        report = helpers.reporting.text_report(analysis)
        self.assertIn("\nInput: 7 lines read, 3 web requests, 2 login events, 2 lines not recognised\n", report)

    def test_web_requests_alone_are_not_counted_as_login_events(self):
        path = helpers.write_temp_file(self, (web_line(0, "198.51.100.23") + "\n").encode("utf-8"))
        analysis = detection.analyze(path)
        self.assertEqual((analysis["input"]["events"], analysis["input"]["web_requests"]), (0, 1))


if __name__ == "__main__":
    unittest.main()
