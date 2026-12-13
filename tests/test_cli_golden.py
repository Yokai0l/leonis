"""
The command line, checked from the outside.

GoldenTests runs the real script for every case in update_golden.GOLDEN_CASES and
compares what it prints, its exit code and any --output file with the files saved
in tests/golden/. These tests fail on any visible change: a reworded message, a
different severity, a different exit code, a missing newline.

CommandLineTests holds the few command-line checks that need no saved file.

Run from the leonis/ folder:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import inspect
import json
import os
import re
import tempfile
import unittest
from pathlib import Path

import helpers
import update_golden as golden

NO_EVTX_LIBRARY_NEEDED = "python-evtx is installed here, so the 'library is missing' message cannot appear"

# What the help page (-h) says today. The title stands between the usage lines
# (which end with the last flag) and the list of options (which starts with -h).
HELP_PAGE_TITLE = "Leonis: reads login and web server logs and reports what looks like an attack"
HELP_PAGE_BEFORE_TITLE = "[--no-banner]"
HELP_PAGE_AFTER_TITLE = "options: -h, --help show this help message and exit"

# Then every flag in the order of the page: its short form if it has one (the
# flag's line then starts with it), the flag as the page writes it together
# with the name of its value, and its sentence. A new flag is a new row here.
HELP_PAGE_FLAGS = [
    ("-l", "--log LOG",
     "Path to the log file: SSH, Windows logons (JSON lines or .evtx), web access log, or a mix"),
    ("-i", "--ioc IOC", "Path to IOC IP list file"),
    (None, "--bf-threshold BF_THRESHOLD",
     "Failed login threshold for brute force detection within the time window (default: 5)"),
    (None, "--spray-threshold SPRAY_THRESHOLD",
     "Unique username threshold for password spraying detection (default: 3)"),
    (None, "--success-after-fail-threshold SUCCESS_AFTER_FAIL_THRESHOLD",
     "Failed login threshold before a success is considered suspicious (default: 3)"),
    (None, "--time-window-minutes TIME_WINDOW_MINUTES",
     "Time window in minutes for bursty brute force, spraying and success-after-fail correlation (default: 5)"),
    (None, "--multi-host-threshold MULTI_HOST_THRESHOLD",
     "Hosts with failed logins from one source within the time window for multi-host targeting (default: 3)"),
    (None, "--distributed-threshold DISTRIBUTED_THRESHOLD",
     "Source IPs guessing at one account within the time window for distributed brute force "
     "(default: 5, at least 2)"),
    (None, "--slow-threshold SLOW_THRESHOLD",
     "Failed logins against one account within the slow window for slow brute force (default: 20)"),
    (None, "--slow-window-hours SLOW_WINDOW_HOURS", "Length of the slow window in hours (default: 24)"),
    (None, "--near-miss-margin NEAR_MISS_MARGIN",
     "List what stayed at most this far under a threshold as almost flagged; 0 switches it off (default: 1)"),
    (None, "--web-login-threshold WEB_LOGIN_THRESHOLD",
     "Posts to one login page answered like failed logins within the time window "
     "for web login brute force (default: 5)"),
    (None, "--web-scan-threshold WEB_SCAN_THRESHOLD",
     "Different paths answered 400, 403 or 404 within the time window for web scanning (default: 15)"),
    (None, "--web-login-path WEB_LOGIN_PATH",
     "Add a login page for the web rules, as a path that starts with / (may be given several times)"),
    (None, "--year YEAR",
     "Year to assume for syslog timestamps, which carry none (default: the current year)"),
    (None, "--sweep", "Show how many sources each rule would flag at other thresholds"),
    (None, "--show-skipped",
     "List the lines that were not recognised at the end of the text report"),
    (None, "--json", "Print the report as JSON; stdout then holds the JSON document and nothing else"),
    (None, "--output OUTPUT", "Also save the JSON report to this file, with or without --json"),
    (None, "--self-test",
     "Run the evasion self-test on synthetic attacks instead of reading a log; "
     "the threshold flags and --json apply, -l is not needed"),
    (None, "--no-banner",
     "Do not show the banner (the artwork and the name) in front of the report; "
     "it is only ever shown in a terminal, and never with --json"),
]


# How a test method of GoldenTests compares a case: one line of its own that
# reads self.check_case("<name of the case>") and nothing else.
CHECK_CASE_LINE = re.compile(r'self\.check_case\("([^"]+)"\)')


def squeeze(text: str) -> str:
    """Return the text with every space and line break taken out."""
    return "".join(text.split())


def start_of_flag_line(row: tuple) -> str:
    """Return how the line of one HELP_PAGE_FLAGS row starts: with the short form, or with the flag itself."""
    short_form, flag, sentence = row
    if short_form is not None:
        return short_form
    return flag


def cases_compared_by_test_methods() -> set:
    """
    Return the name of every golden case that a test method of GoldenTests compares.

    The source text of each test method is read line by line. Only a line that
    is the call itself counts, so a call that was turned into a comment does not.
    """
    compared = set()
    for method_name in dir(GoldenTests):
        if not method_name.startswith("test_"):
            continue
        source = inspect.getsource(getattr(GoldenTests, method_name))
        for line in source.splitlines():
            match = CHECK_CASE_LINE.fullmatch(line.strip())
            if match:
                compared.add(match.group(1))
    return compared


class GoldenTests(unittest.TestCase):
    maxDiff = None

    def check_case(self, name: str) -> None:
        """Run one golden case and compare everything that was saved for it."""
        if not golden.can_run_here(name):
            self.skipTest(NO_EVTX_LIBRARY_NEEDED)

        case = golden.GOLDEN_CASES[name]
        result = golden.run_case(name)

        self.assertEqual(result["stdout"], golden.read_golden(golden.stdout_path(name)))
        self.assertEqual(result["rc"], golden.read_exit_codes()[name])
        if case.get("stderr"):
            self.assertEqual(result["stderr"], golden.read_golden(golden.stderr_path(name)))
        elif result["rc"] in (0, 1):
            # A traceback also ends with exit code 1; an empty stderr tells the two apart.
            self.assertEqual(result["stderr"], "")
        if "report_file" in case:
            self.assertEqual(result["report"], golden.read_golden(golden.report_path(name)))

    def test_auth_log_with_ioc_list_as_text(self):
        self.check_case("auth_ioc_text")

    def test_auth_log_with_ioc_list_as_json(self):
        self.check_case("auth_ioc_json")

    def test_windows_log_with_ioc_list_as_text(self):
        self.check_case("windows_ioc_text")

    def test_windows_log_with_ioc_list_as_json(self):
        self.check_case("windows_ioc_json")

    def test_skipped_lines_and_rejected_iocs_as_text(self):
        self.check_case("skips_text")

    def test_skipped_lines_listed_with_show_skipped(self):
        self.check_case("skips_show_skipped_text")

    def test_skipped_lines_and_rejected_iocs_as_json(self):
        self.check_case("skips_json")

    def test_json_with_output_file(self):
        self.check_case("skips_json_output")

    def test_threshold_sweep(self):
        self.check_case("auth_sweep_text")

    def test_text_with_output_file(self):
        self.check_case("auth_text_output")

    def test_missing_log_file(self):
        self.check_case("missing_log")

    def test_missing_ioc_file(self):
        self.check_case("missing_ioc")

    def test_missing_log_file_with_json(self):
        self.check_case("missing_log_json")

    def test_evtx_file_without_the_library(self):
        self.check_case("evtx_without_library")

    def test_log_without_login_events(self):
        self.check_case("no_events_text")

    def test_quiet_log_as_text(self):
        self.check_case("clean_text")

    def test_log_exactly_at_the_default_thresholds(self):
        self.check_case("at_thresholds_text")

    def test_findings_of_a_source_come_most_severe_first(self):
        self.check_case("rule_order_text")

    def test_names_with_letters_outside_ascii_as_text(self):
        self.check_case("non_ascii_text")

    def test_names_with_letters_outside_ascii_as_json(self):
        self.check_case("non_ascii_json")

    def test_log_with_one_line_of_every_kind_the_readers_know(self):
        self.check_case("line_kinds_text")

    def test_demo_log_in_the_modern_format(self):
        self.check_case("modern_demo_text")

    def test_demo_web_access_log_with_the_sweep_as_text(self):
        self.check_case("web_demo_text")

    def test_demo_web_access_log_with_the_sweep_as_json(self):
        self.check_case("web_demo_json")

    def test_golden_folder_holds_exactly_the_expected_files(self):
        # A golden file nobody compares against is a file nobody notices going stale.
        # Hidden files are left out: macOS Finder drops a .DS_Store into folders it has shown.
        found = sorted(
            path.name for path in helpers.GOLDEN_DIR.iterdir() if not path.name.startswith("."))
        self.assertEqual(found, golden.expected_golden_file_names())

    def test_every_case_has_a_saved_exit_code(self):
        self.assertEqual(sorted(golden.read_exit_codes()), sorted(golden.GOLDEN_CASES))

    def test_every_case_has_a_test_method_that_compares_it(self):
        # update_golden.py saves files for every case in GOLDEN_CASES, but a
        # case is only compared when a test method of this class asks for it
        # by name. A case added to the table without such a method would have
        # saved files that no test ever looks at.
        cases_without_a_test = sorted(set(golden.GOLDEN_CASES) - cases_compared_by_test_methods())
        self.assertEqual(
            cases_without_a_test, [],
            "add a test method to GoldenTests that calls self.check_case(...) for each of these cases",
        )


class CommandLineTests(unittest.TestCase):
    maxDiff = None

    def finding_types_by_ip(self, args: list) -> dict:
        """Run the CLI with --json on a log without skipped lines; return {ip: [finding type, ...]}."""
        rc, stdout, stderr = helpers.run_cli(args + ["--json"])
        self.assertEqual((rc, stderr), (0, ""))
        report = json.loads(stdout)
        types_by_ip = {}
        for ip, data in report["results"].items():
            types_by_ip[ip] = [finding["type"] for finding in data["findings"]]
        return types_by_ip

    def test_no_arguments_is_not_an_error_but_shows_the_introduction(self):
        # What the introduction says is checked in test_launcher.py.
        rc, stdout, stderr = helpers.run_cli([])
        self.assertEqual((rc, stderr), (0, ""))
        self.assertIn("-h", stdout)

    def test_arguments_without_a_log_are_a_usage_error(self):
        # The usage text itself differs between Python versions, so only this much is checked.
        for args in (["--sweep"], ["--year", "2026"], ["-i", "iocs/bad_ips.txt"], ["--no-banner"]):
            with self.subTest(args=args):
                rc, stdout, stderr = helpers.run_cli(args)
                self.assertEqual(rc, 2)
                self.assertEqual(stdout, "")
                self.assertIn("-l/--log", stderr)

    def test_help_page_names_every_flag_and_says_what_it_does(self):
        # No golden file for the help page: its layout differs between Python
        # versions and long sentences are wrapped to the width of the terminal.
        # So every space and line break is taken out of both sides first, and
        # each sentence is looked for together with what stands directly in
        # front of it (its flag) and directly behind it (the start of the next
        # flag's line, or the end of the page). A changed, missing or added
        # word is noticed.
        rc, stdout, stderr = helpers.run_cli(["-h"])
        self.assertEqual((rc, stderr), (0, ""))
        page = squeeze(stdout)

        with self.subTest(part="title"):
            title_and_neighbours = (
                HELP_PAGE_BEFORE_TITLE + HELP_PAGE_TITLE + HELP_PAGE_AFTER_TITLE
                + start_of_flag_line(HELP_PAGE_FLAGS[0])
            )
            self.assertIn(squeeze(title_and_neighbours), page)

        last_position = len(HELP_PAGE_FLAGS) - 1
        for position, row in enumerate(HELP_PAGE_FLAGS):
            short_form, flag, sentence = row
            with self.subTest(flag=flag):
                if position < last_position:
                    behind = start_of_flag_line(HELP_PAGE_FLAGS[position + 1])
                    self.assertIn(squeeze(flag + sentence + behind), page)
                else:
                    self.assertTrue(
                        page.endswith(squeeze(flag + sentence)),
                        f"the help page does not end with the sentence of {flag}:\n{stdout}",
                    )

    # The next four tests use the quiet log, where every rule is one step short of
    # firing. Changing one flag must wake up that flag's rule and no other.
    def test_bf_threshold_flag_reaches_the_brute_force_rule(self):
        found = self.finding_types_by_ip(["-l", "tests/fixtures/clean.log", "--bf-threshold", "4"])
        self.assertEqual(found, {
            "203.0.113.10": ["Brute Force"],
            "10.1.2.3": ["Brute Force"],
        })

    def test_spray_threshold_flag_reaches_the_spraying_rule(self):
        found = self.finding_types_by_ip(["-l", "tests/fixtures/clean.log", "--spray-threshold", "2"])
        self.assertEqual(found, {
            "198.51.100.20": ["Password Spraying"],
            "172.16.9.9": ["Password Spraying"],
        })

    def test_success_after_fail_threshold_flag_reaches_the_success_rule(self):
        found = self.finding_types_by_ip(
            ["-l", "tests/fixtures/clean.log", "--success-after-fail-threshold", "2"])
        self.assertEqual(found, {
            "192.168.50.5": ["Suspicious Login Success"],
            "192.0.2.60": ["Suspicious Login Success"],
        })

    def test_time_window_flag_reaches_the_window_rules(self):
        # One more minute lets the 301-second groups in; the Windows groups stay too small.
        found = self.finding_types_by_ip(["-l", "tests/fixtures/clean.log", "--time-window-minutes", "6"])
        self.assertEqual(found, {
            "203.0.113.10": ["Brute Force"],
            "198.51.100.20": ["Password Spraying"],
            "192.168.50.5": ["Suspicious Login Success"],
        })

    def test_number_flags_refuse_what_is_too_small_or_not_a_whole_number(self):
        # A threshold of 0 used to be taken as it came, and every failed login
        # was then "brute force". argparse words its error differently in
        # different Python versions, so only this much is checked: exit code 2
        # and nothing on stdout.
        smallest_by_flag = {
            "--bf-threshold": 1,
            "--spray-threshold": 1,
            "--success-after-fail-threshold": 1,
            "--time-window-minutes": 1,
            "--multi-host-threshold": 1,
            "--distributed-threshold": 2,
            "--slow-threshold": 1,
            "--slow-window-hours": 1,
            "--near-miss-margin": 0,
            "--web-login-threshold": 1,
            "--web-scan-threshold": 1,
        }
        for flag, smallest in smallest_by_flag.items():
            # "1_0" is the number 10 to Python's int(). The flags want plain digits.
            for bad_value in (str(smallest - 1), "-1", "abc", "2.5", "1_0"):
                with self.subTest(flag=flag, bad_value=bad_value):
                    rc, stdout, stderr = helpers.run_cli(["-l", "tests/fixtures/clean.log", flag, bad_value])
                    self.assertEqual(rc, 2)
                    self.assertEqual(stdout, "")
                    self.assertIn(f"is not a whole number of {smallest} or more", stderr)

    def test_every_number_flag_reaches_the_thresholds(self):
        # Eleven different numbers, so two of them swapped on the way would show.
        rc, stdout, stderr = helpers.run_cli([
            "-l", "tests/fixtures/clean.log", "--json",
            "--bf-threshold", "11",
            "--spray-threshold", "12",
            "--success-after-fail-threshold", "13",
            "--time-window-minutes", "14",
            "--multi-host-threshold", "15",
            "--distributed-threshold", "16",
            "--slow-threshold", "17",
            "--slow-window-hours", "18",
            "--near-miss-margin", "0",
            "--web-login-threshold", "19",
            "--web-scan-threshold", "21",
        ])
        self.assertEqual((rc, stderr), (0, ""))
        self.assertEqual(json.loads(stdout)["thresholds"], {
            "bf_threshold": 11,
            "spray_threshold": 12,
            "success_after_fail_threshold": 13,
            "time_window_minutes": 14,
            "multi_host_threshold": 15,
            "distributed_threshold": 16,
            "slow_threshold": 17,
            "slow_window_hours": 18,
            "near_miss_margin": 0,
            "web_login_threshold": 19,
            "web_scan_threshold": 21,
        })

    def test_sweep_flag_adds_the_sweep_to_the_json_report(self):
        rc, stdout, stderr = helpers.run_cli(["-l", "sample_logs/auth.log", "--json", "--sweep", "--year", "2026"])
        self.assertEqual((rc, stderr), (0, ""))
        brute_force = json.loads(stdout)["sweep"]["Brute Force"]
        self.assertEqual(brute_force["current"], 5)
        self.assertEqual([step["flagged"] for step in brute_force["steps"]], [6, 2, 1, 1, 1, 0])

    def test_a_threshold_of_one_is_accepted(self):
        # 1 is the smallest threshold: every failed login against an account is then brute force.
        found = self.finding_types_by_ip(["-l", "tests/fixtures/clean.log", "--bf-threshold", "1"])
        self.assertEqual(found, {
            "203.0.113.10": ["Brute Force"],
            "198.51.100.20": ["Brute Force", "Brute Force", "Brute Force"],
            "192.168.50.5": ["Brute Force"],
            "10.1.2.3": ["Brute Force"],
            "172.16.9.9": ["Brute Force", "Brute Force"],
            "192.0.2.60": ["Brute Force"],
        })

    def test_output_file_holds_the_report_that_json_prints(self):
        # With or without --json, --output saves the same JSON report.
        printed = golden.read_golden(golden.stdout_path("auth_ioc_json"))
        saved = golden.read_golden(golden.report_path("auth_text_output"))
        self.assertEqual(json.loads(saved), json.loads(printed))

    def test_json_on_stdout_has_no_other_text_around_it(self):
        # The log has lines that are not login events and the IOC list has
        # lines that are no entries. Neither may reach stdout with --json, or
        # a program reading it as JSON would fail.
        rc, stdout, stderr = helpers.run_cli(
            ["-l", golden.SKIPS_LOG, "-i", golden.SKIPS_IOC_LIST, "--json", "--show-skipped"] + golden.THE_YEAR)
        self.assertEqual(rc, 0)
        self.assertTrue(stdout.startswith("{"))
        self.assertTrue(stdout.endswith("}\n"))
        report = json.loads(stdout)
        self.assertEqual(report["input"]["not_recognised"], 7)
        self.assertEqual(report["input"]["ioc_rejected"], ["bad-host.example", "203.0.113.999"])
        self.assertEqual(stderr, (
            "Skipping invalid IOC entry: bad-host.example\n"
            "Skipping invalid IOC entry: 203.0.113.999\n"
        ))

    # --year: SSH timestamps carry no year, and the flag says which one to assume.
    def test_year_flag_changes_the_dates_of_the_findings_and_nothing_else(self):
        # The sample stays inside one day and has no Feb 29. Whichever year is
        # assumed, the findings must be the saved ones. Only the times that a
        # finding reports carry the year.
        rc, stdout, stderr = helpers.run_cli(["-l", "sample_logs/auth.log", "--json", "--year", "2026"])
        expected = helpers.flat_findings(json.loads(stdout)["results"])
        self.assertTrue(expected, "a comparison of two empty results proves nothing")

        for year in ("2024", "2031", "1", "9999"):
            with self.subTest(year=year):
                rc, stdout, stderr = helpers.run_cli(["-l", "sample_logs/auth.log", "--json", "--year", year])
                self.assertEqual((rc, stderr), (0, ""))
                report = json.loads(stdout)
                self.assertEqual(helpers.flat_findings(report["results"]), expected)
                first_finding = report["results"]["185.10.10.10"]["findings"][0]
                self.assertEqual(first_finding["first_seen"], f"{int(year):04d}-07-10T22:11:03")

    def test_year_flag_reaches_the_timestamps(self):
        # Five failures on Feb 29. The day exists in 2024, so they have a time
        # and are brute force. In 2025 it does not exist: the lines are read,
        # but without a time they cannot be placed in a window.
        with tempfile.TemporaryDirectory() as folder:
            log_path = Path(folder) / "auth.log"
            log_path.write_text("\n".join(helpers.LEAP_DAY_BRUTE_FORCE_LINES) + "\n", encoding="utf-8")
            in_leap_year = self.finding_types_by_ip(["-l", str(log_path), "--year", "2024"])
            in_other_year = self.finding_types_by_ip(["-l", str(log_path), "--year", "2025"])
        self.assertEqual(in_leap_year, {"203.0.113.5": ["Brute Force"]})
        self.assertEqual(in_other_year, {})

    def test_year_flag_refuses_what_is_not_a_year(self):
        # argparse words its error differently in different Python versions,
        # so only this much is checked: exit code 2 and nothing on stdout.
        for not_a_year in ("0", "10000", "-1", "abc", "20.5", ""):
            with self.subTest(not_a_year=not_a_year):
                rc, stdout, stderr = helpers.run_cli(["-l", "sample_logs/auth.log", "--year", not_a_year])
                self.assertEqual(rc, 2)
                self.assertEqual(stdout, "")

    def test_log_mixing_times_with_and_without_a_zone_is_analysed(self):
        # Such a file used to end in a traceback: Python cannot put a time that
        # knows its zone and one that does not in order. Now every time with a
        # zone is converted to UTC first. The five failures below are ten
        # seconds apart in UTC, and the lines are not in time order.
        times = [
            "2026-07-10T08:00:40",            # no zone: taken as written
            "2026-07-10T08:00:10Z",           # UTC
            "2026-07-10T10:00:20+02:00",      # a clock two hours ahead: 08:00:20 UTC
            "2026-07-10T08:00:30.1234567Z",   # as Windows itself writes the time
            "2026-07-10T08:00:00",
        ]
        with tempfile.TemporaryDirectory() as folder:
            log_path = Path(folder) / "windows.jsonl"
            with open(log_path, "w", encoding="utf-8") as log_file:
                for time_text in times:
                    record = {
                        "EventID": 4625,
                        "TimeCreated": time_text,
                        "Computer": "win01",
                        "IpAddress": "203.0.113.5",
                        "TargetUserName": "admin",
                    }
                    log_file.write(json.dumps(record) + "\n")
            found = self.finding_types_by_ip(["-l", str(log_path)])
            rc, stdout, stderr = helpers.run_cli(["-l", str(log_path)])
        self.assertEqual(found, {"203.0.113.5": ["Brute Force"]})
        self.assertEqual((rc, stderr), (0, ""))
        self.assertIn(
            "  - [HIGH] Brute Force (T1110.001): 5 failed logins against user 'admin' on host 'win01' within 5 minutes\n",
            stdout,
        )

    def test_addresses_are_found_in_the_ioc_list_however_log_and_list_write_them(self):
        # The log writes 10.0.0.5 the IPv6 way and an IPv6 address in capital
        # letters; the list writes zeros out and 203.0.113.5 the IPv6 way.
        # All three are found, under their standard spelling, and 10.0.0.5 is
        # still called internal. The fourth source of the log is not listed.
        with tempfile.TemporaryDirectory() as folder:
            log_path = Path(folder) / "auth.log"
            log_path.write_text("\n".join(helpers.SPELLING_LOG_LINES) + "\n", encoding="utf-8")
            ioc_path = Path(folder) / "iocs.txt"
            ioc_path.write_text("\n".join(helpers.SPELLING_IOC_ENTRIES) + "\n", encoding="utf-8")
            rc, stdout, stderr = helpers.run_cli(["-l", str(log_path), "-i", str(ioc_path), "--json"])
        self.assertEqual((rc, stderr), (0, ""))
        # json.loads would fail on a "Skipping invalid IOC entry" line in front of the report.
        report = json.loads(stdout)
        self.assertEqual(helpers.flat_findings(report["results"]), helpers.SPELLING_FINDINGS)
        self.assertEqual(report["summary"]["total_flagged_ips"], 3)

    # The next tests give the tool files it cannot read or write. Each time it
    # must say so in one line on stdout and end with exit code 1. An empty
    # stderr shows that no traceback was printed.
    def test_log_that_is_not_text_is_reported_in_one_line(self):
        with tempfile.TemporaryDirectory() as folder:
            log_path = Path(folder) / "latin1.log"
            # E9 is the letter e with an acute accent in Latin-1. It is not valid UTF-8.
            log_path.write_bytes(b"caf\xe9 login\n")
            rc, stdout, stderr = helpers.run_cli(["-l", str(log_path)])
        self.assertEqual(stdout, f"[!] Could not read {log_path} as text (expected UTF-8 or UTF-16)\n")
        self.assertEqual((rc, stderr), (1, ""))

    def test_ioc_list_that_is_not_text_is_reported_in_one_line(self):
        with tempfile.TemporaryDirectory() as folder:
            ioc_path = Path(folder) / "iocs.txt"
            ioc_path.write_bytes(b"203.0.113.5\n\xe9\n")
            rc, stdout, stderr = helpers.run_cli(["-l", "sample_logs/auth.log", "-i", str(ioc_path)])
        self.assertEqual(stdout, f"[!] Could not read {ioc_path} as text (expected UTF-8 or UTF-16)\n")
        self.assertEqual((rc, stderr), (1, ""))

    def test_folder_given_as_the_log_is_reported_in_one_line(self):
        # The words behind the colon are the operating system's ("Is a directory").
        reason = helpers.why_opening_fails(helpers.FIXTURES_DIR, "rb")
        rc, stdout, stderr = helpers.run_cli(["-l", "tests/fixtures"])
        self.assertEqual(stdout, f"[!] Could not read tests/fixtures: {reason}\n")
        self.assertEqual((rc, stderr), (1, ""))

    def test_folder_given_as_the_ioc_list_is_reported_in_one_line(self):
        reason = helpers.why_opening_fails(helpers.FIXTURES_DIR, "rb")
        rc, stdout, stderr = helpers.run_cli(["-l", "sample_logs/auth.log", "-i", "tests/fixtures"])
        self.assertEqual(stdout, f"[!] Could not read tests/fixtures: {reason}\n")
        self.assertEqual((rc, stderr), (1, ""))

    def test_output_file_that_cannot_be_written_is_reported_in_one_line(self):
        # On stdout without --json, on stderr with it. Nothing else is printed:
        # the file is written before the report.
        with tempfile.TemporaryDirectory() as folder:
            unwritable = {
                "the folder of the report does not exist": Path(folder) / "no_such_folder" / "report.json",
                "the path of the report is a folder": Path(folder),
            }
            for description, report_path in unwritable.items():
                reason = helpers.why_opening_fails(report_path, "w")
                message = f"[!] Could not write {report_path}: {reason}\n"
                with self.subTest(problem=description, json=False):
                    rc, stdout, stderr = helpers.run_cli(
                        ["-l", "sample_logs/auth.log", "--output", str(report_path)])
                    self.assertEqual((rc, stdout, stderr), (1, message, ""))
                with self.subTest(problem=description, json=True):
                    rc, stdout, stderr = helpers.run_cli(
                        ["-l", "sample_logs/auth.log", "--json", "--output", str(report_path)])
                    self.assertEqual((rc, stdout, stderr), (1, "", message))

    def test_a_name_the_output_cannot_hold_is_written_as_an_escape(self):
        # The names in a log are chosen by whoever tried to log in. Where the
        # output is not UTF-8 (a report redirected into a file on Windows is
        # written in the code page of the machine), Python cannot write every
        # character, and the program used to end in a traceback in the middle
        # of the report. Here the output is plain ASCII, the strictest case.
        usual_report = golden.read_golden(golden.stdout_path("non_ascii_text"))
        self.assertIn("user 'jos\u00e9'", usual_report)

        rc, stdout, stderr = helpers.run_cli(
            ["-l", "tests/fixtures/non_ascii_names.log", "--year", "2026"], output_encoding="ascii")
        self.assertEqual((rc, stderr), (0, ""))
        # The whole report is there. Only the letters ASCII does not have are
        # written as escapes: a backslash, an x and the number of the letter.
        self.assertIn("user 'jos\\xe9'", stdout)
        self.assertEqual(stdout, usual_report.encode("ascii", "backslashreplace").decode("ascii"))

    def test_log_saved_as_utf16_or_with_a_byte_order_mark_gives_the_usual_report(self):
        text = (helpers.PROJECT_DIR / "sample_logs" / "auth.log").read_bytes().decode("utf-8")
        saved_as = {
            "UTF-16, low byte first, as Windows PowerShell 5 writes it": b"\xff\xfe" + text.encode("utf-16-le"),
            "UTF-16, high byte first": b"\xfe\xff" + text.encode("utf-16-be"),
            "UTF-8 with a mark, as some Windows editors write it": b"\xef\xbb\xbf" + text.encode("utf-8"),
            "UTF-16 without a mark": text.encode("utf-16-le"),
        }
        with tempfile.TemporaryDirectory() as folder:
            for description, content in saved_as.items():
                with self.subTest(saved_as=description):
                    log_path = Path(folder) / "auth.log"
                    log_path.write_bytes(content)
                    rc, stdout, stderr = helpers.run_cli(
                        ["-l", str(log_path), "-i", "iocs/bad_ips.txt", "--year", "2026"])
                    self.assertEqual((rc, stderr), (0, ""))
                    self.assertEqual(stdout, golden.read_golden(golden.stdout_path("auth_ioc_text")))

    def test_log_saved_as_utf32_is_reported_in_one_line(self):
        with tempfile.TemporaryDirectory() as folder:
            log_path = Path(folder) / "auth.log"
            log_path.write_bytes(b"\xff\xfe\x00\x00" + "Jul 10 22:11:03 server".encode("utf-32-le"))
            rc, stdout, stderr = helpers.run_cli(["-l", str(log_path)])
        self.assertEqual(
            stdout, f"[!] Could not read {log_path}: UTF-32 text is not supported (save it as UTF-8)\n")
        self.assertEqual((rc, stderr), (1, ""))

    def test_a_reader_that_stops_reading_ends_the_program_quietly(self):
        # python3 src/main.py -l auth.log | head -1
        # Before, Python printed "Exception ignored ... BrokenPipeError" on
        # stderr and the exit code was 120. Now there is no message and the
        # exit code is 0: the reader has what it wanted.
        if os.name == "nt":
            self.skipTest("on Windows a closed pipe is reported in another way")
        for arguments in (
            ["-l", "sample_logs/auth.log", "--year", "2026"],
            ["-l", "sample_logs/auth.log", "--year", "2026", "--json"],
            ["-l", "sample_logs/auth.log", "--year", "2026", "--show-skipped", "--sweep"],
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(helpers.run_cli_for_a_reader_that_left(arguments), (0, ""))

    def test_a_report_is_saved_whole_even_when_the_reader_stops_reading(self):
        if os.name == "nt":
            self.skipTest("on Windows a closed pipe is reported in another way")
        with tempfile.TemporaryDirectory() as folder:
            report_path = Path(folder) / "report.json"
            rc, stderr = helpers.run_cli_for_a_reader_that_left(
                ["-l", "sample_logs/auth.log", "-i", "iocs/bad_ips.txt", "--year", "2026", "--output", str(report_path)])
            saved = report_path.read_bytes().decode("utf-8")
        self.assertEqual((rc, stderr), (0, ""))
        self.assertEqual(saved, golden.read_golden(golden.report_path("auth_text_output")))

    def test_evtx_suffix_is_recognised_in_any_letter_case(self):
        if helpers.EVTX_LIBRARY_INSTALLED:
            self.skipTest(NO_EVTX_LIBRARY_NEEDED)
        # No such file exists: the library check comes before the file is opened.
        rc, stdout, stderr = helpers.run_cli(["-l", "tests/fixtures/NO_SUCH_FILE.EVTX"])
        self.assertEqual(stdout, golden.read_golden(golden.stdout_path("evtx_without_library")))
        self.assertEqual((rc, stderr), (1, ""))


if __name__ == "__main__":
    unittest.main()
