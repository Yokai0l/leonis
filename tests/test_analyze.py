"""
The engine called as a function, without the command line.

analyze(log_path, ioc, thresholds, on_skip) reads one log file and returns
the analysis. analyze_events(events, ioc, thresholds) does the same for
events that are already parsed. ioc is what load_iocs returns, or the entries
of an IOC list as texts. Thresholds holds the numbers of the rules.
When the engine cannot go on it raises AnalyzerError; it never ends the program.
It prints nothing either: messages about skipped lines go to on_skip, if given.

The command line goes through analyze() too, so these tests and the golden
files in test_cli_golden.py look at the same code from two sides.

Run from the leonis/ folder:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import argparse
import contextlib
import dataclasses
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

import helpers
import update_golden as golden
from helpers import cli, detection, parsing, reporting, webrules

AUTH_LOG = "sample_logs/auth.log"
WINDOWS_LOG = "sample_logs/windows_auth.jsonl"
THE_IOC_LIST = "iocs/bad_ips.txt"
# The quiet log: every rule is one step short of firing at the default settings.
QUIET_LOG = helpers.FIXTURES_DIR / "clean.log"

# Five failed logins for one user from one address inside five minutes.
BRUTE_FORCE_LINES = [helpers.ssh_fail(seconds, "203.0.113.5", "admin") for seconds in (0, 10, 20, 30, 40)]
BRUTE_FORCE_FINDINGS = [
    ("203.0.113.5", "Brute Force", "HIGH",
     "5 failed logins against user 'admin' on host 'server' within 5 minutes"),
]


def finding_types_by_ip(analysis: dict) -> dict:
    """Shorten an analysis to {ip: [finding type, ...]}."""
    types_by_ip = {}
    for ip, data in analysis["ip_results"].items():
        types_by_ip[ip] = [finding["type"] for finding in data["findings"]]
    return types_by_ip


class ThresholdsTests(unittest.TestCase):
    def test_defaults_are_the_cli_defaults(self):
        # The numbers are written down twice: as the defaults of the flags and
        # as the defaults of Thresholds. This test fails when only one of the
        # two places is changed. Every field of Thresholds has a flag of the
        # same name.
        real_argv = sys.argv
        sys.argv = ["main.py", "-l", "any.log"]
        self.addCleanup(setattr, sys, "argv", real_argv)
        args = cli.parse_args()

        for name, default in dataclasses.asdict(detection.Thresholds()).items():
            with self.subTest(field=name):
                self.assertEqual(getattr(args, name), default)

    def test_the_defaults(self):
        self.assertEqual(dataclasses.asdict(detection.Thresholds()), {
            "bf_threshold": 5,
            "spray_threshold": 3,
            "success_after_fail_threshold": 3,
            "time_window_minutes": 5,
            "multi_host_threshold": 3,
            "distributed_threshold": 5,
            "slow_threshold": 20,
            "slow_window_hours": 24,
            "near_miss_margin": 1,
            "web_login_threshold": 5,
            "web_scan_threshold": 15,
        })

    def test_one_number_can_be_changed_by_name_and_the_others_keep_their_defaults(self):
        thresholds = detection.Thresholds(spray_threshold=7)
        self.assertEqual(thresholds, detection.Thresholds(5, 7, 3, 5))
        self.assertEqual(thresholds.slow_threshold, 20)

    def test_the_numbers_cannot_be_changed_afterwards(self):
        thresholds = detection.Thresholds()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            thresholds.bf_threshold = 1
        self.assertEqual(thresholds.bf_threshold, 5)

    def test_a_bad_number_raises_value_error_that_names_the_field(self):
        # A negative number, a fraction, text, and True/False, which Python
        # counts as the whole numbers 1 and 0.
        field_names = [field.name for field in dataclasses.fields(detection.Thresholds)]
        self.assertEqual(len(field_names), 11)
        for name in field_names:
            for bad_value in (-3, 2.5, "5", True, False):
                with self.subTest(field=name, bad_value=bad_value):
                    with self.assertRaises(ValueError) as caught:
                        detection.Thresholds(**{name: bad_value})
                    self.assertIn(name, str(caught.exception))

    def test_the_smallest_number_each_field_accepts(self):
        # 1 for most. Distributed Brute Force needs at least two sources to be
        # "distributed", and a near-miss margin of 0 switches near misses off.
        smallest_by_field = {field.name: 1 for field in dataclasses.fields(detection.Thresholds)}
        smallest_by_field["distributed_threshold"] = 2
        smallest_by_field["near_miss_margin"] = 0

        for name, smallest in smallest_by_field.items():
            with self.subTest(field=name, value=smallest):
                thresholds = detection.Thresholds(**{name: smallest})
                self.assertEqual(getattr(thresholds, name), smallest)
            with self.subTest(field=name, value=smallest - 1):
                with self.assertRaises(ValueError) as caught:
                    detection.Thresholds(**{name: smallest - 1})
                self.assertEqual(
                    str(caught.exception),
                    f"{name} must be a whole number of {smallest} or more, not {smallest - 1}",
                )


# Texts that Python's own int() reads as a number and the number flags refuse.
# The first is the digit 5 as an East Asian full-width character, the second
# the Arabic-Indic digit five.
NUMBER_TEXTS_THAT_INT_WOULD_READ = ("\uff15", "\u0665", "1_0", "+5", " 5", "5 ", "\t5\n")


class NumberArgumentTests(unittest.TestCase):
    """The number flags of the command line: plain digits, and not too small."""

    def test_plain_digits_are_read(self):
        for text, number in (("1", 1), ("5", 5), ("25", 25), ("007", 7)):
            with self.subTest(text=text):
                self.assertEqual(cli.threshold_argument(text), number)
                self.assertIs(type(cli.threshold_argument(text)), int)

    def test_each_kind_of_flag_has_its_smallest_number(self):
        self.assertEqual(cli.threshold_argument("1"), 1)
        self.assertEqual(cli.distributed_threshold_argument("2"), 2)
        self.assertEqual(cli.near_miss_margin_argument("0"), 0)
        for reader, text, smallest in (
            (cli.threshold_argument, "0", 1),
            (cli.threshold_argument, "-1", 1),
            (cli.distributed_threshold_argument, "1", 2),
            (cli.near_miss_margin_argument, "-1", 0),
        ):
            with self.subTest(text=text, smallest=smallest):
                with self.assertRaises(argparse.ArgumentTypeError) as caught:
                    reader(text)
                self.assertEqual(str(caught.exception), f"{text!r} is not a whole number of {smallest} or more")

    def test_what_is_not_written_in_plain_digits_is_refused(self):
        # int() alone would have let every text of the first group through:
        # "1_0" was a threshold of 10, and so was a 10 typed in another script.
        for text in NUMBER_TEXTS_THAT_INT_WOULD_READ + ("", "abc", "2.5", "5.0", "1e3", "--5", "5-", "0x10"):
            with self.subTest(text=text):
                with self.assertRaises(argparse.ArgumentTypeError) as caught:
                    cli.threshold_argument(text)
                self.assertEqual(str(caught.exception), f"{text!r} is not a whole number of 1 or more")

    def test_the_refused_texts_are_ones_that_int_would_read(self):
        for text in NUMBER_TEXTS_THAT_INT_WOULD_READ:
            with self.subTest(text=text):
                self.assertIn(int(text), (5, 10))
                self.assertIsNone(cli.read_whole_number(text))

    def test_a_long_value_is_cut_short_in_the_message(self):
        with self.assertRaises(argparse.ArgumentTypeError) as caught:
            cli.threshold_argument("x" * 5000)
        self.assertEqual(str(caught.exception), "'" + "x" * 40 + "...' is not a whole number of 1 or more")
        with self.assertRaises(argparse.ArgumentTypeError) as caught:
            cli.year_argument("9" * 41)
        self.assertEqual(str(caught.exception), "'" + "9" * 40 + "...' is not a year from 1 to 9999")
        # Forty characters are still shown whole.
        self.assertEqual(cli.shortened("x" * 40), "x" * 40)

    def test_a_number_of_thousands_of_digits_does_not_crash_the_reader(self):
        # Python up to 3.10 reads such a number; newer versions refuse to, and
        # the reader then answers None. Either is fine. A traceback is not.
        number = cli.read_whole_number("9" * 5000)
        self.assertTrue(number is None or number == 10 ** 5000 - 1)


class YearArgumentTests(unittest.TestCase):
    """--year on the command line: the year to assume for SSH timestamps, which carry none."""

    def parse_args_from(self, arguments: list) -> argparse.Namespace:
        """Let the engine read these command-line arguments in place of the real ones."""
        real_argv = sys.argv
        sys.argv = ["main.py"] + arguments
        self.addCleanup(setattr, sys, "argv", real_argv)
        return cli.parse_args()

    def test_without_the_flag_no_year_is_set(self):
        # None tells the engine to use the current year.
        self.assertIsNone(self.parse_args_from(["-l", "any.log"]).year)

    def test_the_flag_gives_the_year_as_a_number(self):
        args = self.parse_args_from(["-l", "any.log", "--year", "2024"])
        self.assertEqual(args.year, 2024)
        self.assertIs(type(args.year), int)

    def test_years_from_1_to_9999_are_accepted(self):
        for text, year in (("1", 1), ("987", 987), ("0987", 987), ("2024", 2024), ("9999", 9999)):
            with self.subTest(text=text):
                self.assertEqual(cli.year_argument(text), year)

    def test_anything_else_is_refused_with_a_message_that_repeats_it(self):
        for text in ("0", "10000", "-1", "-2024", "abc", "", " ", "20.5", "2024.0", "2024a", "True", "twenty",
                     " 2024", "2_024", "+2024", "\uff12\uff10\uff12\uff14"):
            with self.subTest(text=text):
                with self.assertRaises(argparse.ArgumentTypeError) as caught:
                    cli.year_argument(text)
                self.assertEqual(str(caught.exception), f"{text!r} is not a year from 1 to 9999")

    def test_is_valid_year_accepts_whole_numbers_from_1_to_9999_only(self):
        for value in (1, 2, 1999, 2024, 9998, 9999):
            with self.subTest(value=value):
                self.assertIs(parsing.is_valid_year(value), True)
        # True and False are numbers to Python (1 and 0); neither is meant as a year.
        for value in (0, -1, -2024, 10000, 2024.0, 2024.5, "2024", None, True, False, [2024]):
            with self.subTest(value=value):
                self.assertIs(parsing.is_valid_year(value), False)


class AnalyzeEventsTests(unittest.TestCase):
    maxDiff = None

    def test_parsed_events_go_in_and_findings_come_out(self):
        events = helpers.parse(BRUTE_FORCE_LINES)
        analysis = detection.analyze_events(events, set(), detection.Thresholds())
        self.assertEqual(helpers.flat_findings(analysis["ip_results"]), BRUTE_FORCE_FINDINGS)

    def test_no_events_give_no_results(self):
        analysis = detection.analyze_events([], set(), detection.Thresholds())
        self.assertEqual(analysis["ip_results"], {})
        self.assertEqual(analysis["account_results"], {})
        self.assertEqual(analysis["near_misses"], [])

    def test_the_parts_of_the_analysis(self):
        analysis = detection.analyze_events(helpers.parse(BRUTE_FORCE_LINES))
        self.assertEqual(
            list(analysis),
            ["input", "thresholds", "ip_results", "account_results", "near_misses", "sweep"],
        )

    def test_findings_about_an_account_are_listed_per_account(self):
        # Five sources, one guess each at the same account: no source has a
        # finding, the account has one.
        lines = [helpers.ssh_fail(10 * number, f"198.51.100.{number}", "admin") for number in range(1, 6)]
        analysis = detection.analyze_events(helpers.parse(lines))
        self.assertEqual(analysis["ip_results"], {})
        self.assertEqual(helpers.flat_findings(analysis["account_results"]), [
            ("admin@server", "Distributed Brute Force", "HIGH",
             "Account 'admin' on host 'server' received failed logins from 5 source IPs within 5 minutes"),
        ])

    def test_the_ioc_list_is_used(self):
        events = helpers.parse([helpers.ssh_ok(0, "203.0.113.5", "admin")])
        analysis = detection.analyze_events(events, {"203.0.113.5"}, detection.Thresholds())
        self.assertEqual(helpers.flat_findings(analysis["ip_results"]), [
            ("203.0.113.5", "IOC Match", "CRITICAL",
             "Address is on the IOC list (entry 203.0.113.5): 1 login event, 1 successful; hosts: server"),
        ])

    def test_an_address_inside_a_listed_range_is_found(self):
        events = helpers.parse([helpers.ssh_ok(0, "203.0.113.5", "admin")])
        for ioc in (["203.0.113.0/24"], detection.IocList(["203.0.113.0/24"])):
            analysis = detection.analyze_events(events, ioc, detection.Thresholds())
            self.assertEqual(finding_types_by_ip(analysis), {"203.0.113.5": ["IOC Match"]})
        analysis = detection.analyze_events(events, ["198.51.100.0/24"], detection.Thresholds())
        self.assertEqual(analysis["ip_results"], {})

    def test_no_ioc_list_may_be_given_as_none(self):
        events = helpers.parse(BRUTE_FORCE_LINES)
        analysis = detection.analyze_events(events, None, detection.Thresholds())
        self.assertEqual(helpers.flat_findings(analysis["ip_results"]), BRUTE_FORCE_FINDINGS)
        self.assertEqual(analysis["input"]["ioc_rejected"], [])

    def test_the_input_part_lists_the_lines_of_the_ioc_list_that_were_no_entries(self):
        events = helpers.parse(BRUTE_FORCE_LINES)
        entries = ["203.0.113.5", "bad-host.example", "# a comment", "203.0.113.999"]
        analysis = detection.analyze_events(events, entries, detection.Thresholds())
        self.assertEqual(analysis["input"]["ioc_rejected"], ["bad-host.example", "203.0.113.999"])

        # The analysis holds a copy: changing it leaves the list itself alone.
        ioc = detection.IocList(entries)
        analysis = detection.analyze_events(events, ioc, detection.Thresholds())
        analysis["input"]["ioc_rejected"].clear()
        self.assertEqual(ioc.rejected, ["bad-host.example", "203.0.113.999"])

    def test_the_ioc_list_may_write_an_address_differently_from_the_events(self):
        # A caller may hand over an IOC set of its own making, in any spelling.
        # The events hold every address in its standard spelling (the parsers
        # see to that), and the list keeps its addresses in the same one.
        events = helpers.parse(helpers.SPELLING_LOG_LINES)
        analysis = detection.analyze_events(events, set(helpers.SPELLING_IOC_ENTRIES), detection.Thresholds())
        self.assertEqual(helpers.flat_findings(analysis["ip_results"]), helpers.SPELLING_FINDINGS)

        for ioc_ips in (
            {"10.0.0.5", "2001:db8::5", "203.0.113.5"},
            {"::FFFF:A00:5", "2001:0DB8:0000:0000:0000:0000:0000:0005", "0:0:0:0:0:ffff:203.0.113.5"},
        ):
            with self.subTest(ioc_ips=sorted(ioc_ips)):
                analysis = detection.analyze_events(events, ioc_ips, detection.Thresholds())
                self.assertEqual(finding_types_by_ip(analysis), {
                    "10.0.0.5": ["IOC Match"],
                    "2001:db8::5": ["IOC Match"],
                    "203.0.113.5": ["IOC Match"],
                })

    def test_the_ioc_set_of_the_caller_is_left_as_it_was(self):
        events = helpers.parse(helpers.SPELLING_LOG_LINES)
        ioc_ips = set(helpers.SPELLING_IOC_ENTRIES)
        detection.analyze_events(events, ioc_ips, detection.Thresholds())
        self.assertEqual(ioc_ips, set(helpers.SPELLING_IOC_ENTRIES))

    def test_ioc_list_and_thresholds_may_be_left_out(self):
        events = helpers.parse(BRUTE_FORCE_LINES)
        self.assertEqual(
            detection.analyze_events(events),
            detection.analyze_events(events, None, detection.Thresholds()),
        )

    def test_the_input_part_counts_the_events_and_knows_nothing_about_a_file(self):
        events = helpers.parse(BRUTE_FORCE_LINES)
        analysis = detection.analyze_events(events, set(), detection.Thresholds())
        self.assertEqual(analysis["input"], {
            "unit": "line",
            "read": None,
            "events": 5,
            "web_requests": 0,
            "not_recognised": None,
            "ioc_rejected": [],
        })

    def test_the_thresholds_that_were_used_are_part_of_the_analysis(self):
        thresholds = detection.Thresholds(bf_threshold=4, slow_window_hours=12)
        analysis = detection.analyze_events(helpers.parse(BRUTE_FORCE_LINES), None, thresholds)
        self.assertEqual(analysis["thresholds"], dataclasses.asdict(thresholds))
        self.assertEqual(analysis["thresholds"]["bf_threshold"], 4)
        self.assertEqual(analysis["thresholds"]["slow_window_hours"], 12)

    def test_the_results_are_a_plain_dict(self):
        # Not a defaultdict, which creates an entry for every key it is asked
        # about: a caller could add a "flagged" source just by looking one up.
        events = helpers.parse(BRUTE_FORCE_LINES)
        analysis = detection.analyze_events(events, set(), detection.Thresholds())
        self.assertIs(type(analysis), dict)
        self.assertIs(type(analysis["ip_results"]), dict)
        with self.assertRaises(KeyError):
            analysis["ip_results"]["198.51.100.99"]
        self.assertEqual(list(analysis["ip_results"]), ["203.0.113.5"])


class AnalyzeTests(unittest.TestCase):
    maxDiff = None

    def cli_report(self, args: list) -> dict:
        """Run the real command line with --json and --year 2026; return the report it printed, parsed."""
        rc, stdout, stderr = helpers.run_cli(args + ["--json", "--year", "2026"])
        self.assertEqual((rc, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertTrue(report["results"], "a comparison of two empty results proves nothing")
        return report

    def assert_same_as_cli(self, analysis: dict, report: dict) -> None:
        """Check an analysis against a CLI report: the same sources, in the same order, with the same findings."""
        self.assertEqual(list(analysis["ip_results"]), list(report["results"]))
        for ip, data in analysis["ip_results"].items():
            with self.subTest(ip=ip):
                self.assertEqual(report["results"][ip]["max_severity"], data["max_severity"])
                self.assertEqual(report["results"][ip]["findings"], data["findings"])
        self.assertEqual(len(analysis["ip_results"]), report["summary"]["total_flagged_ips"])

    def test_both_samples_with_the_ioc_list_equal_the_cli_json(self):
        ioc_ips = detection.load_iocs(helpers.PROJECT_DIR / THE_IOC_LIST)
        for sample in (AUTH_LOG, WINDOWS_LOG):
            with self.subTest(sample=sample):
                report = self.cli_report(["-l", sample, "-i", THE_IOC_LIST])
                analysis = detection.analyze(helpers.PROJECT_DIR / sample, ioc_ips, assume_year=2026)
                self.assert_same_as_cli(analysis, report)

    def test_both_samples_without_an_ioc_list_equal_the_cli_json(self):
        for sample in (AUTH_LOG, WINDOWS_LOG):
            with self.subTest(sample=sample):
                report = self.cli_report(["-l", sample])
                analysis = detection.analyze(helpers.PROJECT_DIR / sample, assume_year=2026)
                self.assert_same_as_cli(analysis, report)

    def test_what_the_samples_give(self):
        # The same sources in both samples. 172.16.2.20, which logs in on two
        # hosts and mistypes once, is an administrator at work and not flagged.
        ioc_ips = detection.load_iocs(helpers.PROJECT_DIR / THE_IOC_LIST)
        for sample in (AUTH_LOG, WINDOWS_LOG):
            with self.subTest(sample=sample):
                analysis = detection.analyze(helpers.PROJECT_DIR / sample, ioc_ips, assume_year=2026)
                self.assertEqual(
                    [(row[0], row[1], row[2]) for row in helpers.flat_findings(analysis["ip_results"])],
                    [
                        ("185.10.10.10", "IOC Match", "CRITICAL"),
                        ("185.10.10.10", "Suspicious Login Success", "CRITICAL"),
                        ("185.10.10.10", "Brute Force", "HIGH"),
                        ("91.22.33.44", "Password Spraying", "MEDIUM"),
                        ("45.33.32.156", "IOC Match", "HIGH"),
                        ("192.168.1.99", "Password Spraying", "HIGH"),
                    ],
                )
                # No account in the samples is guessed at from five addresses.
                self.assertEqual(analysis["account_results"], {})

    def test_what_the_samples_only_just_do_not_flag(self):
        # 192.168.1.25 fails twice and then logs in. 45.33.32.156 tries two
        # usernames on two hosts. Both are one short of a rule.
        hosts = {AUTH_LOG: "server", WINDOWS_LOG: "win01"}
        for sample in (AUTH_LOG, WINDOWS_LOG):
            with self.subTest(sample=sample):
                analysis = detection.analyze(helpers.PROJECT_DIR / sample, assume_year=2026)
                self.assertEqual(
                    [(entry["type"], entry["subject"], entry["details"]) for entry in analysis["near_misses"]],
                    [
                        ("Suspicious Login Success", "192.168.1.25",
                         f"2 of 3 failed logins, then a login as 'developer' on host '{hosts[sample]}'"),
                        ("Password Spraying", "45.33.32.156",
                         "2 of 3 usernames tried within 5 minutes: oracle, root"),
                        ("Multi-Host Targeting", "45.33.32.156",
                         "2 of 3 hosts with failed logins within 5 minutes: db01, web01"),
                    ],
                )

    def test_the_sweep_of_the_ssh_sample(self):
        analysis = detection.analyze(helpers.PROJECT_DIR / AUTH_LOG, assume_year=2026)
        brute_force = analysis["sweep"]["Brute Force"]
        self.assertEqual((brute_force["flag"], brute_force["current"]), ("--bf-threshold", 5))
        # Six sources have a failed login, two have two against one account,
        # and one has five: at the threshold of 5 that one is flagged.
        self.assertEqual(
            [(step["threshold"], step["flagged"]) for step in brute_force["steps"]],
            [(1, 6), (2, 2), (3, 1), (4, 1), (5, 1), (6, 0)],
        )

    def test_custom_thresholds_equal_the_cli_json(self):
        # Four different numbers, so two of them swapped on the way would show.
        report = self.cli_report([
            "-l", AUTH_LOG,
            "--bf-threshold", "4",
            "--spray-threshold", "2",
            "--success-after-fail-threshold", "1",
            "--time-window-minutes", "3",
        ])
        thresholds = detection.Thresholds(
            bf_threshold=4,
            spray_threshold=2,
            success_after_fail_threshold=1,
            time_window_minutes=3,
        )
        analysis = detection.analyze(helpers.PROJECT_DIR / AUTH_LOG, set(), thresholds, assume_year=2026)
        self.assert_same_as_cli(analysis, report)

    def test_leaving_out_ioc_list_and_thresholds_means_no_list_and_the_defaults(self):
        log_path = helpers.PROJECT_DIR / AUTH_LOG
        self.assertEqual(
            detection.analyze(log_path, assume_year=2026),
            detection.analyze(log_path, set(), detection.Thresholds(), assume_year=2026),
        )

    # The next four tests use the quiet log, as the flag tests in
    # test_cli_golden.py do, and expect the same: changing one number must wake
    # up that number's rule and no other.
    def test_bf_threshold_reaches_the_brute_force_rule(self):
        analysis = detection.analyze(QUIET_LOG, set(), detection.Thresholds(bf_threshold=4))
        self.assertEqual(finding_types_by_ip(analysis), {
            "203.0.113.10": ["Brute Force"],
            "10.1.2.3": ["Brute Force"],
        })

    def test_spray_threshold_reaches_the_spraying_rule(self):
        analysis = detection.analyze(QUIET_LOG, set(), detection.Thresholds(spray_threshold=2))
        self.assertEqual(finding_types_by_ip(analysis), {
            "198.51.100.20": ["Password Spraying"],
            "172.16.9.9": ["Password Spraying"],
        })

    def test_success_after_fail_threshold_reaches_the_success_rule(self):
        analysis = detection.analyze(QUIET_LOG, set(), detection.Thresholds(success_after_fail_threshold=2))
        self.assertEqual(finding_types_by_ip(analysis), {
            "192.168.50.5": ["Suspicious Login Success"],
            "192.0.2.60": ["Suspicious Login Success"],
        })

    def test_time_window_reaches_the_window_rules(self):
        analysis = detection.analyze(QUIET_LOG, set(), detection.Thresholds(time_window_minutes=6))
        self.assertEqual(finding_types_by_ip(analysis), {
            "203.0.113.10": ["Brute Force"],
            "198.51.100.20": ["Password Spraying"],
            "192.168.50.5": ["Suspicious Login Success"],
        })

    def test_quiet_log_gives_no_results(self):
        self.assertEqual(detection.analyze(QUIET_LOG)["ip_results"], {})

    def test_the_ioc_list_is_used(self):
        analysis = detection.analyze(QUIET_LOG, {"192.0.2.60"})
        self.assertEqual(finding_types_by_ip(analysis), {"192.0.2.60": ["IOC Match"]})

    def test_the_input_part_says_what_was_read_from_the_file(self):
        # The log of the golden cases "skips_...": 16 lines, 2 of them blank.
        # 6 of the other 14 are login events and 7 are not recognised. The
        # one that is left is an sshd line that is recognised and left out
        # on purpose ("Connection closed by ..."), so it is in neither count.
        analysis = detection.analyze(helpers.PROJECT_DIR / golden.SKIPS_LOG)
        self.assertEqual(analysis["input"], {
            "unit": "line",
            "read": 14,
            "events": 6,
            "web_requests": 0,
            "not_recognised": 7,
            "ioc_rejected": [],
        })

    def test_the_input_part_of_the_samples(self):
        for sample, line_count in ((AUTH_LOG, 26), (WINDOWS_LOG, 36)):
            with self.subTest(sample=sample):
                analysis = detection.analyze(helpers.PROJECT_DIR / sample)
                self.assertEqual(analysis["input"], {
                    "unit": "line",
                    "read": line_count,
                    "events": line_count,
                    "web_requests": 0,
                    "not_recognised": 0,
                    "ioc_rejected": [],
                })

    def test_the_input_part_of_an_evtx_file_counts_records_and_only_the_events(self):
        def pretend_parse_evtx(file_path):
            """Hand back five failed logins without opening a file."""
            return helpers.parse(BRUTE_FORCE_LINES)

        real_parse_evtx = parsing.parse_evtx
        parsing.parse_evtx = pretend_parse_evtx
        self.addCleanup(setattr, parsing, "parse_evtx", real_parse_evtx)

        analysis = detection.analyze("Security.evtx")
        self.assertEqual(analysis["input"], {
            "unit": "record",
            "read": None,
            "events": 5,
            "web_requests": 0,
            "not_recognised": None,
            "ioc_rejected": [],
        })

    def test_evtx_suffix_in_any_letter_case_selects_the_evtx_reader(self):
        # A stand-in for parse_evtx: it notes the path it was asked for and
        # returns ordinary events, so no .evtx file and no library is needed.
        asked_for = []

        def pretend_parse_evtx(file_path):
            """Note the path and hand back five failed logins."""
            asked_for.append(file_path)
            return helpers.parse(BRUTE_FORCE_LINES)

        real_parse_evtx = parsing.parse_evtx
        parsing.parse_evtx = pretend_parse_evtx
        self.addCleanup(setattr, parsing, "parse_evtx", real_parse_evtx)

        for name in ("Security.evtx", "SECURITY.EVTX", "archive.2026.Evtx"):
            with self.subTest(name=name):
                asked_for.clear()
                # No such file exists. Reaching the line reader would end in "File Not Found".
                analysis = detection.analyze(Path("no_such_folder") / name)
                self.assertEqual(asked_for, [Path("no_such_folder") / name])
                # The events the reader returned went through the rules.
                self.assertEqual(helpers.flat_findings(analysis["ip_results"]), BRUTE_FORCE_FINDINGS)

    def test_any_other_file_name_is_read_line_by_line(self):
        def refuse_to_parse_evtx(file_path):
            """Fail the test: this file must not reach the .evtx reader."""
            raise AssertionError(f"{file_path} was handed to the .evtx reader")

        real_parse_evtx = parsing.parse_evtx
        parsing.parse_evtx = refuse_to_parse_evtx
        self.addCleanup(setattr, parsing, "parse_evtx", real_parse_evtx)

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        content = "\n".join(BRUTE_FORCE_LINES) + "\n"

        # "evtx" inside the name, or as a name without a dot in front, is not the suffix.
        # Neither is a suffix that only looks like it: ".evt" is the older Windows
        # log format, which the .evtx reader cannot read, and ".evtx2" is no format at all.
        for name in ("auth.log", "export.evtx.txt", "evtx", "no_suffix", "old.evt", "export.evtx2"):
            with self.subTest(name=name):
                log_path = Path(folder.name) / name
                log_path.write_text(content, encoding="utf-8")
                analysis = detection.analyze(log_path)
                self.assertEqual(helpers.flat_findings(analysis["ip_results"]), BRUTE_FORCE_FINDINGS)

    def write_leap_day_log(self) -> Path:
        """Write the five Feb 29 failures to a file in a temporary folder and return its path."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        log_path = Path(folder.name) / "auth.log"
        log_path.write_text("\n".join(helpers.LEAP_DAY_BRUTE_FORCE_LINES) + "\n", encoding="utf-8")
        return log_path

    def test_the_year_to_assume_reaches_the_ssh_timestamps(self):
        # Feb 29 exists in 2024 and not in 2025. Without a readable time the
        # five failures cannot be placed in a window, so nothing fires.
        log_path = self.write_leap_day_log()
        in_leap_year = detection.analyze(log_path, assume_year=2024)
        self.assertEqual(helpers.flat_findings(in_leap_year["ip_results"]), helpers.LEAP_DAY_BRUTE_FORCE_FINDINGS)
        in_other_year = detection.analyze(log_path, assume_year=2025)
        self.assertEqual(in_other_year["ip_results"], {})

    def test_the_year_to_assume_can_be_passed_as_the_fifth_argument(self):
        log_path = self.write_leap_day_log()
        analysis = detection.analyze(log_path, None, None, None, 2024)
        self.assertEqual(helpers.flat_findings(analysis["ip_results"]), helpers.LEAP_DAY_BRUTE_FORCE_FINDINGS)

    def test_the_year_to_assume_changes_the_dates_of_the_findings_and_nothing_else(self):
        # The sample stays inside one day and has no Feb 29, so every year
        # gives the same findings. Only the times a finding reports differ.
        ioc_ips = detection.load_iocs(helpers.PROJECT_DIR / THE_IOC_LIST)
        log_path = helpers.PROJECT_DIR / AUTH_LOG
        expected = helpers.flat_findings(detection.analyze(log_path, ioc_ips, assume_year=2024)["ip_results"])
        self.assertTrue(expected, "a comparison of two empty results proves nothing")

        for year in (1, 2025, 2031, 9999):
            with self.subTest(year=year):
                analysis = detection.analyze(log_path, ioc_ips, assume_year=year)
                self.assertEqual(helpers.flat_findings(analysis["ip_results"]), expected)
                first_finding = analysis["ip_results"]["185.10.10.10"]["findings"][0]
                self.assertEqual(first_finding["first_seen"], f"{year:04d}-07-10T22:11:03")

    def test_the_year_to_assume_does_not_touch_windows_events(self):
        ioc_ips = detection.load_iocs(helpers.PROJECT_DIR / THE_IOC_LIST)
        log_path = helpers.PROJECT_DIR / WINDOWS_LOG
        expected = detection.analyze(log_path, ioc_ips, assume_year=2024)
        self.assertTrue(expected["ip_results"], "a comparison of two empty results proves nothing")
        for year in (1, 2031):
            with self.subTest(year=year):
                self.assertEqual(detection.analyze(log_path, ioc_ips, assume_year=year), expected)

    def test_a_year_to_assume_that_is_not_a_year_is_refused(self):
        with self.assertRaises(ValueError) as caught:
            detection.analyze(helpers.PROJECT_DIR / AUTH_LOG, assume_year=0)
        self.assertEqual(str(caught.exception), "assume_year must be a whole number from 1 to 9999, not 0")

    def test_log_and_ioc_list_may_write_one_address_in_different_ways(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        log_path = Path(folder.name) / "auth.log"
        log_path.write_text("\n".join(helpers.SPELLING_LOG_LINES) + "\n", encoding="utf-8")
        ioc_path = Path(folder.name) / "iocs.txt"
        ioc_path.write_text("\n".join(helpers.SPELLING_IOC_ENTRIES) + "\n", encoding="utf-8")

        # The list read from a file, as the command line does it.
        from_file = detection.analyze(log_path, detection.load_iocs(ioc_path), assume_year=2026)
        self.assertEqual(helpers.flat_findings(from_file["ip_results"]), helpers.SPELLING_FINDINGS)
        # The same entries handed over as they are, without load_iocs.
        handed_over = detection.analyze(log_path, set(helpers.SPELLING_IOC_ENTRIES), assume_year=2026)
        self.assertEqual(handed_over, from_file)

    def test_the_path_may_be_given_as_text(self):
        for sample in (AUTH_LOG, WINDOWS_LOG):
            with self.subTest(sample=sample):
                log_path = helpers.PROJECT_DIR / sample
                from_text = detection.analyze(str(log_path), assume_year=2026)
                self.assertEqual(from_text, detection.analyze(log_path, assume_year=2026))
                self.assertTrue(from_text["ip_results"], "a comparison of two empty results proves nothing")

    def test_a_path_given_as_text_still_selects_the_evtx_reader_by_its_suffix(self):
        asked_for = []

        def pretend_parse_evtx(file_path):
            """Note the path and hand back five failed logins."""
            asked_for.append(file_path)
            return helpers.parse(BRUTE_FORCE_LINES)

        real_parse_evtx = parsing.parse_evtx
        parsing.parse_evtx = pretend_parse_evtx
        self.addCleanup(setattr, parsing, "parse_evtx", real_parse_evtx)

        analysis = detection.analyze("no_such_folder/Security.EVTX")
        self.assertEqual(asked_for, [Path("no_such_folder") / "Security.EVTX"])
        self.assertEqual(helpers.flat_findings(analysis["ip_results"]), BRUTE_FORCE_FINDINGS)

    def test_a_sample_saved_as_utf16_or_with_a_byte_order_mark_gives_the_same_analysis(self):
        # What a Windows machine may do to a log on its way to the analyst:
        # PowerShell 5 saves text as UTF-16, and some editors put a byte order
        # mark in front of UTF-8. Neither changes what is in the log. UTF-16
        # can also come without a mark; read as UTF-8, such a log looked clean.
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)

        for sample in (AUTH_LOG, WINDOWS_LOG):
            text = (helpers.PROJECT_DIR / sample).read_bytes().decode("utf-8")
            expected = detection.analyze(helpers.PROJECT_DIR / sample, assume_year=2026)
            self.assertTrue(expected["ip_results"], "a comparison of two empty results proves nothing")
            saved_as = {
                "UTF-16, low byte first": b"\xff\xfe" + text.encode("utf-16-le"),
                "UTF-16, high byte first": b"\xfe\xff" + text.encode("utf-16-be"),
                "UTF-8 with a mark": b"\xef\xbb\xbf" + text.encode("utf-8"),
                "UTF-16 without a mark, low byte first": text.encode("utf-16-le"),
                "UTF-16 without a mark, high byte first": text.encode("utf-16-be"),
            }
            for description, content in saved_as.items():
                with self.subTest(sample=sample, saved_as=description):
                    log_path = Path(folder.name) / "copy.log"
                    log_path.write_bytes(content)
                    # A line the parser cannot read would be reported here. The
                    # first line is the one a left-over mark would spoil.
                    messages = []
                    analysis = detection.analyze(log_path, on_skip=messages.append, assume_year=2026)
                    self.assertEqual(messages, [])
                    self.assertEqual(analysis, expected)


class AnalyzerErrorTests(unittest.TestCase):
    def message_of_the_error(self, log_path: Path) -> str:
        """Run analyze() where it is expected to give up; return the message of the AnalyzerError it raises."""
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            with self.assertRaises(parsing.AnalyzerError) as caught:
                detection.analyze(log_path)
        # The message travels in the error. Printing it is left to the command line.
        self.assertEqual(printed.getvalue(), "")
        return str(caught.exception)

    def test_it_is_an_ordinary_exception(self):
        # SystemExit, which the engine used to raise, is not an Exception: a
        # caller's `except Exception` does not catch it and the program stops.
        self.assertTrue(issubclass(parsing.AnalyzerError, Exception))
        self.assertFalse(issubclass(parsing.AnalyzerError, SystemExit))

    def test_missing_log_file_raises_it_with_the_message_the_command_line_prints(self):
        # The same path as the golden case "missing_log". print() adds the line break.
        message = self.message_of_the_error(Path("tests/fixtures/no_such_file.log"))
        self.assertEqual(message, "[!] File Not Found: tests/fixtures/no_such_file.log")
        self.assertEqual(message + "\n", golden.read_golden(golden.stdout_path("missing_log")))

    def test_evtx_file_without_the_library_raises_it_with_the_message_the_command_line_prints(self):
        # Evtx is None in the engine when python-evtx is not installed. Setting
        # it by hand makes this test the same on a machine that has the library.
        self.addCleanup(setattr, parsing, "Evtx", parsing.Evtx)
        parsing.Evtx = None

        message = self.message_of_the_error(helpers.FIXTURES_DIR / "x.evtx")
        self.assertEqual(
            message,
            "[!] Raw .evtx parsing requires the python-evtx package.\n"
            "[!] Install it with: pip install python-evtx",
        )
        self.assertEqual(message + "\n", golden.read_golden(golden.stdout_path("evtx_without_library")))

    def test_log_that_is_not_text_raises_it(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        log_path = Path(folder.name) / "latin1.log"
        # E9 is the letter e with an acute accent in Latin-1. It is not valid UTF-8.
        log_path.write_bytes(BRUTE_FORCE_LINES[0].encode("ascii") + b"\ncaf\xe9 login\n")
        self.assertEqual(
            self.message_of_the_error(log_path),
            f"[!] Could not read {log_path} as text (expected UTF-8 or UTF-16)",
        )

    def test_folder_in_place_of_the_log_raises_it(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        log_path = Path(folder.name)
        # The words behind the colon are the operating system's ("Is a directory").
        reason = helpers.why_opening_fails(log_path, "rb")
        self.assertEqual(self.message_of_the_error(log_path), f"[!] Could not read {log_path}: {reason}")


class MainTests(unittest.TestCase):
    """
    main() turns an AnalyzerError into one printed line and exit code 1. That
    is right for a problem the user can fix, such as a wrong file name. Any
    other error is a mistake in the code, and it must stay a crash with a
    traceback, so that it is seen and repaired.

    The golden cases cannot check this, because none of their inputs makes the
    engine crash. So this test calls main() inside the test process, with
    analyze() replaced by a stand-in that fails.
    """

    def test_an_error_that_is_not_an_analyzer_error_is_not_caught(self):
        # If main() is ever changed to catch every Exception, a bug in the
        # engine would come out as a tidy message with exit code 1. This test
        # then fails, with SystemExit in the place of the ValueError.
        def analyze_with_a_bug(log_path, ioc=None, thresholds=None, on_skip=None, assume_year=None, web_login_paths=()):
            """Stand in for analyze() and fail the way a programming mistake would."""
            raise ValueError("a bug inside the engine")

        real_analyze = detection.analyze
        detection.analyze = analyze_with_a_bug
        self.addCleanup(setattr, detection, "analyze", real_analyze)

        # main() reads its arguments from sys.argv. The file is never opened.
        real_argv = sys.argv
        sys.argv = ["main.py", "-l", "any.log"]
        self.addCleanup(setattr, sys, "argv", real_argv)

        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            with self.assertRaises(ValueError):
                cli.main()
        self.assertEqual(printed.getvalue(), "")


class OnSkipTests(unittest.TestCase):
    """
    The engine prints nothing about lines it skips. A caller that wants to know
    passes a function as on_skip. The command line passes print for the IOC
    list, and for the log only with --show-skipped.

    These tests use the log and the IOC list of the golden cases "skips_...":
    7 of the log's lines are not recognised and 2 lines of the IOC list are
    no entries.
    """

    maxDiff = None

    SKIPS_LOG = helpers.PROJECT_DIR / golden.SKIPS_LOG
    SKIPS_IOC_LIST = helpers.PROJECT_DIR / golden.SKIPS_IOC_LIST

    def test_without_on_skip_the_engine_prints_nothing(self):
        printed = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(errors):
            ioc_ips = detection.load_iocs(self.SKIPS_IOC_LIST)
            analysis = detection.analyze(self.SKIPS_LOG, ioc_ips)
        self.assertEqual((printed.getvalue(), errors.getvalue()), ("", ""))
        # It did read both files: this source is on the IOC list and in the log.
        self.assertEqual(finding_types_by_ip(analysis)["203.0.113.50"], ["IOC Match", "Password Spraying"])
        # The lines of the IOC list that were no entries are in the analysis all the same.
        self.assertEqual(analysis["input"]["ioc_rejected"], ["bad-host.example", "203.0.113.999"])

    def test_on_skip_gets_one_message_for_every_skipped_log_line(self):
        messages = []
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            detection.analyze(self.SKIPS_LOG, on_skip=messages.append)
        self.assertEqual(len(messages), 7)
        self.assertEqual(messages[0], (
            "[!] Unsupported log line skipped: "
            "# exported from the lab bastion; several lines are not login events"
        ))
        self.assertEqual(messages[-1], "[!] Unsupported log line skipped: this line is plain text")
        # The messages went to on_skip only.
        self.assertEqual(printed.getvalue(), "")

    def test_the_analysis_is_the_same_with_and_without_on_skip(self):
        messages = []
        with_on_skip = detection.analyze(self.SKIPS_LOG, on_skip=messages.append, assume_year=2026)
        self.assertEqual(with_on_skip, detection.analyze(self.SKIPS_LOG, assume_year=2026))
        self.assertTrue(with_on_skip["ip_results"], "a comparison of two empty results proves nothing")

    def test_on_skip_is_not_called_for_a_log_in_which_every_line_is_read(self):
        for sample in (AUTH_LOG, WINDOWS_LOG):
            with self.subTest(sample=sample):
                messages = []
                detection.analyze(helpers.PROJECT_DIR / sample, on_skip=messages.append)
                self.assertEqual(messages, [])

    def test_the_messages_and_the_report_together_are_what_the_command_line_prints(self):
        # What main() does, step by step, with a list in the place of print:
        # the rejected lines of the IOC list first, then the JSON report. The
        # log lines that are not login events are only counted, so main()
        # passes no on_skip to analyze() unless --show-skipped asks for them.
        messages = []
        ioc_ips = detection.load_iocs(self.SKIPS_IOC_LIST, on_skip=messages.append)
        self.assertEqual(len(messages), 2)
        analysis = detection.analyze(self.SKIPS_LOG, ioc_ips, assume_year=2026)
        self.assertEqual(analysis["input"]["not_recognised"], 7)

        # With --json the messages go to stderr and the report alone to stdout.
        # print() ends every message with a line break.
        said = "".join(message + "\n" for message in messages)
        report = json.dumps(reporting.json_report(analysis), indent=4) + "\n"
        self.assertEqual(said, golden.read_golden(golden.stderr_path("skips_json")))
        self.assertEqual(report, golden.read_golden(golden.stdout_path("skips_json")))


class DemoLogTests(unittest.TestCase):
    """
    The demo log sample_logs/modern_auth.log with iocs/demo_iocs.txt.

    Its golden case shows the whole report. These tests say what the demo is
    for, so that a later change to the log cannot quietly lose it.
    """

    def setUp(self):
        """Analyse the demo log with its IOC list at the default thresholds."""
        ioc_list = detection.load_iocs(helpers.PROJECT_DIR / golden.DEMO_IOC_LIST)
        self.analysis = detection.analyze(helpers.PROJECT_DIR / golden.DEMO_LOG, ioc_list, assume_year=2026)

    def all_findings(self) -> list:
        """Return every finding of the analysis, of sources and of accounts."""
        findings = []
        for results in (self.analysis["ip_results"], self.analysis["account_results"]):
            for result in results.values():
                findings += result["findings"]
        return findings

    def test_every_login_rule_fires_at_least_once(self):
        # The demo log holds logins only; the web rules have a demo of their own.
        fired = {finding["type"] for finding in self.all_findings()}
        self.assertEqual(fired, set(detection.RULE_ORDER) - set(webrules.WEB_RULES))

    def test_the_spray_that_ends_in_a_login_is_critical(self):
        result = self.analysis["ip_results"]["198.51.100.90"]
        self.assertEqual(result["max_severity"], "CRITICAL")
        self.assertEqual(
            [finding["type"] for finding in result["findings"]],
            ["Suspicious Login Success", "Password Spraying"],
        )

    def test_the_ioc_list_matches_a_range_and_a_single_address(self):
        entries = []
        for finding in self.all_findings():
            if finding["type"] == "IOC Match":
                entries.append(finding["details"].split("(entry ", 1)[1].split(")", 1)[0])
        self.assertEqual(sorted(entries), ["192.0.2.0/24", "203.0.113.200"])

    def test_some_sources_stay_just_under_a_threshold(self):
        self.assertGreaterEqual(len(self.analysis["near_misses"]), 2)

    def test_the_address_named_in_the_forged_user_name_stays_clean(self):
        self.assertNotIn("10.20.0.15", self.analysis["ip_results"])


class WebDemoLogTests(unittest.TestCase):
    """
    The demo access log sample_logs/web_access.log with iocs/demo_iocs.txt.

    Its golden cases show the whole report. These tests say what the demo is for.
    """

    def setUp(self):
        """Analyse the demo access log with the demo IOC list at the default thresholds."""
        ioc_list = detection.load_iocs(helpers.PROJECT_DIR / golden.DEMO_IOC_LIST)
        self.analysis = detection.analyze(helpers.PROJECT_DIR / golden.WEB_DEMO_LOG, ioc_list)

    def test_every_line_is_a_web_request(self):
        counts = self.analysis["input"]
        self.assertEqual((counts["events"], counts["not_recognised"]), (0, 0))
        self.assertEqual(counts["web_requests"], counts["read"])
        self.assertTrue(100 <= counts["read"] <= 150)

    def test_every_web_rule_fires_at_least_once(self):
        fired = set()
        for result in self.analysis["ip_results"].values():
            for finding in result["findings"]:
                fired.add(finding["type"])
        self.assertEqual(fired, set(webrules.WEB_RULES) | {"IOC Match"})

    def test_the_guesser_who_got_a_redirect_and_the_one_who_stopped_short(self):
        result = self.analysis["ip_results"]["203.0.113.45"]
        self.assertEqual(
            [finding["type"] for finding in result["findings"]],
            ["Possible Web Login Success", "Web Login Brute Force"],
        )
        self.assertEqual(
            [(near_miss["type"], near_miss["subject"]) for near_miss in self.analysis["near_misses"]],
            [("Web Login Brute Force", "198.51.100.61")],
        )

    def test_the_git_folder_handed_over_is_high_and_the_env_file_not_found_is_medium(self):
        severities = {}
        for ip, result in self.analysis["ip_results"].items():
            for finding in result["findings"]:
                if finding["type"] == "Sensitive File Request":
                    severities[ip] = (finding["severity"], finding["answered_200"])
        self.assertEqual(severities, {
            "198.51.100.150": ("HIGH", ["/.git/config"]),
            "203.0.113.99": ("MEDIUM", []),
        })


if __name__ == "__main__":
    unittest.main()
