"""
The reports, checked as functions: reporting.py lays out an analysis and computes nothing about detection.

The analyses here are made by the real engine from a few synthetic lines
(helpers.analyze_lines), so the reports are tested on the shapes the engine
really produces. The golden files in test_cli_golden.py show whole reports.

Run from the leonis/ folder:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import unittest

import helpers
from helpers import detection, reporting

# Five failed logins for one user from one address inside five minutes: lines 1 to 5.
BRUTE_FORCE_LINES = [helpers.ssh_fail(seconds, "203.0.113.5", "admin") for seconds in (0, 10, 20, 30, 40)]


def account_attack_lines() -> list:
    """Return guesses against one account from five different addresses: a Distributed Brute Force."""
    lines = []
    for number in range(1, 6):
        lines.append(helpers.ssh_fail(number * 10, f"198.51.100.{number}", "root", host="web01"))
    return lines


class NumberRangeTests(unittest.TestCase):
    def test_runs_of_numbers_become_ranges(self):
        cases = {
            (): "",
            (9,): "9",
            (3, 4): "3-4",
            (3, 4, 5, 9): "3-5, 9",
            (1, 3, 5): "1, 3, 5",
            (1, 2, 3, 7, 8, 20): "1-3, 7-8, 20",
        }
        for numbers, expected in cases.items():
            with self.subTest(numbers=numbers):
                self.assertEqual(reporting.collapse_numbers(list(numbers)), expected)

    def test_one_line_is_singular_and_more_are_plural(self):
        self.assertEqual(reporting.evidence_text([6], 1, "line"), "line 6")
        self.assertEqual(reporting.evidence_text([3, 4, 5, 9], 4, "line"), "lines 3-5, 9")
        self.assertEqual(reporting.evidence_text([7], 1, "record"), "record 7")
        self.assertEqual(reporting.evidence_text([7, 8], 2, "record"), "records 7-8")

    def test_numbers_cut_from_the_list_are_counted(self):
        # The analysis keeps at most 50 line numbers; evidence_total has them all.
        self.assertEqual(
            reporting.evidence_text(list(range(1, 51)), 61, "line"),
            "lines 1-50 (+11 more)",
        )
        # One line kept of several is still "lines".
        self.assertEqual(reporting.evidence_text([12], 3, "line"), "lines 12 (+2 more)")

    def test_the_time_of_the_evidence(self):
        self.assertEqual(
            reporting.time_span_text("2026-07-10T08:00:00", "2026-07-10T08:00:40"),
            " (2026-07-10 08:00:00 to 2026-07-10 08:00:40)",
        )
        self.assertEqual(
            reporting.time_span_text("2026-07-10T08:00:00", "2026-07-10T08:00:00"),
            " (2026-07-10 08:00:00)",
        )
        # No time at all: no empty brackets.
        self.assertEqual(reporting.time_span_text(None, None), "")


class HeaderTests(unittest.TestCase):
    def test_the_input_line_counts_lines_events_and_lines_not_recognised(self):
        input_part = {
            "unit": "line", "read": 25, "events": 21, "web_requests": 0, "not_recognised": 4, "ioc_rejected": [],
        }
        self.assertEqual(
            reporting.input_line(input_part),
            "Input: 25 lines read, 21 login events, 4 lines not recognised",
        )

    def test_the_input_line_leaves_out_what_is_zero_or_unknown_and_uses_the_singular(self):
        every_line_read = {
            "unit": "line", "read": 1, "events": 1, "web_requests": 0, "not_recognised": 0, "ioc_rejected": [],
        }
        self.assertEqual(reporting.input_line(every_line_read), "Input: 1 line read, 1 login event")
        # An .evtx file does not say how many records it holds.
        evtx = {
            "unit": "record", "read": None, "events": 12, "web_requests": 0, "not_recognised": None, "ioc_rejected": [],
        }
        self.assertEqual(reporting.input_line(evtx), "Input: 12 login events")

    def test_the_input_line_counts_web_requests_apart_from_login_events(self):
        both = {
            "unit": "line", "read": 500, "events": 12, "web_requests": 470, "not_recognised": 18, "ioc_rejected": [],
        }
        self.assertEqual(
            reporting.input_line(both),
            "Input: 500 lines read, 470 web requests, 12 login events, 18 lines not recognised",
        )
        # Web requests alone: no "0 login events".
        web_only = {
            "unit": "line", "read": 1, "events": 0, "web_requests": 1, "not_recognised": 0, "ioc_rejected": [],
        }
        self.assertEqual(reporting.input_line(web_only), "Input: 1 line read, 1 web request")
        # Neither: the line says so, as it always did.
        nothing = {
            "unit": "line", "read": 4, "events": 0, "web_requests": 0, "not_recognised": 4, "ioc_rejected": [],
        }
        self.assertEqual(reporting.input_line(nothing), "Input: 4 lines read, 0 login events, 4 lines not recognised")

    def test_the_flagged_line_counts_sources_accounts_and_near_misses(self):
        # One source with Brute Force (HIGH), five sources that each only try
        # once, and the account they share: Distributed Brute Force (HIGH).
        analysis = helpers.analyze_lines(BRUTE_FORCE_LINES + account_attack_lines())
        self.assertEqual(
            reporting.flagged_line(analysis),
            "Flagged: 1 source IP, 1 account | CRITICAL 0, HIGH 2, MEDIUM 0 | almost flagged: 0",
        )

    def test_the_flagged_line_counts_a_source_once_under_its_highest_severity(self):
        # One source, two findings: Suspicious Login Success (CRITICAL) and
        # Brute Force (HIGH). It is one CRITICAL source, not one of each.
        lines = BRUTE_FORCE_LINES + [helpers.ssh_ok(50, "203.0.113.5", "admin")]
        analysis = helpers.analyze_lines(lines)
        self.assertEqual(
            reporting.flagged_line(analysis),
            "Flagged: 1 source IP, 0 accounts | CRITICAL 1, HIGH 0, MEDIUM 0 | almost flagged: 0",
        )
        self.assertEqual(reporting.flagged_by_severity(analysis), {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0})

    def test_the_severities_of_the_flagged_line_add_up_to_the_sources_and_accounts(self):
        # The shipped sample: four flagged sources with six findings between them.
        analysis = detection.analyze(
            helpers.PROJECT_DIR / "sample_logs" / "auth.log", {"185.10.10.10", "45.33.32.156"}, assume_year=2026)
        self.assertEqual(
            reporting.flagged_line(analysis),
            "Flagged: 4 source IPs, 0 accounts | CRITICAL 1, HIGH 2, MEDIUM 1 | almost flagged: 3",
        )

    def test_findings_by_severity_counts_findings_not_sources(self):
        # The same source in the JSON summary: two findings, one of each severity.
        lines = BRUTE_FORCE_LINES + [helpers.ssh_ok(50, "203.0.113.5", "admin")]
        analysis = helpers.analyze_lines(lines)
        self.assertEqual(
            reporting.findings_by_severity(analysis),
            {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0},
        )


class TextReportTests(unittest.TestCase):
    maxDiff = None

    def test_a_finding_shows_its_attack_id_and_its_evidence(self):
        report = reporting.text_report(helpers.analyze_lines(BRUTE_FORCE_LINES))
        self.assertIn(
            "IP: 203.0.113.5 (external)\n"
            "Max Severity: HIGH\n"
            "  - [HIGH] Brute Force (T1110.001): 5 failed logins against user 'admin' on host 'server' within 5 minutes\n"
            "      evidence: lines 1-5 (2026-07-10 08:00:00 to 2026-07-10 08:00:40)\n"
            "----------------------------------------\n",
            report,
        )

    def test_a_rule_without_an_attack_id_shows_none(self):
        analysis = helpers.analyze_lines([helpers.ssh_fail(0, "203.0.113.5", "admin")], ioc={"203.0.113.5"})
        report = reporting.text_report(analysis)
        self.assertIn("  - [HIGH] IOC Match: Address is on the IOC list", report)
        self.assertIn("      evidence: line 1 (2026-07-10 08:00:00)\n", report)

    def test_a_quiet_log_gives_the_all_clear_after_the_header_and_no_empty_section(self):
        lines = [helpers.ssh_ok(0, "192.168.1.10", "analyst")]
        report = reporting.text_report(helpers.analyze_lines(lines))
        self.assertEqual(report, (
            "\n"
            "=== SOC ANALYSIS REPORT ===\n"
            "\n"
            "Input: 1 login event\n"
            "Flagged: 0 source IPs, 0 accounts | CRITICAL 0, HIGH 0, MEDIUM 0 | almost flagged: 0\n"
            "\n"
            "[+] No suspicious activity detected.\n"
        ))

    def test_each_section_appears_only_with_content(self):
        # Brute Force from one source: an IP block, but no accounts and no near misses.
        report = reporting.text_report(helpers.analyze_lines(BRUTE_FORCE_LINES))
        self.assertIn("IP: 203.0.113.5", report)
        self.assertNotIn("[+] No suspicious activity detected.", report)
        self.assertNotIn("=== ACCOUNTS UNDER ATTACK ===", report)
        self.assertNotIn("=== ALMOST FLAGGED ===", report)
        self.assertNotIn("=== LINES NOT RECOGNISED ===", report)

        # Five sources against one account: only the account is flagged.
        report = reporting.text_report(helpers.analyze_lines(account_attack_lines()))
        self.assertNotIn("IP: ", report)
        self.assertIn(
            "\n"
            "=== ACCOUNTS UNDER ATTACK ===\n"
            "Account: root on web01\n"
            "Max Severity: HIGH\n"
            "  - [HIGH] Distributed Brute Force (T1110): Account 'root' on host 'web01' received failed logins "
            "from 5 source IPs within 5 minutes\n"
            "      evidence: lines 1-5 (2026-07-10 08:00:10 to 2026-07-10 08:00:50)\n"
            "----------------------------------------\n",
            report,
        )

    def test_a_near_miss_is_listed_with_its_subject_and_evidence(self):
        report = reporting.text_report(helpers.analyze_lines(BRUTE_FORCE_LINES[:4]))
        self.assertTrue(report.endswith(
            "[+] No suspicious activity detected.\n"
            "\n"
            "=== ALMOST FLAGGED ===\n"
            "  - Brute Force, 203.0.113.5: 4 of 5 failed logins against user 'admin' on host 'server' "
            "within 5 minutes\n"
            "      evidence: lines 1-4 (2026-07-10 08:00:00 to 2026-07-10 08:00:30)\n"
        ))

    def test_at_most_twenty_near_misses_are_listed(self):
        # 25 sources, each one guess short of Brute Force against an account of its own.
        lines = []
        for number in range(1, 26):
            for seconds in (0, 10, 20, 30):
                lines.append(helpers.ssh_fail(seconds, f"198.51.100.{number}", f"user{number}"))
        analysis = helpers.analyze_lines(lines)
        self.assertEqual(len(analysis["near_misses"]), 25)

        report = reporting.text_report(analysis)
        self.assertEqual(report.count("  - Brute Force, "), 20)
        self.assertTrue(report.endswith("  (+5 more, see --json)\n"))

    def test_sources_are_ordered_by_severity_then_by_address_as_a_number(self):
        lines = []
        # Three HIGH Brute Force sources; as text "10..." would come before "9...".
        for ip in ("10.0.0.5", "9.9.9.9", "203.0.113.5"):
            lines += [helpers.ssh_fail(seconds, ip, "admin") for seconds in (0, 10, 20, 30, 40)]
        # One CRITICAL source: brute force, then a login.
        lines += [helpers.ssh_fail(seconds, "192.0.2.1", "root") for seconds in (0, 10, 20, 30, 40)]
        lines.append(helpers.ssh_ok(50, "192.0.2.1", "root"))
        report = reporting.text_report(helpers.analyze_lines(lines))

        order = [line for line in report.splitlines() if line.startswith("IP: ")]
        self.assertEqual(order, [
            "IP: 192.0.2.1 (external)",
            "IP: 9.9.9.9 (external)",
            "IP: 10.0.0.5 (internal)",
            "IP: 203.0.113.5 (external)",
        ])

    def test_a_log_without_login_events_gets_a_warning_not_an_all_clear(self):
        analysis = helpers.analyze_lines([])
        analysis["input"]["read"] = 3
        analysis["input"]["not_recognised"] = 3
        report = reporting.text_report(analysis)
        self.assertIn(
            "\n[!] No login events were recognised in this file (3 lines read). "
            "This is not the same as a clean log.\n",
            report,
        )
        self.assertNotIn("No suspicious activity", report)

    def test_a_log_of_web_requests_alone_gets_no_warning(self):
        analysis = helpers.analyze_lines([helpers.web_line(0, "198.51.100.23")])
        analysis["input"]["read"] = 1
        analysis["input"]["not_recognised"] = 0
        report = reporting.text_report(analysis)
        self.assertNotIn("No login events", report)
        self.assertIn("\nInput: 1 line read, 1 web request\n", report)
        self.assertIn("\n[+] No suspicious activity detected.\n", report)

    def test_lines_not_recognised_are_listed_only_when_given_and_without_control_characters(self):
        analysis = helpers.analyze_lines(BRUTE_FORCE_LINES)
        self.assertNotIn("LINES NOT RECOGNISED", reporting.text_report(analysis, []))

        messages = ["[!] Unsupported log line skipped: bell\x07 and escape\x1b[31m"]
        report = reporting.text_report(analysis, messages)
        self.assertTrue(report.endswith(
            "\n"
            "=== LINES NOT RECOGNISED ===\n"
            "[!] Unsupported log line skipped: bell? and escape?[31m\n"
        ))

    def test_no_control_character_from_a_log_reaches_either_report(self):
        # Five failures from a source whose user name, host name and address
        # each carry an escape character, a bell or a "delete". Without the
        # cleaning in the readers the text report would hand them to the terminal.
        lines = [
            helpers.ssh_line(seconds, "Failed password for ad\x1b[2Jmin from 203.0.113.5%\x07 port 50000 ssh2",
                             host="ser\x7fver")
            for seconds in (0, 10, 20, 30, 40)
        ]
        analysis = helpers.analyze_lines(lines)
        report = reporting.text_report(analysis)
        self.assertIn("IP: 203.0.113.5%? (unknown)", report)
        self.assertIn("5 failed logins against user 'ad?[2Jmin' on host 'ser?ver' within 5 minutes", report)
        # A line break is the one control character a report is made with.
        control_characters = [
            character for character in report
            if (ord(character) < 32 or ord(character) == 127) and character != "\n"
        ]
        self.assertEqual(control_characters, [])

        # The same names as data: nothing in the JSON report carries one either.
        json_report = reporting.json_report(analysis)
        self.assertEqual(list(json_report["results"]), ["203.0.113.5%?"])
        finding = json_report["results"]["203.0.113.5%?"]["findings"][0]
        self.assertEqual((finding["users"], finding["hosts"]), (["ad?[2Jmin"], ["ser?ver"]))

    def test_no_character_of_the_second_control_block_and_no_line_separator_reaches_either_report(self):
        # The same for U+0080 to U+009F and the separators U+2028 and U+2029.
        # A terminal reads U+009B as the start of a colour or cursor command,
        # and a separator would break a line of the report in two.
        lines = [
            helpers.ssh_line(seconds, "Failed password for adm\u009b31min\u2028x\u0085y from 203.0.113.5 port 50000 ssh2",
                             host="ser\u2029ver")
            for seconds in (0, 10, 20, 30, 40)
        ]
        analysis = helpers.analyze_lines(lines)
        skipped = ["[!] Unsupported log line skipped: next\u0085line and colour\u009b31m"]
        report = reporting.text_report(analysis, skipped)
        self.assertIn("5 failed logins against user 'adm?31min?x?y' on host 'ser?ver' within 5 minutes", report)
        self.assertTrue(report.endswith("\n[!] Unsupported log line skipped: next?line and colour?31m\n"))
        unwanted = [
            character for character in report
            if 0x80 <= ord(character) <= 0x9F or character in ("\u2028", "\u2029")
        ]
        self.assertEqual(unwanted, [])

        json_report = reporting.json_report(analysis)
        finding = json_report["results"]["203.0.113.5"]["findings"][0]
        self.assertEqual((finding["users"], finding["hosts"]), (["adm?31min?x?y"], ["ser?ver"]))

    def test_printable_is_the_one_replacement_the_readers_use(self):
        self.assertEqual(reporting.printable("bell\x07 and escape\x1b[31m"), "bell? and escape?[31m")
        self.assertEqual(reporting.printable("plain"), "plain")


class SweepTests(unittest.TestCase):
    maxDiff = None

    def test_the_table_of_a_rule_marks_the_current_threshold(self):
        sweep_of_rule = {
            "flag": "--bf-threshold",
            "current": 5,
            "steps": [
                {"threshold": 1, "flagged": 6}, {"threshold": 2, "flagged": 2}, {"threshold": 3, "flagged": 1},
                {"threshold": 4, "flagged": 1}, {"threshold": 5, "flagged": 1}, {"threshold": 6, "flagged": 0},
            ],
        }
        self.assertEqual(reporting.sweep_table_lines("Brute Force", sweep_of_rule), [
            "",
            "Brute Force (--bf-threshold)",
            "  threshold    1    2    3    4   5*    6",
            "  flagged      6    2    1    1    1    0",
        ])

    def test_wide_numbers_keep_the_two_rows_lined_up(self):
        sweep_of_rule = {"flag": "--bf-threshold", "current": 1, "steps": [
            {"threshold": 1, "flagged": 20000}, {"threshold": 2, "flagged": 0},
        ]}
        lines = reporting.sweep_table_lines("Brute Force", sweep_of_rule)
        self.assertEqual(lines[2:], [
            "  threshold    1*    2",
            "  flagged   20000    0",
        ])

    def test_at_most_twelve_thresholds_are_shown_around_the_current_one(self):
        steps = [{"threshold": number, "flagged": 0} for number in range(1, 51)]
        shown = [step["threshold"] for step in reporting.visible_steps(steps, 20)]
        self.assertEqual(shown, list(range(14, 26)))
        # Near either end the twelve columns stay together.
        shown = [step["threshold"] for step in reporting.visible_steps(steps, 2)]
        self.assertEqual(shown, list(range(1, 13)))
        shown = [step["threshold"] for step in reporting.visible_steps(steps, 50)]
        self.assertEqual(shown, list(range(39, 51)))
        # Twelve or fewer are all shown.
        self.assertEqual(reporting.visible_steps(steps[:12], 5), steps[:12])

    def test_the_sweep_appears_only_when_asked_for(self):
        analysis = helpers.analyze_lines(BRUTE_FORCE_LINES)
        self.assertNotIn("THRESHOLD SWEEP", reporting.text_report(analysis))
        self.assertNotIn("sweep", reporting.json_report(analysis))

        report = reporting.text_report(analysis, show_sweep=True)
        self.assertIn("\n=== THRESHOLD SWEEP ===\n", report)
        # One table per rule the sweep covers, in the order of the analysis.
        titles = [line for line in report.splitlines() if line.endswith("-threshold)")]
        self.assertEqual(titles, [
            "Brute Force (--bf-threshold)",
            "Password Spraying (--spray-threshold)",
            "Multi-Host Targeting (--multi-host-threshold)",
            "Suspicious Login Success (--success-after-fail-threshold)",
            "Distributed Brute Force (--distributed-threshold)",
            "Web Login Brute Force (--web-login-threshold)",
            "Web Scanning (--web-scan-threshold)",
            "Possible Web Login Success (--success-after-fail-threshold)",
        ])
        self.assertEqual(reporting.json_report(analysis, include_sweep=True)["sweep"], analysis["sweep"])


class JsonReportTests(unittest.TestCase):
    maxDiff = None

    def test_the_summary_counts_sources_accounts_near_misses_and_findings(self):
        # Brute Force from one source, Distributed Brute Force on one account,
        # and a second source one guess short of Brute Force.
        near_miss_lines = [helpers.ssh_fail(seconds, "192.0.2.9", "bob") for seconds in (0, 10, 20, 30)]
        analysis = helpers.analyze_lines(BRUTE_FORCE_LINES + account_attack_lines() + near_miss_lines)
        report = reporting.json_report(analysis)
        self.assertEqual(report["summary"], {
            "total_flagged_ips": 1,
            "total_flagged_accounts": 1,
            "total_near_misses": 1,
            "findings_by_severity": {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 0},
        })

    def test_the_parts_of_the_analysis_are_passed_on_as_they_are(self):
        analysis = helpers.analyze_lines(BRUTE_FORCE_LINES)
        report = reporting.json_report(analysis)
        self.assertEqual(
            list(report),
            ["summary", "input", "thresholds", "results", "account_results", "near_misses"],
        )
        self.assertEqual(report["results"], analysis["ip_results"])
        self.assertEqual(report["input"], analysis["input"])
        self.assertEqual(report["thresholds"], analysis["thresholds"])


if __name__ == "__main__":
    unittest.main()
