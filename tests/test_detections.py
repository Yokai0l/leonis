"""
The detection rules, the time window and the source labels, and what is made
from the rules' candidates besides the findings: the near misses and the sweep.

Each rule is tested where it starts to fire and one step before that, at the
edge of its time window, for each of its severities, and for what a finding
reports about itself (count, hosts, users, times, evidence lines, ATT&CK label).

Times are seconds after helpers.BASE_TIME (2026-07-10 08:00:00). A list of test
lines is numbered from 1, so the evidence of a finding is the positions of its
lines in the list. The default settings are: brute force 5 failures, spraying
3 usernames, multi-host 3 hosts, success after 3 failures, distributed brute
force 5 sources, window 5 minutes (300 seconds, counted inclusively at both
ends), slow brute force 20 failures within 24 hours.

Run from the leonis/ folder:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import ipaddress
import json
import random
import time
import unittest
from datetime import timedelta

import helpers
from helpers import detection, parsing, ssh_fail, ssh_ok, win_fail, win_ok

EXTERNAL_IP = "203.0.113.5"
OTHER_EXTERNAL_IP = "198.51.100.23"
INTERNAL_IP = "10.0.0.5"
LOOPBACK_IP = "127.0.0.1"
NOT_AN_IP = "scanner.example"  # sshd can log a host name; the tool labels it "unknown"

# Every kind of source with its label.
SOURCES = (
    (EXTERNAL_IP, "external"),
    (INTERNAL_IP, "internal"),
    (LOOPBACK_IP, "loopback"),
    (NOT_AN_IP, "unknown"),
)

SECONDS_PER_HOUR = 60 * 60

# The keys every finding has, whatever its rule.
FINDING_KEYS = [
    "type", "severity", "details", "mitre", "hosts", "users",
    "count", "first_seen", "last_seen", "evidence", "evidence_total",
]


def types_for(result: dict, ip: str) -> list:
    """Return the finding types reported for one IP, in order ([] when the IP was not flagged)."""
    if ip not in result:
        return []
    return [finding["type"] for finding in result[ip]["findings"]]


def details_for(result: dict, ip: str, finding_type: str) -> list:
    """Return the details sentences of one finding type for one IP, in order."""
    return [finding["details"] for finding in findings_of(result, ip, finding_type)]


def findings_of(result: dict, ip: str, finding_type: str) -> list:
    """Return the findings of one type for one IP, in order ([] when there is none)."""
    if ip not in result:
        return []
    return [finding for finding in result[ip]["findings"] if finding["type"] == finding_type]


def only_finding(result: dict, ip: str, finding_type: str) -> dict:
    """Return the one finding of this type for this IP; fail when there is none or more than one."""
    found = findings_of(result, ip, finding_type)
    if len(found) != 1:
        raise AssertionError(f"expected one {finding_type} finding for {ip}, found {len(found)}")
    return found[0]


class WithinMinutesTests(unittest.TestCase):
    def inside(self, seconds: float, minutes: int = 5) -> bool:
        """Ask the engine whether a moment `seconds` after the start is inside the window."""
        start = helpers.at(0)
        return detection.within_minutes(start, start + timedelta(seconds=seconds), minutes)

    def test_same_moment_is_inside(self):
        self.assertTrue(self.inside(0))

    def test_exactly_the_window_length_is_inside(self):
        self.assertTrue(self.inside(300))

    def test_one_second_longer_is_outside(self):
        self.assertFalse(self.inside(301))

    def test_end_before_start_is_outside(self):
        self.assertFalse(self.inside(-1))

    def test_window_is_given_in_minutes(self):
        self.assertTrue(self.inside(60, minutes=1))
        self.assertFalse(self.inside(61, minutes=1))
        self.assertTrue(self.inside(120, minutes=2))
        self.assertFalse(self.inside(121, minutes=2))

    def test_a_fraction_of_a_second_is_not_rounded_away(self):
        # Windows times carry fractions of a second.
        self.assertTrue(self.inside(299.6))
        self.assertFalse(self.inside(300.4))
        self.assertFalse(self.inside(-0.4))

    def test_whole_days_between_two_moments_count(self):
        # The same time of day on the next day is a day later, not zero seconds later.
        self.assertFalse(self.inside(helpers.SECONDS_PER_DAY))
        self.assertFalse(self.inside(helpers.SECONDS_PER_DAY + 10))
        # And ten seconds further on the clock, but on the day before.
        self.assertFalse(self.inside(-helpers.SECONDS_PER_DAY + 10))


class IpContextTests(unittest.TestCase):
    def assert_label(self, label: str, addresses: list) -> None:
        """Check that the engine gives every one of these addresses the same label."""
        for address in addresses:
            with self.subTest(address=address):
                self.assertEqual(parsing.classify_ip_context(address), label)

    def test_first_and_last_address_of_each_private_range_are_internal(self):
        self.assert_label("internal", [
            "10.0.0.0", "10.255.255.255",
            "172.16.0.0", "172.31.255.255",
            "192.168.0.0", "192.168.255.255",
            "10.20.30.40", "172.20.1.1", "192.168.1.25",
        ])

    def test_addresses_just_outside_the_private_ranges_are_external(self):
        self.assert_label("external", [
            "9.255.255.255", "11.0.0.0",
            "172.15.255.255", "172.32.0.0",
            "192.167.255.255", "192.169.0.0",
        ])

    def test_public_and_documentation_addresses_are_external(self):
        self.assert_label("external", [
            "203.0.113.5", "198.51.100.23", "192.0.2.1", "2001:db8::1",
        ])

    def test_loopback_addresses(self):
        self.assert_label("loopback", ["127.0.0.1", "127.0.0.0", "127.255.255.255", "::1"])

    def test_addresses_just_outside_the_loopback_range_are_external(self):
        self.assert_label("external", ["126.255.255.255", "128.0.0.0"])

    # New: these four ranges used to be "external", so guessing from a machine
    # on the same network segment was rated like noise from the internet.
    def test_first_and_last_address_of_the_link_local_shared_and_ipv6_ranges_are_internal(self):
        self.assert_label("internal", [
            # IPv4 link-local, and the range providers share between customers (also used by mesh VPNs).
            "169.254.0.0", "169.254.255.255", "169.254.10.10",
            "100.64.0.0", "100.127.255.255", "100.100.100.100",
            # IPv6 unique-local and IPv6 link-local.
            "fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fd12:3456:789a::1",
            "fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe80::1",
        ])

    def test_addresses_just_outside_those_ranges_are_external(self):
        self.assert_label("external", [
            "169.253.255.255", "169.255.0.0",
            "100.63.255.255", "100.128.0.0",
            "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe00::",
            "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fec0::",
        ])

    def test_other_special_ranges_get_no_label_of_their_own(self):
        # "No address" and multicast. The documentation ranges are external
        # too (see above): Python's own is_private would call them private.
        self.assert_label("external", ["0.0.0.0", "224.0.0.1", "ff02::1"])
        self.assertTrue(ipaddress.ip_address("203.0.113.5").is_private)

    def test_an_ipv6_link_local_address_with_an_interface_name_is_internal(self):
        # sshd can log such an address with the interface it came in on.
        self.assert_label("internal", ["fe80::1%eth0"])

    # ::ffff:10.0.0.5 is the IPv6 way of writing the IPv4 address 10.0.0.5. A
    # server that listens on both protocols logs its IPv4 clients like that.
    # The label is the label of the IPv4 address inside.
    def test_an_ipv4_address_in_ipv6_form_gets_the_label_of_the_ipv4_address(self):
        self.assert_label("internal", [
            "::ffff:10.0.0.5", "::ffff:192.168.1.25", "::ffff:172.16.0.0", "::ffff:172.31.255.255",
            # The same wrapping in capital letters, in hexadecimal and with the zeros written out.
            "::FFFF:10.0.0.5", "::ffff:a00:5", "0:0:0:0:0:ffff:10.0.0.5",
        ])
        self.assert_label("external", ["::ffff:203.0.113.5", "::ffff:172.32.0.0", "::ffff:11.0.0.0"])
        self.assert_label("loopback", ["::ffff:127.0.0.1", "::ffff:127.255.255.255"])

    def test_text_that_is_not_an_address_is_unknown(self):
        self.assert_label("unknown", [
            "-", "", "scanner.example", "999.1.1.1", "10.0.0.0/8", "10.0.0", "None",
        ])


# === best_window, the one helper behind every window rule ===
def timed_events(moments: list) -> list:
    """Build bare events for best_window from (seconds, username) pairs. They must be in time order."""
    return [{"parsed_time": helpers.at(seconds), "username": username} for seconds, username in moments]


def username_of(event: dict) -> str:
    """Return the username of an event: the value the tests ask best_window to count different ones of."""
    return event["username"]


def slow_best_window(events: list, window_minutes: int, distinct=None) -> tuple:
    """
    Do what best_window does in the slow, obvious way.

    Every event in turn is taken as the start of a window. Everything within
    the window of it is collected and counted. The first start with the
    highest count wins.
    """
    best = (0, 0, -1)
    for first in range(len(events)):
        last = first
        while last + 1 < len(events) and detection.within_minutes(
                events[first]["parsed_time"], events[last + 1]["parsed_time"], window_minutes):
            last += 1

        inside = events[first:last + 1]
        if distinct is None:
            count = len(inside)
        else:
            count = len({distinct(event) for event in inside})

        if count > best[0]:
            best = (count, first, last)
    return best


class BestWindowTests(unittest.TestCase):
    def test_no_events_give_an_empty_stretch(self):
        self.assertEqual(detection.best_window([], 5), (0, 0, -1))
        self.assertEqual(detection.best_window([], 5, distinct=username_of), (0, 0, -1))

    def test_it_counts_the_events_of_the_busiest_window(self):
        # Two events, a gap, then four close together.
        events = timed_events([(0, "a"), (10, "a"), (1000, "a"), (1010, "a"), (1020, "a"), (1030, "a")])
        self.assertEqual(detection.best_window(events, 5), (4, 2, 5))

    def test_of_two_equally_busy_windows_the_first_is_returned(self):
        events = timed_events([(0, "a"), (10, "a"), (1000, "a"), (1010, "a")])
        self.assertEqual(detection.best_window(events, 5), (2, 0, 1))

    def test_exactly_the_window_is_inside_and_one_second_more_is_not(self):
        self.assertEqual(detection.best_window(timed_events([(0, "a"), (300, "a")]), 5), (2, 0, 1))
        self.assertEqual(detection.best_window(timed_events([(0, "a"), (301, "a")]), 5), (1, 0, 0))

    def test_with_distinct_it_counts_different_values(self):
        # Five events but only two names: the count is 2.
        events = timed_events([(0, "a"), (10, "a"), (20, "b"), (30, "a"), (40, "b")])
        self.assertEqual(detection.best_window(events, 5, distinct=username_of), (2, 0, 4))
        self.assertEqual(detection.best_window(events, 5), (5, 0, 4))

    def test_a_value_that_left_the_window_is_no_longer_counted(self):
        # a, b and c are 200 seconds apart: no 300-second window holds all three.
        events = timed_events([(0, "a"), (200, "b"), (400, "c")])
        self.assertEqual(detection.best_window(events, 5, distinct=username_of), (2, 0, 1))

    def test_a_value_seen_again_inside_the_window_is_still_counted(self):
        # The first "a" is too old when "c" comes, but the second one is not.
        events = timed_events([(0, "a"), (250, "a"), (260, "b"), (500, "c")])
        self.assertEqual(detection.best_window(events, 5, distinct=username_of), (3, 1, 3))

    def test_the_stretch_holds_every_event_of_the_window_not_only_up_to_the_last_new_value(self):
        # The third name is reached at the third event. The fourth event
        # repeats a name, and it is inside the same window: it belongs to it.
        events = timed_events([(0, "a"), (10, "b"), (20, "c"), (30, "c"), (1000, "d")])
        self.assertEqual(detection.best_window(events, 5, distinct=username_of), (3, 0, 3))

    def test_it_agrees_with_the_slow_version_on_random_lists(self):
        # Random but repeatable: the seed is fixed, so every run tests the same lists.
        rng = random.Random(20260710)
        for round_number in range(300):
            length = rng.randint(0, 40)
            # Seconds are drawn from a small range so that events often share a second.
            seconds = sorted(rng.randint(0, 1500) for _ in range(length))
            events = timed_events([(second, rng.choice("abcdef")) for second in seconds])
            window_minutes = rng.randint(1, 6)

            with self.subTest(round_number=round_number, counting="events"):
                self.assertEqual(
                    detection.best_window(events, window_minutes),
                    slow_best_window(events, window_minutes),
                )
            with self.subTest(round_number=round_number, counting="different usernames"):
                self.assertEqual(
                    detection.best_window(events, window_minutes, distinct=username_of),
                    slow_best_window(events, window_minutes, distinct=username_of),
                )


# === What counts as a guess ===
class CountsAsGuessTests(unittest.TestCase):
    def everything_at_once(self) -> list:
        """Events with which one source triggers every counting rule: 22 failures and a success."""
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in range(0, 200, 10)]
        lines.append(ssh_fail(200, EXTERNAL_IP, "bob", "web01"))
        lines.append(ssh_fail(210, EXTERNAL_IP, "carol", "db01"))
        lines.append(ssh_ok(220, EXTERNAL_IP, "admin"))
        return helpers.parse(lines)

    def test_a_failure_counts_when_the_log_does_not_say_how_it_was_tried(self):
        # A Windows event does not say it. An event built by hand may not have the key at all.
        event = helpers.parse([win_fail(0, EXTERNAL_IP, "admin")])[0]
        self.assertIsNone(event["auth_method"])
        self.assertTrue(detection.counts_as_guess(event))
        del event["auth_method"]
        self.assertTrue(detection.counts_as_guess(event))

    def test_password_and_keyboard_interactive_failures_count(self):
        event = helpers.parse([ssh_fail(0, EXTERNAL_IP, "admin")])[0]
        for method in ("password", "keyboard-interactive", "keyboard-interactive/pam"):
            with self.subTest(method=method):
                event["auth_method"] = method
                self.assertTrue(detection.counts_as_guess(event))

    def test_failures_of_other_methods_do_not_count(self):
        # An SSH client offers its keys one after the other, so a refused key is no guess.
        event = helpers.parse([ssh_fail(0, EXTERNAL_IP, "admin")])[0]
        for method in ("publickey", "none", "hostbased", "gssapi-with-mic"):
            with self.subTest(method=method):
                event["auth_method"] = method
                self.assertFalse(detection.counts_as_guess(event))

    def test_a_success_is_never_a_guess(self):
        event = helpers.parse([ssh_ok(0, EXTERNAL_IP, "admin")])[0]
        self.assertFalse(detection.counts_as_guess(event))
        event["auth_method"] = "password"
        self.assertFalse(detection.counts_as_guess(event))

    def test_key_failures_are_not_counted_by_any_rule(self):
        events = self.everything_at_once()
        # First as they are: every counting rule has something to say.
        self.assertEqual(types_for(helpers.detect_events(events), EXTERNAL_IP), [
            "Suspicious Login Success", "Brute Force", "Password Spraying", "Multi-Host Targeting",
        ])

        for event in events:
            if event["status"] == "FAIL":
                event["auth_method"] = "publickey"
        self.assertEqual(helpers.detect_events(events), {})

        # They are still events: IOC Match sees all 23 of them.
        result = helpers.detect_events(events, [EXTERNAL_IP])
        self.assertEqual(types_for(result, EXTERNAL_IP), ["IOC Match"])
        self.assertEqual(only_finding(result, EXTERNAL_IP, "IOC Match")["count"], 23)

    def test_password_failures_are_counted_like_failures_without_a_method(self):
        events = self.everything_at_once()
        expected = helpers.detect_events(events)
        for event in events:
            if event["status"] == "FAIL":
                event["auth_method"] = "password"
        self.assertEqual(helpers.detect_events(events), expected)


# === The rules ===
class BruteForceTests(unittest.TestCase):
    maxDiff = None

    def test_five_failures_against_one_account_fire(self):
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30, 40)]
        result = helpers.detect(lines)
        self.assertEqual(helpers.flat_findings(result), [
            (EXTERNAL_IP, "Brute Force", "HIGH",
             "5 failed logins against user 'admin' on host 'server' within 5 minutes"),
        ])
        self.assertEqual(result[EXTERNAL_IP]["max_severity"], "HIGH")

    def test_four_failures_do_not_fire(self):
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30)]
        self.assertEqual(helpers.detect(lines), {})

    def test_what_the_finding_reports(self):
        # A sixth failure long after the others is not part of the finding.
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30, 40, 5000)]
        self.assertEqual(only_finding(helpers.detect(lines), EXTERNAL_IP, "Brute Force"), {
            "type": "Brute Force",
            "severity": "HIGH",
            "details": "5 failed logins against user 'admin' on host 'server' within 5 minutes",
            "mitre": {"id": "T1110.001", "name": "Brute Force: Password Guessing"},
            "hosts": ["server"],
            "users": ["admin"],
            "count": 5,
            "first_seen": "2026-07-10T08:00:00",
            "last_seen": "2026-07-10T08:00:40",
            "evidence": [1, 2, 3, 4, 5],
            "evidence_total": 5,
        })

    def test_threshold_setting_is_used(self):
        two = [ssh_fail(0, EXTERNAL_IP, "admin"), ssh_fail(10, EXTERNAL_IP, "admin")]
        self.assertEqual(details_for(helpers.detect(two, bf_threshold=2), EXTERNAL_IP, "Brute Force"), [
            "2 failed logins against user 'admin' on host 'server' within 5 minutes",
        ])
        self.assertEqual(helpers.detect(two, bf_threshold=3), {})

    def test_one_failure_and_one_minute_are_written_without_an_s(self):
        one = [ssh_fail(0, EXTERNAL_IP, "admin")]
        result = helpers.detect(one, bf_threshold=1, time_window_minutes=1)
        self.assertEqual(details_for(result, EXTERNAL_IP, "Brute Force"), [
            "1 failed login against user 'admin' on host 'server' within 1 minute",
        ])

    def test_severity_is_high_for_every_kind_of_source(self):
        for source, label in SOURCES:
            with self.subTest(source=source):
                lines = [ssh_fail(second, source, "admin") for second in (0, 10, 20, 30, 40)]
                result = helpers.detect(lines)
                self.assertEqual(helpers.flat_findings(result), [
                    (source, "Brute Force", "HIGH",
                     "5 failed logins against user 'admin' on host 'server' within 5 minutes"),
                ])
                self.assertEqual(result[source]["ip_context"], label)

    def test_exactly_the_window_is_inside_and_one_second_more_is_outside(self):
        inside = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 60, 120, 180, 300)]
        self.assertEqual(types_for(helpers.detect(inside), EXTERNAL_IP), ["Brute Force"])
        outside = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 60, 120, 180, 301)]
        self.assertEqual(helpers.detect(outside), {})

    def test_a_fraction_of_a_second_decides_at_the_edge(self):
        # Windows times carry fractions of a second, which syslog times do not.
        outside = [win_fail(second, EXTERNAL_IP, "admin") for second in (0, 60, 120, 180, 300.4)]
        self.assertIn("T08:05:00.400000", outside[-1])
        self.assertEqual(helpers.detect(outside), {})
        inside = [win_fail(second, EXTERNAL_IP, "admin") for second in (0, 60, 120, 180, 299.6)]
        self.assertEqual(details_for(helpers.detect(inside), EXTERNAL_IP, "Brute Force"), [
            "5 failed logins against user 'admin' on host 'win01' within 5 minutes",
        ])

    def test_count_is_the_busiest_window_not_the_total(self):
        # Eight failures, 100 seconds apart: no 300-second window holds more than four.
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in range(0, 800, 100)]
        self.assertEqual(len(lines), 8)
        self.assertEqual(helpers.detect(lines), {})

    def test_the_busiest_window_is_found_wherever_it_lies_and_whatever_the_line_order(self):
        # One early failure, then six close together. In the file the lines are mixed up.
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (1040, 0, 1000, 1020, 1050, 1010, 1030)]
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Brute Force")
        self.assertEqual(finding["count"], 6)
        # Every line but the second, which holds the early failure.
        self.assertEqual(finding["evidence"], [1, 3, 4, 5, 6, 7])
        self.assertEqual((finding["first_seen"], finding["last_seen"]),
                         ("2026-07-10T08:16:40", "2026-07-10T08:17:30"))

    def test_failures_are_not_added_up_across_users_hosts_or_sources(self):
        across_users = [ssh_fail(second, EXTERNAL_IP, "alice") for second in (0, 10, 20)]
        across_users += [ssh_fail(second, EXTERNAL_IP, "bob") for second in (30, 40)]
        self.assertEqual(helpers.detect(across_users), {})

        across_hosts = [ssh_fail(second, EXTERNAL_IP, "admin", "web01") for second in (0, 10, 20)]
        across_hosts += [ssh_fail(second, EXTERNAL_IP, "admin", "db01") for second in (30, 40)]
        self.assertEqual(helpers.detect(across_hosts), {})

        across_sources = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20)]
        across_sources += [ssh_fail(second, OTHER_EXTERNAL_IP, "admin") for second in (30, 40)]
        self.assertEqual(helpers.detect(across_sources), {})

    def test_successful_logins_are_not_counted_as_failures(self):
        lines = [ssh_ok(0, EXTERNAL_IP, "admin")]
        lines += [ssh_fail(second, EXTERNAL_IP, "admin") for second in (10, 20, 30, 40)]
        self.assertEqual(helpers.detect(lines), {})

    def test_each_account_gets_its_own_finding_in_the_order_of_the_log(self):
        lines = []
        for second in (0, 10, 20, 30, 40):
            lines.append(ssh_fail(second, EXTERNAL_IP, "zoe", "web01"))
            lines.append(ssh_fail(second, EXTERNAL_IP, "adam", "db01"))
        self.assertEqual(details_for(helpers.detect(lines), EXTERNAL_IP, "Brute Force"), [
            "5 failed logins against user 'zoe' on host 'web01' within 5 minutes",
            "5 failed logins against user 'adam' on host 'db01' within 5 minutes",
        ])

    def test_a_line_that_stands_for_repeated_failures_counts_as_many_times(self):
        # rsyslog wrote one line in place of four that repeated the first.
        failed = f"Failed password for admin from {EXTERNAL_IP} port 50000 ssh2"
        lines = [
            helpers.ssh_line(0, failed),
            helpers.ssh_line(8, f"message repeated 4 times: [ {failed}]"),
        ]
        finding = only_finding(helpers.detect_events(helpers.parse_quietly(lines)), EXTERNAL_IP, "Brute Force")
        self.assertEqual(finding["details"], "5 failed logins against user 'admin' on host 'server' within 5 minutes")
        self.assertEqual(finding["count"], 5)
        # Five failures, written on two lines.
        self.assertEqual((finding["evidence"], finding["evidence_total"]), ([1, 2], 2))
        self.assertEqual((finding["first_seen"], finding["last_seen"]), ("2026-07-10T08:00:00", "2026-07-10T08:00:08"))

        one_fewer = [lines[0], helpers.ssh_line(8, f"message repeated 3 times: [ {failed}]")]
        self.assertEqual(helpers.detect_events(helpers.parse_quietly(one_fewer)), {})

    def test_windows_failures_fire_the_same_way(self):
        lines = [win_fail(second, INTERNAL_IP, "admin", "dc01") for second in (0, 10, 20, 30, 40)]
        self.assertEqual(helpers.flat_findings(helpers.detect(lines)), [
            (INTERNAL_IP, "Brute Force", "HIGH",
             "5 failed logins against user 'admin' on host 'dc01' within 5 minutes"),
        ])

    def test_windows_failures_against_a_locked_account_are_counted_too(self):
        # Status 0xC0000234 with SubStatus 0: the account is locked out, so
        # no password was checked. The guessing that locked it goes on, and
        # the rule still reports it.
        lines = [
            win_fail(second, INTERNAL_IP, "admin", "dc01", status="0xC0000234", sub_status="0x0")
            for second in (0, 10, 20, 30, 40)
        ]
        events = helpers.parse(lines)
        self.assertEqual({event["failure_reason"] for event in events}, {"account_locked"})
        self.assertEqual(types_for(helpers.detect_events(events), INTERNAL_IP), ["Brute Force"])


class SlowBruteForceTests(unittest.TestCase):
    """
    Someone who waits between guesses never has five of them inside five minutes.
    This rule counts over 24 hours and needs 20 failures.
    """

    maxDiff = None

    def every_ten_minutes(self, count: int, source: str = EXTERNAL_IP) -> list:
        """Build `count` failures against one account, ten minutes apart."""
        return [ssh_fail(600 * position, source, "admin") for position in range(count)]

    def test_twenty_failures_spread_over_hours_fire(self):
        result = helpers.detect(self.every_ten_minutes(20))
        self.assertEqual(helpers.flat_findings(result), [
            (EXTERNAL_IP, "Slow Brute Force", "MEDIUM",
             "20 failed logins against user 'admin' on host 'server' within 24 hours, at most 1 in any 5 minutes"),
        ])
        self.assertEqual(result[EXTERNAL_IP]["max_severity"], "MEDIUM")

    def test_nineteen_failures_do_not_fire(self):
        self.assertEqual(helpers.detect(self.every_ten_minutes(19)), {})

    def test_what_the_finding_reports(self):
        finding = only_finding(helpers.detect(self.every_ten_minutes(20)), EXTERNAL_IP, "Slow Brute Force")
        self.assertEqual(finding, {
            "type": "Slow Brute Force",
            "severity": "MEDIUM",
            "details": "20 failed logins against user 'admin' on host 'server' within 24 hours, "
                       "at most 1 in any 5 minutes",
            "mitre": {"id": "T1110.001", "name": "Brute Force: Password Guessing"},
            "hosts": ["server"],
            "users": ["admin"],
            "count": 20,
            "first_seen": "2026-07-10T08:00:00",
            "last_seen": "2026-07-10T11:10:00",
            "evidence": list(range(1, 21)),
            "evidence_total": 20,
        })

    def test_severity_is_medium_for_every_kind_of_source(self):
        for source, label in SOURCES:
            with self.subTest(source=source):
                result = helpers.detect(self.every_ten_minutes(20, source))
                self.assertEqual(
                    [(row[1], row[2]) for row in helpers.flat_findings(result)],
                    [("Slow Brute Force", "MEDIUM")],
                )

    def test_it_is_not_reported_for_an_account_that_brute_force_already_reports(self):
        # Twenty failures ten seconds apart: Brute Force fires, and says it all.
        lines = [ssh_fail(10 * position, EXTERNAL_IP, "admin") for position in range(20)]
        self.assertEqual(types_for(helpers.detect(lines), EXTERNAL_IP), ["Brute Force"])

    def test_another_account_of_the_same_source_is_still_reported(self):
        lines = [ssh_fail(10 * position, EXTERNAL_IP, "admin") for position in range(20)]
        lines += [ssh_fail(600 * position, EXTERNAL_IP, "root") for position in range(20)]
        result = helpers.detect(lines)
        self.assertEqual(only_finding(result, EXTERNAL_IP, "Brute Force")["users"], ["admin"])
        self.assertEqual(only_finding(result, EXTERNAL_IP, "Slow Brute Force")["users"], ["root"])

    def test_the_details_say_how_many_fell_into_the_busiest_short_window(self):
        # Four failures close together (one too few for Brute Force), then sixteen spread out.
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30)]
        lines += [ssh_fail(600 * position, EXTERNAL_IP, "admin") for position in range(1, 17)]
        self.assertEqual(details_for(helpers.detect(lines), EXTERNAL_IP, "Slow Brute Force"), [
            "20 failed logins against user 'admin' on host 'server' within 24 hours, at most 4 in any 5 minutes",
        ])

    def test_exactly_24_hours_is_inside_and_one_second_more_is_outside(self):
        # Nineteen failures 4000 seconds apart, and a twentieth at the very edge.
        first_nineteen = [ssh_fail(4000 * position, EXTERNAL_IP, "admin") for position in range(19)]
        inside = first_nineteen + [ssh_fail(24 * SECONDS_PER_HOUR, EXTERNAL_IP, "admin")]
        self.assertEqual(types_for(helpers.detect(inside), EXTERNAL_IP), ["Slow Brute Force"])
        outside = first_nineteen + [ssh_fail(24 * SECONDS_PER_HOUR + 1, EXTERNAL_IP, "admin")]
        self.assertEqual(helpers.detect(outside), {})

    def test_threshold_and_window_settings_are_used(self):
        # Three failures within one hour.
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 1800, 3600)]
        result = helpers.detect(lines, slow_threshold=3, slow_window_hours=1)
        self.assertEqual(details_for(result, EXTERNAL_IP, "Slow Brute Force"), [
            "3 failed logins against user 'admin' on host 'server' within 1 hour, at most 1 in any 5 minutes",
        ])
        self.assertEqual(helpers.detect(lines, slow_threshold=4, slow_window_hours=1), {})
        one_second_late = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 1800, 3601)]
        self.assertEqual(helpers.detect(one_second_late, slow_threshold=3, slow_window_hours=1), {})

    def test_failures_are_not_added_up_across_users(self):
        lines = [ssh_fail(600 * position, EXTERNAL_IP, "admin") for position in range(10)]
        lines += [ssh_fail(600 * position + 300, EXTERNAL_IP, "root") for position in range(10)]
        self.assertEqual(helpers.detect(lines), {})


class PasswordSprayingTests(unittest.TestCase):
    maxDiff = None

    def test_three_usernames_fire(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "carol"),
            ssh_fail(10, EXTERNAL_IP, "alice"),
            ssh_fail(20, EXTERNAL_IP, "bob"),
        ]
        result = helpers.detect(lines)
        # The names come out sorted, not in log order.
        self.assertEqual(helpers.flat_findings(result), [
            (EXTERNAL_IP, "Password Spraying", "MEDIUM",
             "Tried 3 usernames on 1 host within 5 minutes: alice, bob, carol"),
        ])
        self.assertEqual(result[EXTERNAL_IP]["max_severity"], "MEDIUM")

    def test_two_usernames_do_not_fire_however_many_attempts(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "alice"), ssh_fail(10, EXTERNAL_IP, "bob"),
            ssh_fail(20, EXTERNAL_IP, "alice"), ssh_fail(30, EXTERNAL_IP, "bob"),
        ]
        self.assertEqual(helpers.detect(lines), {})

    # New: the usernames are counted over all hosts together. The original
    # counted per host, so one username per host was invisible.
    def test_usernames_tried_on_different_hosts_are_counted_together(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "alice", "web01"),
            ssh_fail(10, EXTERNAL_IP, "bob", "web01"),
            ssh_fail(20, EXTERNAL_IP, "carol", "db01"),
        ]
        self.assertEqual(helpers.flat_findings(helpers.detect(lines)), [
            (EXTERNAL_IP, "Password Spraying", "MEDIUM",
             "Tried 3 usernames on 2 hosts within 5 minutes: alice, bob, carol"),
        ])

    def test_what_the_finding_reports(self):
        # alice is tried twice: one username, two lines of evidence.
        lines = [
            ssh_fail(0, EXTERNAL_IP, "alice", "web01"),
            ssh_fail(10, EXTERNAL_IP, "bob", "web01"),
            ssh_fail(20, EXTERNAL_IP, "alice", "web01"),
            ssh_fail(30, EXTERNAL_IP, "carol", "db01"),
        ]
        self.assertEqual(only_finding(helpers.detect(lines), EXTERNAL_IP, "Password Spraying"), {
            "type": "Password Spraying",
            "severity": "MEDIUM",
            "details": "Tried 3 usernames on 2 hosts within 5 minutes: alice, bob, carol",
            "mitre": {"id": "T1110.003", "name": "Brute Force: Password Spraying"},
            "hosts": ["db01", "web01"],
            "users": ["alice", "bob", "carol"],
            "count": 3,
            "first_seen": "2026-07-10T08:00:00",
            "last_seen": "2026-07-10T08:00:30",
            "evidence": [1, 2, 3, 4],
            "evidence_total": 4,
            # The log does not say of any of the three that it does not exist.
            "invalid_users": [],
        })

    def test_the_finding_says_which_of_the_names_do_not_exist(self):
        # sshd writes "invalid user" in front of a name it has no account for.
        lines = [
            ssh_fail(0, EXTERNAL_IP, "root"),
            ssh_fail(10, EXTERNAL_IP, "oracle", invalid_user=True),
            ssh_fail(20, EXTERNAL_IP, "ubnt", invalid_user=True),
            # Tried twice: still one name.
            ssh_fail(30, EXTERNAL_IP, "oracle", invalid_user=True),
        ]
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Password Spraying")
        self.assertEqual(
            finding["details"],
            "Tried 3 usernames on 1 host within 5 minutes: oracle, root, ubnt; 2 of them do not exist",
        )
        self.assertEqual(finding["invalid_users"], ["oracle", "ubnt"])
        self.assertEqual(finding["users"], ["oracle", "root", "ubnt"])

    def test_one_name_that_does_not_exist_is_written_in_the_singular(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "root"), ssh_fail(10, EXTERNAL_IP, "admin"),
            ssh_fail(20, EXTERNAL_IP, "oracle", invalid_user=True),
        ]
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Password Spraying")
        self.assertEqual(
            finding["details"],
            "Tried 3 usernames on 1 host within 5 minutes: admin, oracle, root; 1 of them does not exist",
        )
        self.assertEqual(finding["invalid_users"], ["oracle"])

    def test_windows_says_it_with_the_status_code_for_no_such_user(self):
        lines = [
            win_fail(0, EXTERNAL_IP, "Alice", "dc01", status="0xC000006D", sub_status="0xC0000064"),
            win_fail(10, EXTERNAL_IP, "Bob", "dc01", status="0xC000006D", sub_status="0xC000006A"),
            win_fail(20, EXTERNAL_IP, "Carol", "dc01", status="0xc000006d", sub_status="0xc0000064"),
        ]
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Password Spraying")
        self.assertEqual(
            finding["details"],
            "Tried 3 usernames on 1 host within 5 minutes: alice, bob, carol; 2 of them do not exist",
        )
        self.assertEqual(finding["invalid_users"], ["alice", "carol"])

    def test_only_the_names_of_the_reported_window_are_listed(self):
        # A name that does not exist was tried an hour before the spray.
        lines = [
            ssh_fail(0, EXTERNAL_IP, "early", invalid_user=True),
            ssh_fail(3600, EXTERNAL_IP, "alice"), ssh_fail(3610, EXTERNAL_IP, "bob"),
            ssh_fail(3620, EXTERNAL_IP, "carol"),
        ]
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Password Spraying")
        self.assertEqual(finding["invalid_users"], [])
        self.assertEqual(finding["details"], "Tried 3 usernames on 1 host within 5 minutes: alice, bob, carol")

    def test_past_fifty_names_that_do_not_exist_the_list_is_cut_and_the_sentence_is_not(self):
        names = [f"user{number:02d}" for number in range(60)]
        lines = [ssh_fail(position, EXTERNAL_IP, name, invalid_user=True) for position, name in enumerate(names)]
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Password Spraying")
        self.assertTrue(finding["details"].endswith("(+50 more); 60 of them do not exist"))
        self.assertEqual(finding["invalid_users"], names[:50])

    def test_a_near_miss_does_not_mention_it(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "oracle", invalid_user=True),
            ssh_fail(10, EXTERNAL_IP, "ubnt", invalid_user=True),
        ]
        near_misses = helpers.analyze_lines(lines)["near_misses"]
        self.assertEqual(
            [(entry["type"], entry["details"]) for entry in near_misses],
            [("Password Spraying", "2 of 3 usernames tried within 5 minutes: oracle, ubnt")],
        )
        self.assertNotIn("invalid_users", near_misses[0])

    def test_severity_is_medium_from_outside_and_high_from_anywhere_else(self):
        for source, label in SOURCES:
            severity = "MEDIUM" if label == "external" else "HIGH"
            with self.subTest(source=source):
                lines = [
                    ssh_fail(0, source, "alice"), ssh_fail(10, source, "bob"), ssh_fail(20, source, "carol"),
                ]
                result = helpers.detect(lines)
                self.assertEqual(helpers.flat_findings(result), [
                    (source, "Password Spraying", severity,
                     "Tried 3 usernames on 1 host within 5 minutes: alice, bob, carol"),
                ])
                self.assertEqual(result[source]["max_severity"], severity)

    def test_threshold_setting_is_used(self):
        lines = [ssh_fail(0, EXTERNAL_IP, "alice"), ssh_fail(10, EXTERNAL_IP, "bob")]
        self.assertEqual(details_for(helpers.detect(lines, spray_threshold=2), EXTERNAL_IP, "Password Spraying"), [
            "Tried 2 usernames on 1 host within 5 minutes: alice, bob",
        ])
        three_names = lines + [ssh_fail(20, EXTERNAL_IP, "carol")]
        self.assertEqual(helpers.detect(three_names, spray_threshold=4), {})

    def test_one_username_is_written_without_an_s(self):
        result = helpers.detect([ssh_fail(0, EXTERNAL_IP, "alice")], spray_threshold=1)
        self.assertEqual(details_for(result, EXTERNAL_IP, "Password Spraying"), [
            "Tried 1 username on 1 host within 5 minutes: alice",
        ])

    def test_past_ten_names_the_sentence_only_says_how_many_more(self):
        names = [f"user{number:02d}" for number in range(1, 13)]
        lines = [ssh_fail(position, EXTERNAL_IP, name) for position, name in enumerate(names)]
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Password Spraying")
        self.assertEqual(
            finding["details"],
            "Tried 12 usernames on 1 host within 5 minutes: user01, user02, user03, user04, user05, "
            "user06, user07, user08, user09, user10 (+2 more)",
        )
        # The finding itself still lists all twelve.
        self.assertEqual(finding["users"], names)
        self.assertEqual(finding["count"], 12)

    def test_exactly_the_window_is_inside_and_one_second_more_is_outside(self):
        inside = [
            ssh_fail(0, EXTERNAL_IP, "alice"), ssh_fail(150, EXTERNAL_IP, "bob"),
            ssh_fail(300, EXTERNAL_IP, "carol"),
        ]
        self.assertEqual(types_for(helpers.detect(inside), EXTERNAL_IP), ["Password Spraying"])
        outside = [
            ssh_fail(0, EXTERNAL_IP, "alice"), ssh_fail(150, EXTERNAL_IP, "bob"),
            ssh_fail(301, EXTERNAL_IP, "carol"),
        ]
        self.assertEqual(helpers.detect(outside), {})
        a_fraction_late = [
            win_fail(0, EXTERNAL_IP, "alice"), win_fail(150, EXTERNAL_IP, "bob"),
            win_fail(300.4, EXTERNAL_IP, "carol"),
        ]
        self.assertEqual(helpers.detect(a_fraction_late), {})

    def test_of_two_equally_large_groups_the_first_is_reported_and_a_larger_one_wins(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "alice"), ssh_fail(10, EXTERNAL_IP, "bob"),
            ssh_fail(20, EXTERNAL_IP, "carol"),
            ssh_fail(2000, EXTERNAL_IP, "xavier"), ssh_fail(2010, EXTERNAL_IP, "yara"),
            ssh_fail(2020, EXTERNAL_IP, "zed"),
        ]
        self.assertEqual(details_for(helpers.detect(lines), EXTERNAL_IP, "Password Spraying"), [
            "Tried 3 usernames on 1 host within 5 minutes: alice, bob, carol",
        ])
        lines.append(ssh_fail(2030, EXTERNAL_IP, "walt"))
        self.assertEqual(details_for(helpers.detect(lines), EXTERNAL_IP, "Password Spraying"), [
            "Tried 4 usernames on 1 host within 5 minutes: walt, xavier, yara, zed",
        ])

    def test_usernames_from_different_sources_are_not_added_up(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "alice"), ssh_fail(10, EXTERNAL_IP, "bob"),
            ssh_fail(20, OTHER_EXTERNAL_IP, "carol"),
        ]
        self.assertEqual(helpers.detect(lines), {})

    def test_successful_logins_do_not_count_as_sprayed_usernames(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "alice"), ssh_fail(10, EXTERNAL_IP, "bob"),
            ssh_ok(20, EXTERNAL_IP, "carol"),
        ]
        self.assertEqual(helpers.detect(lines), {})

    def test_windows_failures_fire_the_same_way(self):
        lines = [
            win_fail(0, EXTERNAL_IP, "alice", "dc01"), win_fail(10, EXTERNAL_IP, "bob", "dc01"),
            win_fail(20, EXTERNAL_IP, "carol", "dc01"),
        ]
        self.assertEqual(helpers.flat_findings(helpers.detect(lines)), [
            (EXTERNAL_IP, "Password Spraying", "MEDIUM",
             "Tried 3 usernames on 1 host within 5 minutes: alice, bob, carol"),
        ])

    def test_spraying_at_a_server_that_accepts_keys_only_is_caught(self):
        # Such a server never asks for a password, so no "Failed password"
        # line is written. All the scanner leaves is one "Invalid user" line
        # per connection, each with its own process ID.
        lines = [
            helpers.ssh_invalid_user(0, EXTERNAL_IP, "oracle", pid=601),
            helpers.ssh_invalid_user(10, EXTERNAL_IP, "postgres", pid=602),
            helpers.ssh_invalid_user(20, EXTERNAL_IP, "ubnt", pid=603),
        ]
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Password Spraying")
        self.assertEqual(
            (finding["severity"], finding["count"], finding["users"], finding["evidence"]),
            ("MEDIUM", 3, ["oracle", "postgres", "ubnt"], [1, 2, 3]),
        )
        # The line says of each name that it does not exist.
        self.assertEqual(
            finding["details"],
            "Tried 3 usernames on 1 host within 5 minutes: oracle, postgres, ubnt; 3 of them do not exist",
        )
        self.assertEqual(finding["invalid_users"], ["oracle", "postgres", "ubnt"])
        # Two names are one short, as with any other kind of failed login.
        self.assertEqual(helpers.detect(lines[:2]), {})

    def test_an_attempt_that_left_two_lines_is_one_username_and_one_failure(self):
        # A server with a password prompt writes the notice and then the
        # failed password, both with the process ID of the connection.
        lines = []
        for number, name in enumerate(("oracle", "postgres")):
            lines.append(helpers.ssh_invalid_user(number * 10, EXTERNAL_IP, name, pid=1234))
            lines.append(ssh_fail(number * 10 + 2, EXTERNAL_IP, name, invalid_user=True))
        analysis = detection.analyze_events(helpers.parse_quietly(lines))
        self.assertEqual(analysis["input"]["events"], 2)
        self.assertEqual(analysis["ip_results"], {})
        # Counted twice, the four lines for one name would be four of the five failures of Brute Force.
        four_lines_one_name = [
            helpers.ssh_invalid_user(0, EXTERNAL_IP, "oracle", pid=1234),
            ssh_fail(2, EXTERNAL_IP, "oracle", invalid_user=True),
            ssh_fail(4, EXTERNAL_IP, "oracle", invalid_user=True),
            ssh_fail(6, EXTERNAL_IP, "oracle", invalid_user=True),
        ]
        near_misses = detection.analyze_events(helpers.parse_quietly(four_lines_one_name))["near_misses"]
        self.assertEqual(near_misses, [])


class MultiHostTargetingTests(unittest.TestCase):
    maxDiff = None

    def test_failed_logins_on_three_hosts_fire(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin", "web01"),
            ssh_fail(10, EXTERNAL_IP, "admin", "db01"),
            ssh_fail(20, EXTERNAL_IP, "admin", "mail01"),
        ]
        result = helpers.detect(lines)
        self.assertEqual(helpers.flat_findings(result), [
            (EXTERNAL_IP, "Multi-Host Targeting", "MEDIUM",
             "Failed logins on 3 hosts within 5 minutes: db01, mail01, web01"),
        ])
        self.assertEqual(result[EXTERNAL_IP]["max_severity"], "MEDIUM")

    def test_failed_logins_on_two_hosts_do_not_fire(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin", "web01"), ssh_fail(10, EXTERNAL_IP, "admin", "db01"),
            ssh_fail(20, EXTERNAL_IP, "admin", "web01"), ssh_fail(30, EXTERNAL_IP, "admin", "db01"),
        ]
        self.assertEqual(helpers.detect(lines), {})

    # New: the rule needs failed logins. The original flagged any address seen
    # on two hosts, so an administrator doing their job was reported.
    def test_an_administrator_who_only_logs_in_successfully_on_many_hosts_is_not_reported(self):
        for source, label in SOURCES:
            with self.subTest(source=source):
                lines = [
                    ssh_ok(10 * position, source, "admin", host)
                    for position, host in enumerate(("web01", "db01", "mail01", "fs01", "dc01"))
                ]
                self.assertEqual(helpers.detect(lines), {})

    def test_hosts_reached_with_a_successful_login_do_not_count(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin", "web01"),
            ssh_fail(10, EXTERNAL_IP, "admin", "db01"),
            ssh_ok(20, EXTERNAL_IP, "admin", "mail01"),
        ]
        self.assertEqual(helpers.detect(lines), {})

    def test_what_the_finding_reports(self):
        lines = [
            ssh_fail(0, INTERNAL_IP, "admin", "web01"),
            ssh_fail(10, INTERNAL_IP, "root", "db01"),
            ssh_fail(20, INTERNAL_IP, "admin", "web01"),
            win_fail(30, INTERNAL_IP, "admin", "DC01"),
        ]
        self.assertEqual(only_finding(helpers.detect(lines), INTERNAL_IP, "Multi-Host Targeting"), {
            "type": "Multi-Host Targeting",
            "severity": "HIGH",
            "details": "Failed logins on 3 hosts within 5 minutes: db01, dc01, web01",
            "mitre": {"id": "T1110", "name": "Brute Force"},
            "hosts": ["db01", "dc01", "web01"],
            "users": ["admin", "root"],
            "count": 3,
            "first_seen": "2026-07-10T08:00:00",
            "last_seen": "2026-07-10T08:00:30",
            "evidence": [1, 2, 3, 4],
            "evidence_total": 4,
        })

    def test_severity_is_medium_from_outside_and_high_from_anywhere_else(self):
        for source, label in SOURCES:
            severity = "MEDIUM" if label == "external" else "HIGH"
            with self.subTest(source=source):
                lines = [
                    ssh_fail(0, source, "admin", "web01"), ssh_fail(10, source, "admin", "db01"),
                    ssh_fail(20, source, "admin", "mail01"),
                ]
                self.assertEqual(helpers.flat_findings(helpers.detect(lines)), [
                    (source, "Multi-Host Targeting", severity,
                     "Failed logins on 3 hosts within 5 minutes: db01, mail01, web01"),
                ])

    def test_exactly_the_window_is_inside_and_one_second_more_is_outside(self):
        inside = [
            ssh_fail(0, EXTERNAL_IP, "admin", "web01"), ssh_fail(150, EXTERNAL_IP, "admin", "db01"),
            ssh_fail(300, EXTERNAL_IP, "admin", "mail01"),
        ]
        self.assertEqual(types_for(helpers.detect(inside), EXTERNAL_IP), ["Multi-Host Targeting"])
        outside = [
            ssh_fail(0, EXTERNAL_IP, "admin", "web01"), ssh_fail(150, EXTERNAL_IP, "admin", "db01"),
            ssh_fail(301, EXTERNAL_IP, "admin", "mail01"),
        ]
        self.assertEqual(helpers.detect(outside), {})

    def test_threshold_setting_is_used(self):
        two_hosts = [ssh_fail(0, EXTERNAL_IP, "admin", "web01"), ssh_fail(10, EXTERNAL_IP, "admin", "db01")]
        result = helpers.detect(two_hosts, multi_host_threshold=2)
        self.assertEqual(details_for(result, EXTERNAL_IP, "Multi-Host Targeting"), [
            "Failed logins on 2 hosts within 5 minutes: db01, web01",
        ])
        three_hosts = two_hosts + [ssh_fail(20, EXTERNAL_IP, "admin", "mail01")]
        self.assertEqual(helpers.detect(three_hosts, multi_host_threshold=4), {})

    def test_hosts_of_another_source_are_not_added_up(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin", "web01"), ssh_fail(10, EXTERNAL_IP, "admin", "db01"),
            ssh_fail(20, OTHER_EXTERNAL_IP, "admin", "mail01"),
        ]
        self.assertEqual(helpers.detect(lines), {})


def forged_login(seconds: int, real_ip: str, forged_ip: str, host: str = "server", pid: int = 1234) -> str:
    """
    Build the 'Failed password' line that sshd writes for a user name with a forged source address in it.

    The client logged in from real_ip as "admin from <forged_ip> port 22 ssh2".
    A reader that takes the first " from " of the line blames forged_ip.
    """
    name = f"admin from {forged_ip} port 22 ssh2"
    return helpers.ssh_line(
        seconds, f"Failed password for invalid user {name} from {real_ip} port 50000 ssh2", host, pid)


class LogInjectionAttemptTests(unittest.TestCase):
    """
    sshd logs the user name as the client sent it. A name such as
    "admin from 10.0.0.5 port 22 ssh2" makes the line read like a failed
    login from 10.0.0.5 to a careless reader. The SSH reader takes the real
    source and keeps the address in the name as "injected_from"; this rule
    reports the real source. The address in the name gets nothing.
    """

    maxDiff = None

    FORGED_IP = "10.0.0.5"

    def test_one_such_line_is_a_high_finding_for_the_real_source(self):
        result = helpers.detect([forged_login(0, EXTERNAL_IP, self.FORGED_IP)])
        self.assertEqual(helpers.flat_findings(result), [
            (EXTERNAL_IP, "Log Injection Attempt", "HIGH",
             "Username contains a forged source address (10.0.0.5); the real source is 203.0.113.5; "
             "hosts involved: server"),
        ])
        self.assertEqual(result[EXTERNAL_IP]["max_severity"], "HIGH")

    def test_the_forged_address_has_no_findings_however_many_lines_name_it(self):
        # Six such lines. A reader that believed the name would report
        # Brute Force from 10.0.0.5, and a tool that blocks addresses would block it.
        lines = [forged_login(second, EXTERNAL_IP, self.FORGED_IP) for second in (0, 10, 20, 30, 40, 50)]
        analysis = helpers.analyze_lines(lines, [self.FORGED_IP])
        self.assertEqual(list(analysis["ip_results"]), [EXTERNAL_IP])
        self.assertNotIn(self.FORGED_IP, analysis["ip_results"])
        self.assertEqual([entry["subject"] for entry in analysis["near_misses"]], [])
        # Not even the IOC list finds it: no event has it as its source.
        self.assertEqual(
            types_for(analysis["ip_results"], EXTERNAL_IP), ["Brute Force", "Log Injection Attempt"])

    def test_what_the_finding_reports(self):
        # Three lines with two forged addresses on two hosts, and one honest failure between them.
        lines = [
            forged_login(0, EXTERNAL_IP, "192.168.1.1", "web01"),
            ssh_fail(10, EXTERNAL_IP, "root", "web01"),
            forged_login(20, EXTERNAL_IP, "10.0.0.5", "db01"),
            forged_login(30, EXTERNAL_IP, "192.168.1.1", "web01"),
        ]
        self.assertEqual(only_finding(helpers.detect(lines), EXTERNAL_IP, "Log Injection Attempt"), {
            "type": "Log Injection Attempt",
            "severity": "HIGH",
            "details": "Username contains a forged source address (10.0.0.5, 192.168.1.1); "
                       "the real source is 203.0.113.5; hosts involved: db01, web01",
            "mitre": None,
            "hosts": ["db01", "web01"],
            "users": ["admin from 10.0.0.5 port 22 ssh2", "admin from 192.168.1.1 port 22 ssh2"],
            "count": 3,
            "first_seen": "2026-07-10T08:00:00",
            "last_seen": "2026-07-10T08:00:30",
            # The honest failure on line 2 is not part of it.
            "evidence": [1, 3, 4],
            "evidence_total": 3,
            "forged_sources": ["10.0.0.5", "192.168.1.1"],
        })

    def test_forged_addresses_are_listed_by_number(self):
        lines = [
            forged_login(position, EXTERNAL_IP, forged)
            for position, forged in enumerate(["10.0.0.5", "9.9.9.9", "2001:DB8::7", "10.0.0.5"])
        ]
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Log Injection Attempt")
        self.assertEqual(finding["forged_sources"], ["9.9.9.9", "10.0.0.5", "2001:db8::7"])
        self.assertEqual(finding["count"], 4)

    def test_severity_is_high_for_every_kind_of_source(self):
        for source, label in SOURCES:
            with self.subTest(source=source):
                finding = only_finding(
                    helpers.detect([forged_login(0, source, "192.0.2.77")]), source, "Log Injection Attempt")
                self.assertEqual(finding["severity"], "HIGH")
                self.assertIn(f"the real source is {source}", finding["details"])

    def test_every_kind_of_line_with_such_a_name_counts(self):
        name = "admin from 10.0.0.5 port 22 ssh2"
        for description, message in (
            ("the notice of a server that accepts keys only",
             f"Invalid user {name} from {EXTERNAL_IP} port 50000"),
            ("a failed key", f"Failed publickey for invalid user {name} from {EXTERNAL_IP} port 50000 ssh2: "
                             "ED25519 SHA256:AbCdEf0123"),
            ("the first probe", f"Failed none for invalid user {name} from {EXTERNAL_IP} port 50000 ssh2"),
            ("a successful login", f"Accepted password for {name} from {EXTERNAL_IP} port 50000 ssh2"),
        ):
            with self.subTest(line=description):
                result = helpers.detect([helpers.ssh_line(0, message)])
                finding = only_finding(result, EXTERNAL_IP, "Log Injection Attempt")
                self.assertEqual((finding["severity"], finding["count"], finding["evidence"]), ("HIGH", 1, [1]))
                self.assertEqual(list(result), [EXTERNAL_IP])

    def test_each_real_source_gets_its_own_finding(self):
        lines = [
            forged_login(0, EXTERNAL_IP, self.FORGED_IP),
            forged_login(10, OTHER_EXTERNAL_IP, self.FORGED_IP),
            forged_login(20, OTHER_EXTERNAL_IP, self.FORGED_IP),
        ]
        result = helpers.detect(lines)
        self.assertEqual(
            [(ip, finding["type"], finding["count"]) for ip in result for finding in result[ip]["findings"]],
            [(EXTERNAL_IP, "Log Injection Attempt", 1), (OTHER_EXTERNAL_IP, "Log Injection Attempt", 2)],
        )

    def test_ordinary_names_and_windows_events_are_no_injection(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin"),
            # Words that come close: no address behind "from", or no "from" in front of one.
            helpers.ssh_line(10, f"Failed password for invalid user guest from nowhere from {EXTERNAL_IP} port 5 ssh2"),
            helpers.ssh_line(20, f"Failed password for invalid user 10.0.0.5 from {EXTERNAL_IP} port 5 ssh2"),
            # A Windows name may hold spaces, but its reader never looks for a forged source.
            win_fail(30, EXTERNAL_IP, "admin from 10.0.0.5 port 22 ssh2"),
        ]
        events = helpers.parse(lines)
        self.assertEqual([event["injected_from"] for event in events], [None, None, None, None])
        self.assertNotIn("Log Injection Attempt", types_for(helpers.detect_events(events), EXTERNAL_IP))

    def test_it_is_never_a_near_miss_and_has_no_sweep(self):
        analysis = helpers.analyze_lines([forged_login(0, EXTERNAL_IP, self.FORGED_IP)], near_miss_margin=5)
        self.assertEqual(analysis["near_misses"], [])
        self.assertNotIn("Log Injection Attempt", analysis["sweep"])

    def test_a_line_without_a_readable_time_is_evidence_all_the_same(self):
        line = (
            "Feb 30 10:00:00 server sshd[1]: Failed password for invalid user admin from 10.0.0.5 port 22 ssh2 "
            f"from {EXTERNAL_IP} port 50000 ssh2"
        )
        finding = only_finding(helpers.detect([line]), EXTERNAL_IP, "Log Injection Attempt")
        self.assertEqual((finding["count"], finding["evidence"]), (1, [1]))
        self.assertEqual((finding["first_seen"], finding["last_seen"]), (None, None))

    def test_an_event_built_by_hand_needs_no_injected_from_key(self):
        events = helpers.parse([ssh_fail(0, EXTERNAL_IP, "admin")])
        del events[0]["injected_from"]
        self.assertEqual(detection.analyze_events(events)["ip_results"], {})

    def test_the_text_report_shows_it_without_an_attack_id(self):
        analysis = helpers.analyze_lines([forged_login(0, EXTERNAL_IP, self.FORGED_IP)])
        report = helpers.reporting.text_report(analysis)
        self.assertIn(
            "  - [HIGH] Log Injection Attempt: Username contains a forged source address (10.0.0.5); "
            "the real source is 203.0.113.5; hosts involved: server\n"
            "      evidence: line 1 (2026-07-10 08:00:00)\n",
            report,
        )
        self.assertNotIn("IP: 10.0.0.5", report)


class SuspiciousLoginSuccessTests(unittest.TestCase):
    maxDiff = None

    def test_success_after_three_failures_fires(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin"), ssh_fail(10, EXTERNAL_IP, "admin"),
            ssh_fail(20, EXTERNAL_IP, "admin"), ssh_ok(30, EXTERNAL_IP, "admin"),
        ]
        result = helpers.detect(lines)
        self.assertEqual(helpers.flat_findings(result), [
            (EXTERNAL_IP, "Suspicious Login Success", "HIGH",
             "Login as 'admin' on host 'server' succeeded after 3 failed logins from this source "
             "within 5 minutes (3 against this account; 1 username and 1 host tried)"),
        ])
        self.assertEqual(result[EXTERNAL_IP]["max_severity"], "HIGH")

    def test_success_after_two_failures_does_not_fire(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin"), ssh_fail(10, EXTERNAL_IP, "admin"),
            ssh_ok(20, EXTERNAL_IP, "admin"),
        ]
        self.assertEqual(helpers.detect(lines), {})

    def test_what_the_finding_reports(self):
        # An early failure that is too old when the login succeeds, three
        # that are not, the success, and a failure after it.
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin"),
            ssh_fail(1000, EXTERNAL_IP, "admin"), ssh_fail(1010, EXTERNAL_IP, "admin"),
            ssh_fail(1020, EXTERNAL_IP, "admin"), ssh_ok(1030, EXTERNAL_IP, "admin"),
            ssh_fail(1040, EXTERNAL_IP, "admin"),
        ]
        self.assertEqual(only_finding(helpers.detect(lines), EXTERNAL_IP, "Suspicious Login Success"), {
            "type": "Suspicious Login Success",
            "severity": "HIGH",
            "details": "Login as 'admin' on host 'server' succeeded after 3 failed logins from this source "
                       "within 5 minutes (3 against this account; 1 username and 1 host tried)",
            "mitre": {"id": "T1078", "name": "Valid Accounts"},
            "hosts": ["server"],
            "users": ["admin"],
            "count": 3,
            "first_seen": "2026-07-10T08:16:40",
            "last_seen": "2026-07-10T08:17:10",
            # The three failures in the window before the success, then the success.
            "evidence": [2, 3, 4, 5],
            "evidence_total": 4,
            "failures_before": 3,
            "usernames_tried": 1,
            "hosts_tried": 1,
        })

    def test_a_few_failures_then_a_success_is_high_for_every_kind_of_source(self):
        # Often a person mistyping, but it is what a guessed password looks like too.
        for source, label in SOURCES:
            with self.subTest(source=source):
                lines = [
                    ssh_fail(0, source, "admin"), ssh_fail(10, source, "admin"),
                    ssh_fail(20, source, "admin"), ssh_ok(30, source, "admin"),
                ]
                result = helpers.detect(lines)
                self.assertEqual(
                    [(row[1], row[2]) for row in helpers.flat_findings(result)],
                    [("Suspicious Login Success", "HIGH")],
                )

    def test_a_success_after_enough_failures_for_brute_force_is_critical(self):
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30, 40)]
        lines.append(ssh_ok(50, EXTERNAL_IP, "admin"))
        result = helpers.detect(lines)
        self.assertEqual(helpers.flat_findings(result), [
            (EXTERNAL_IP, "Suspicious Login Success", "CRITICAL",
             "Login as 'admin' on host 'server' succeeded after 5 failed logins from this source "
             "within 5 minutes (5 against this account; 1 username and 1 host tried)"),
            (EXTERNAL_IP, "Brute Force", "HIGH",
             "5 failed logins against user 'admin' on host 'server' within 5 minutes"),
        ])
        self.assertEqual(result[EXTERNAL_IP]["max_severity"], "CRITICAL")
        # One failure fewer: still a finding, but no longer the brute-force pattern.
        self.assertEqual(
            [(row[1], row[2]) for row in helpers.flat_findings(helpers.detect(lines[1:]))],
            [("Suspicious Login Success", "HIGH")],
        )

    # New: the failures need not be against the account that opened. The
    # original only saw failures against the same account, so a sprayer who
    # failed on three accounts and got into a fourth was not flagged.
    def test_a_spray_that_ends_in_a_successful_login_is_critical(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "alice"), ssh_fail(10, EXTERNAL_IP, "bob"),
            ssh_fail(20, EXTERNAL_IP, "carol"), ssh_ok(30, EXTERNAL_IP, "dave"),
        ]
        result = helpers.detect(lines)
        self.assertEqual(helpers.flat_findings(result), [
            (EXTERNAL_IP, "Suspicious Login Success", "CRITICAL",
             "Login as 'dave' on host 'server' succeeded after 3 failed logins from this source "
             "within 5 minutes (0 against this account; 3 usernames and 1 host tried)"),
            (EXTERNAL_IP, "Password Spraying", "MEDIUM",
             "Tried 3 usernames on 1 host within 5 minutes: alice, bob, carol"),
        ])
        finding = only_finding(result, EXTERNAL_IP, "Suspicious Login Success")
        self.assertEqual(finding["users"], ["alice", "bob", "carol", "dave"])
        self.assertEqual(finding["evidence"], [1, 2, 3, 4])
        self.assertEqual(
            (finding["count"], finding["failures_before"], finding["usernames_tried"], finding["hosts_tried"]),
            (0, 3, 3, 1),
        )
        # With only two usernames tried it is neither spraying nor a suspicious success.
        self.assertEqual(helpers.detect(lines[1:]), {})

    def test_a_success_after_failures_on_three_hosts_is_critical(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin", "web01"), ssh_fail(10, EXTERNAL_IP, "admin", "db01"),
            ssh_fail(20, EXTERNAL_IP, "admin", "mail01"), ssh_ok(30, EXTERNAL_IP, "admin", "fs01"),
        ]
        result = helpers.detect(lines)
        self.assertEqual(helpers.flat_findings(result), [
            (EXTERNAL_IP, "Suspicious Login Success", "CRITICAL",
             "Login as 'admin' on host 'fs01' succeeded after 3 failed logins from this source "
             "within 5 minutes (0 against this account; 1 username and 3 hosts tried)"),
            (EXTERNAL_IP, "Multi-Host Targeting", "MEDIUM",
             "Failed logins on 3 hosts within 5 minutes: db01, mail01, web01"),
        ])

    def test_threshold_setting_is_used(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin"), ssh_fail(10, EXTERNAL_IP, "admin"),
            ssh_ok(20, EXTERNAL_IP, "admin"),
        ]
        result = helpers.detect(lines, success_after_fail_threshold=2)
        self.assertEqual(details_for(result, EXTERNAL_IP, "Suspicious Login Success"), [
            "Login as 'admin' on host 'server' succeeded after 2 failed logins from this source "
            "within 5 minutes (2 against this account; 1 username and 1 host tried)",
        ])
        four_then_success = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30)]
        four_then_success.append(ssh_ok(40, EXTERNAL_IP, "admin"))
        self.assertEqual(helpers.detect(four_then_success, success_after_fail_threshold=5), {})

    def test_with_the_lowest_setting_one_failure_is_enough_but_a_success_alone_never_is(self):
        lines = [ssh_fail(0, EXTERNAL_IP, "admin"), ssh_ok(10, EXTERNAL_IP, "admin")]
        result = helpers.detect(lines, success_after_fail_threshold=1)
        self.assertEqual(details_for(result, EXTERNAL_IP, "Suspicious Login Success"), [
            "Login as 'admin' on host 'server' succeeded after 1 failed login from this source "
            "within 5 minutes (1 against this account; 1 username and 1 host tried)",
        ])
        # The failure comes after the success: nothing went wrong before it.
        only_success = [ssh_ok(0, EXTERNAL_IP, "admin"), ssh_fail(10, EXTERNAL_IP, "admin")]
        self.assertEqual(helpers.detect(only_success, success_after_fail_threshold=1), {})

    def test_exactly_the_window_is_inside_and_one_second_more_is_outside(self):
        inside = [
            ssh_fail(0, EXTERNAL_IP, "admin"), ssh_fail(100, EXTERNAL_IP, "admin"),
            ssh_fail(200, EXTERNAL_IP, "admin"), ssh_ok(300, EXTERNAL_IP, "admin"),
        ]
        self.assertEqual(types_for(helpers.detect(inside), EXTERNAL_IP), ["Suspicious Login Success"])
        # One second later the first failure is too old, and two are left.
        outside = [
            ssh_fail(0, EXTERNAL_IP, "admin"), ssh_fail(100, EXTERNAL_IP, "admin"),
            ssh_fail(200, EXTERNAL_IP, "admin"), ssh_ok(301, EXTERNAL_IP, "admin"),
        ]
        self.assertEqual(helpers.detect(outside), {})
        a_fraction_late = [
            win_fail(0, EXTERNAL_IP, "admin"), win_fail(100, EXTERNAL_IP, "admin"),
            win_fail(200, EXTERNAL_IP, "admin"), win_ok(300.4, EXTERNAL_IP, "admin"),
        ]
        self.assertEqual(helpers.detect(a_fraction_late), {})

    def test_a_failure_in_the_same_second_as_the_success_counts(self):
        # Log times are whole seconds. At the same instant the failure is taken to have come first.
        lines = [
            ssh_ok(20, EXTERNAL_IP, "admin"),
            ssh_fail(0, EXTERNAL_IP, "admin"), ssh_fail(10, EXTERNAL_IP, "admin"),
            ssh_fail(20, EXTERNAL_IP, "admin"),
        ]
        self.assertEqual(types_for(helpers.detect(lines), EXTERNAL_IP), ["Suspicious Login Success"])

    def test_the_time_decides_not_the_position_in_the_file(self):
        failures_after = [
            ssh_ok(0, EXTERNAL_IP, "admin"), ssh_fail(1, EXTERNAL_IP, "admin"),
            ssh_fail(10, EXTERNAL_IP, "admin"), ssh_fail(20, EXTERNAL_IP, "admin"),
        ]
        self.assertEqual(helpers.detect(failures_after), {})
        # The success is the first line of the file but the last event by time.
        success_written_first = [
            ssh_ok(30, EXTERNAL_IP, "admin"), ssh_fail(0, EXTERNAL_IP, "admin"),
            ssh_fail(10, EXTERNAL_IP, "admin"), ssh_fail(20, EXTERNAL_IP, "admin"),
        ]
        self.assertEqual(types_for(helpers.detect(success_written_first), EXTERNAL_IP), ["Suspicious Login Success"])

    def test_a_success_for_another_account_or_from_another_source_does_not_fire(self):
        failures = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20)]
        self.assertEqual(helpers.detect(failures + [ssh_ok(30, EXTERNAL_IP, "guest")]), {})
        self.assertEqual(helpers.detect(failures + [ssh_ok(30, EXTERNAL_IP, "admin", "db01")]), {})
        self.assertEqual(helpers.detect(failures + [ssh_ok(30, OTHER_EXTERNAL_IP, "admin")]), {})

    def test_one_finding_per_account_for_its_first_success_that_qualifies(self):
        # Three failures, a success, two more failures, a second success.
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin"), ssh_fail(10, EXTERNAL_IP, "admin"),
            ssh_fail(20, EXTERNAL_IP, "admin"), ssh_ok(30, EXTERNAL_IP, "admin"),
            ssh_fail(40, EXTERNAL_IP, "admin"), ssh_fail(50, EXTERNAL_IP, "admin"),
            ssh_ok(60, EXTERNAL_IP, "admin"),
        ]
        finding = only_finding(helpers.detect(lines, bf_threshold=99), EXTERNAL_IP, "Suspicious Login Success")
        self.assertEqual(finding["failures_before"], 3)
        self.assertEqual(finding["evidence"], [1, 2, 3, 4])
        # "count" is the most failures against the account before any of its
        # successes: five stood before the second one.
        self.assertEqual(finding["count"], 5)

    # Changed on purpose: the first success that qualified used to win, so a
    # HIGH finding (a few failures, then a login) hid a CRITICAL one that
    # followed for the same account.
    def test_a_later_success_that_is_more_severe_is_the_one_reported(self):
        # Three failures and a login (HIGH). Later five failures and a login
        # (CRITICAL: enough failures for Brute Force).
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20)]
        lines.append(ssh_ok(30, EXTERNAL_IP, "admin"))
        lines += [ssh_fail(second, EXTERNAL_IP, "admin") for second in (1000, 1010, 1020, 1030, 1040)]
        lines.append(ssh_ok(1050, EXTERNAL_IP, "admin"))
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Suspicious Login Success")
        self.assertEqual(finding["severity"], "CRITICAL")
        self.assertEqual(
            finding["details"],
            "Login as 'admin' on host 'server' succeeded after 5 failed logins from this source "
            "within 5 minutes (5 against this account; 1 username and 1 host tried)",
        )
        # The evidence is that of the second login: lines 5 to 9, then line 10.
        self.assertEqual(finding["evidence"], [5, 6, 7, 8, 9, 10])
        self.assertEqual((finding["count"], finding["failures_before"]), (5, 5))

    def test_of_two_equally_severe_successes_the_first_is_reported(self):
        # CRITICAL twice: five failures and a login, then six failures and a login.
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30, 40)]
        lines.append(ssh_ok(50, EXTERNAL_IP, "admin"))
        lines += [ssh_fail(second, EXTERNAL_IP, "admin") for second in (1000, 1010, 1020, 1030, 1040, 1050)]
        lines.append(ssh_ok(1060, EXTERNAL_IP, "admin"))
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Suspicious Login Success")
        self.assertEqual((finding["severity"], finding["failures_before"]), ("CRITICAL", 5))
        self.assertEqual(finding["evidence"], [1, 2, 3, 4, 5, 6])
        # "count" still is the most failures before any of the successes.
        self.assertEqual(finding["count"], 6)

    def test_a_later_success_that_is_less_severe_changes_nothing(self):
        # CRITICAL first (five failures), then HIGH (three failures).
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30, 40)]
        lines.append(ssh_ok(50, EXTERNAL_IP, "admin"))
        lines += [ssh_fail(second, EXTERNAL_IP, "admin") for second in (1000, 1010, 1020)]
        lines.append(ssh_ok(1030, EXTERNAL_IP, "admin"))
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Suspicious Login Success")
        self.assertEqual((finding["severity"], finding["failures_before"]), ("CRITICAL", 5))
        self.assertEqual(finding["evidence"], [1, 2, 3, 4, 5, 6])

    def test_a_later_success_after_a_spray_outranks_an_earlier_one_after_a_few_failures(self):
        # HIGH through three failures against the account itself, then
        # CRITICAL because the source had tried three usernames first.
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20)]
        lines.append(ssh_ok(30, EXTERNAL_IP, "admin"))
        lines += [
            ssh_fail(1000, EXTERNAL_IP, "alice"), ssh_fail(1010, EXTERNAL_IP, "bob"),
            ssh_fail(1020, EXTERNAL_IP, "carol"), ssh_ok(1030, EXTERNAL_IP, "admin"),
        ]
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Suspicious Login Success")
        self.assertEqual(
            (finding["severity"], finding["usernames_tried"], finding["evidence"]),
            ("CRITICAL", 3, [5, 6, 7, 8]),
        )
        # The most failures against the account itself stood before the first login.
        self.assertEqual(finding["count"], 3)

    def test_an_earlier_success_with_too_few_failures_is_passed_over(self):
        # Two failures, a success (too few), two more failures, a success: four before that one.
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin"), ssh_fail(10, EXTERNAL_IP, "admin"),
            ssh_ok(20, EXTERNAL_IP, "admin"),
            ssh_fail(30, EXTERNAL_IP, "admin"), ssh_fail(40, EXTERNAL_IP, "admin"),
            ssh_ok(50, EXTERNAL_IP, "admin"),
        ]
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Suspicious Login Success")
        self.assertEqual((finding["failures_before"], finding["count"]), (4, 4))
        self.assertEqual(finding["evidence"], [1, 2, 4, 5, 6])

    def test_each_account_gets_its_own_finding_in_the_order_of_its_success(self):
        # adam's failures stand first in the file, but zoe is the first to get in.
        # Six failures against two names: neither spraying nor brute force.
        lines = []
        for second in (0, 10, 20):
            lines.append(ssh_fail(second, EXTERNAL_IP, "adam"))
            lines.append(ssh_fail(second, EXTERNAL_IP, "zoe"))
        lines.append(ssh_ok(30, EXTERNAL_IP, "zoe"))
        lines.append(ssh_ok(40, EXTERNAL_IP, "adam"))
        result = helpers.detect(lines)
        self.assertEqual(
            [finding["users"] for finding in findings_of(result, EXTERNAL_IP, "Suspicious Login Success")],
            [["adam", "zoe"], ["adam", "zoe"]],
        )
        self.assertEqual(details_for(result, EXTERNAL_IP, "Suspicious Login Success"), [
            "Login as 'zoe' on host 'server' succeeded after 6 failed logins from this source "
            "within 5 minutes (3 against this account; 2 usernames and 1 host tried)",
            "Login as 'adam' on host 'server' succeeded after 6 failed logins from this source "
            "within 5 minutes (3 against this account; 2 usernames and 1 host tried)",
        ])

    # Changed on purpose: only the newest guesses used to be kept, so
    # "first_seen" named a moment after the window had started.
    def test_in_a_busy_window_the_oldest_and_the_newest_guesses_are_kept_as_evidence(self):
        # Sixty failures against sixty usernames in one minute, then a login.
        lines = [ssh_fail(second, EXTERNAL_IP, f"user{second:02d}") for second in range(60)]
        lines.append(ssh_ok(60, EXTERNAL_IP, "admin"))
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Suspicious Login Success")
        # The sentence and the counts are about all sixty.
        self.assertEqual(
            finding["details"],
            "Login as 'admin' on host 'server' succeeded after 60 failed logins from this source "
            "within 5 minutes (0 against this account; 60 usernames and 1 host tried)",
        )
        self.assertEqual((finding["failures_before"], finding["usernames_tried"]), (60, 60))
        # The evidence is the first failure of the window (line 1), the 48
        # failures right before the success (lines 13 to 60) and the success
        # (line 61): fifty lines. The total still counts all 61.
        self.assertEqual(finding["evidence"], [1] + list(range(13, 62)))
        self.assertEqual(finding["evidence_total"], 61)
        # The window started with its first failure, and the finding says so.
        self.assertEqual(finding["first_seen"], "2026-07-10T08:00:00")
        self.assertEqual(finding["last_seen"], "2026-07-10T08:01:00")
        self.assertEqual(len(finding["users"]), 50)

    def test_a_window_that_fits_is_shown_whole(self):
        # Forty-nine failures and the login are exactly the fifty lines a finding can show.
        lines = [ssh_fail(second, EXTERNAL_IP, f"user{second:02d}") for second in range(49)]
        lines.append(ssh_ok(60, EXTERNAL_IP, "admin"))
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Suspicious Login Success")
        self.assertEqual(finding["evidence"], list(range(1, 51)))
        self.assertEqual(finding["evidence_total"], 50)

        # One failure more, and one line has to go: the second oldest.
        lines = [ssh_fail(second, EXTERNAL_IP, f"user{second:02d}") for second in range(50)]
        lines.append(ssh_ok(60, EXTERNAL_IP, "admin"))
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Suspicious Login Success")
        self.assertEqual(finding["evidence"], [1] + list(range(3, 52)))
        self.assertEqual(finding["evidence_total"], 51)

    def test_the_oldest_guess_kept_is_the_oldest_still_inside_the_window(self):
        # A failure ten minutes earlier is outside the window: the window
        # starts with the first of the sixty that follow.
        lines = [ssh_fail(0, EXTERNAL_IP, "early")]
        lines += [ssh_fail(600 + second, EXTERNAL_IP, f"user{second:02d}") for second in range(60)]
        lines.append(ssh_ok(660, EXTERNAL_IP, "admin"))
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Suspicious Login Success")
        self.assertEqual(finding["evidence"], [2] + list(range(14, 63)))
        self.assertEqual(finding["first_seen"], "2026-07-10T08:10:00")

    def test_windows_events_fire_the_same_way(self):
        lines = [
            win_fail(0, INTERNAL_IP, "admin", "dc01"), win_fail(10, INTERNAL_IP, "admin", "dc01"),
            win_fail(20, INTERNAL_IP, "admin", "dc01"), win_ok(30, INTERNAL_IP, "admin", "dc01"),
        ]
        self.assertEqual(helpers.flat_findings(helpers.detect(lines)), [
            (INTERNAL_IP, "Suspicious Login Success", "HIGH",
             "Login as 'admin' on host 'dc01' succeeded after 3 failed logins from this source "
             "within 5 minutes (3 against this account; 1 username and 1 host tried)"),
        ])


class IocMatchTests(unittest.TestCase):
    maxDiff = None

    # New: a listed address that only tried is HIGH. The original called every match CRITICAL.
    def test_a_listed_address_that_only_failed_is_high(self):
        result = helpers.detect([ssh_fail(0, EXTERNAL_IP, "admin")], [EXTERNAL_IP])
        self.assertEqual(helpers.flat_findings(result), [
            (EXTERNAL_IP, "IOC Match", "HIGH",
             "Address is on the IOC list (entry 203.0.113.5): 1 login event, 0 successful; hosts: server"),
        ])
        self.assertEqual(result[EXTERNAL_IP]["max_severity"], "HIGH")

    def test_a_listed_address_that_logged_in_is_critical(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin"), ssh_fail(10, EXTERNAL_IP, "admin"),
            ssh_ok(20, EXTERNAL_IP, "admin"),
        ]
        result = helpers.detect(lines, [EXTERNAL_IP])
        self.assertEqual(helpers.flat_findings(result), [
            (EXTERNAL_IP, "IOC Match", "CRITICAL",
             "Address is on the IOC list (entry 203.0.113.5): 3 login events, 1 successful; hosts: server"),
        ])
        # One successful login is enough, also without any failure.
        result = helpers.detect([ssh_ok(0, EXTERNAL_IP, "admin")], [EXTERNAL_IP])
        self.assertEqual(result[EXTERNAL_IP]["max_severity"], "CRITICAL")

    def test_the_severity_does_not_depend_on_the_kind_of_source(self):
        for source in (EXTERNAL_IP, INTERNAL_IP, LOOPBACK_IP):
            with self.subTest(source=source):
                failed = helpers.detect([ssh_fail(0, source, "admin")], [source])
                self.assertEqual([row[2] for row in helpers.flat_findings(failed)], ["HIGH"])
                got_in = helpers.detect([ssh_ok(0, source, "admin")], [source])
                self.assertEqual([row[2] for row in helpers.flat_findings(got_in)], ["CRITICAL"])

    # New: the list may hold ranges. The original rejected them.
    def test_an_address_inside_a_listed_range_matches(self):
        result = helpers.detect([ssh_fail(0, EXTERNAL_IP, "admin")], ["203.0.113.0/24"])
        self.assertEqual(helpers.flat_findings(result), [
            (EXTERNAL_IP, "IOC Match", "HIGH",
             "Address is on the IOC list (entry 203.0.113.0/24): 1 login event, 0 successful; hosts: server"),
        ])
        self.assertEqual(helpers.detect([ssh_fail(0, EXTERNAL_IP, "admin")], ["203.0.114.0/24"]), {})

    def test_a_source_that_is_not_listed_is_not_flagged(self):
        self.assertEqual(helpers.detect([ssh_ok(0, EXTERNAL_IP, "admin")], [OTHER_EXTERNAL_IP]), {})
        self.assertEqual(helpers.detect([ssh_ok(0, EXTERNAL_IP, "admin")]), {})

    def test_what_the_finding_reports(self):
        events = helpers.parse([
            ssh_fail(0, EXTERNAL_IP, "root", "web01"),
            ssh_ok(10, OTHER_EXTERNAL_IP, "analyst", "web01"),
            ssh_ok(20, EXTERNAL_IP, "admin", "db01"),
            ssh_fail(30, EXTERNAL_IP, "admin", "web01"),
        ])
        # The last event has no readable time. It is evidence all the same.
        events[3]["parsed_time"] = None
        result = helpers.detect_events(events, [EXTERNAL_IP])
        self.assertEqual(list(result), [EXTERNAL_IP])
        self.assertEqual(only_finding(result, EXTERNAL_IP, "IOC Match"), {
            "type": "IOC Match",
            "severity": "CRITICAL",
            "details": "Address is on the IOC list (entry 203.0.113.5): 3 login events, 1 successful; "
                       "hosts: db01, web01",
            "mitre": None,
            "hosts": ["db01", "web01"],
            "users": ["admin", "root"],
            "count": 3,
            "first_seen": "2026-07-10T08:00:00",
            "last_seen": "2026-07-10T08:00:20",
            "evidence": [1, 3, 4],
            "evidence_total": 3,
        })

    def test_an_address_is_found_however_the_log_and_the_list_write_it(self):
        for listed, in_the_log, reported_as in (
            ("2001:db8::5", "2001:DB8:0:0:0:0:0:5", "2001:db8::5"),
            ("2001:DB8:0:0:0:0:0:5", "2001:db8::5", "2001:db8::5"),
            ("203.0.113.5", "::ffff:203.0.113.5", "203.0.113.5"),
            ("::FFFF:203.0.113.5", "203.0.113.5", "203.0.113.5"),
            ("203.0.113.0/24", "::ffff:cb00:7105", "203.0.113.5"),
        ):
            with self.subTest(listed=listed, in_the_log=in_the_log, log="ssh"):
                result = helpers.detect([ssh_ok(0, in_the_log, "admin")], [listed])
                self.assertEqual(types_for(result, reported_as), ["IOC Match"])
            with self.subTest(listed=listed, in_the_log=in_the_log, log="windows"):
                result = helpers.detect([win_ok(0, in_the_log, "admin", "dc01")], [listed])
                self.assertEqual(types_for(result, reported_as), ["IOC Match"])

    def test_another_address_is_still_not_found_in_the_list(self):
        # One digit off, in each spelling.
        for in_the_log in ("2001:DB8::6", "2001:db8:0:0:0:0:0:6", "::ffff:203.0.113.6"):
            with self.subTest(in_the_log=in_the_log):
                result = helpers.detect([ssh_ok(0, in_the_log, "admin")], ["2001:db8::5", "203.0.113.5"])
                self.assertEqual(result, {})


def rotating_sources(count: int) -> list:
    """Return `count` different external addresses: 198.51.100.1, 198.51.100.2, ..."""
    return [f"198.51.100.{number}" for number in range(1, count + 1)]


class DistributedBruteForceTests(unittest.TestCase):
    """
    Someone who guesses from a new address every time stays under the threshold
    of every per-source rule. This rule looks from the account's side. Its
    findings are listed per account, in the "account_results" of the analysis.
    """

    maxDiff = None

    def one_guess_each(self, sources: list, user: str = "admin", host: str = "server") -> list:
        """Build one failed login per source against one account, ten seconds apart."""
        return [ssh_fail(10 * position, source, user, host) for position, source in enumerate(sources)]

    def account_rows(self, analysis: dict) -> list:
        """Shorten the account results to (account, type, severity, details) rows."""
        return helpers.flat_findings(analysis["account_results"])

    def test_guesses_from_five_sources_against_one_account_fire(self):
        analysis = helpers.analyze_lines(self.one_guess_each(rotating_sources(5)))
        self.assertEqual(self.account_rows(analysis), [
            ("admin@server", "Distributed Brute Force", "HIGH",
             "Account 'admin' on host 'server' received failed logins from 5 source IPs within 5 minutes"),
        ])
        # No single source did enough for a finding of its own.
        self.assertEqual(analysis["ip_results"], {})

    def test_guesses_from_four_sources_do_not_fire(self):
        analysis = helpers.analyze_lines(self.one_guess_each(rotating_sources(4)))
        self.assertEqual(analysis["account_results"], {})

    def test_what_the_result_reports(self):
        # The first source guesses twice. A sixth guess long after the others is not part of the finding.
        sources = rotating_sources(5)
        lines = self.one_guess_each(sources) + [ssh_fail(50, sources[0], "admin"), ssh_fail(5000, "192.0.2.9", "admin")]
        analysis = helpers.analyze_lines(lines)
        self.assertEqual(analysis["account_results"], {
            "admin@server": {
                "user": "admin",
                "host": "server",
                "max_severity": "HIGH",
                "findings": [{
                    "type": "Distributed Brute Force",
                    "severity": "HIGH",
                    "details": "Account 'admin' on host 'server' received failed logins from 5 source IPs "
                               "within 5 minutes",
                    "mitre": {"id": "T1110", "name": "Brute Force"},
                    "hosts": ["server"],
                    "users": ["admin"],
                    "count": 5,
                    "first_seen": "2026-07-10T08:00:00",
                    "last_seen": "2026-07-10T08:00:50",
                    "evidence": [1, 2, 3, 4, 5, 6],
                    "evidence_total": 6,
                    "sources": sources,
                    "source_count": 5,
                }],
            },
        })

    def test_many_guesses_from_few_sources_do_not_fire(self):
        # Eight guesses, but only two sources. From each source alone it is not brute force either.
        lines = []
        for position in range(4):
            lines.append(ssh_fail(20 * position, EXTERNAL_IP, "admin"))
            lines.append(ssh_fail(20 * position + 10, OTHER_EXTERNAL_IP, "admin"))
        analysis = helpers.analyze_lines(lines)
        self.assertEqual((analysis["account_results"], analysis["ip_results"]), ({}, {}))

    def test_exactly_the_window_is_inside_and_one_second_more_is_outside(self):
        sources = rotating_sources(5)
        inside = [ssh_fail(second, source, "admin") for second, source in zip((0, 60, 120, 180, 300), sources)]
        self.assertEqual(list(helpers.analyze_lines(inside)["account_results"]), ["admin@server"])
        outside = [ssh_fail(second, source, "admin") for second, source in zip((0, 60, 120, 180, 301), sources)]
        self.assertEqual(helpers.analyze_lines(outside)["account_results"], {})

    def test_a_successful_login_during_the_attack_makes_it_critical(self):
        # The login comes from an address that had not guessed before.
        lines = self.one_guess_each(rotating_sources(5)) + [ssh_ok(60, "192.0.2.9", "admin")]
        analysis = helpers.analyze_lines(lines)
        self.assertEqual(self.account_rows(analysis), [
            ("admin@server", "Distributed Brute Force", "CRITICAL",
             "Account 'admin' on host 'server' received failed logins from 5 source IPs within 5 minutes; "
             "a login then succeeded from 192.0.2.9"),
        ])
        self.assertEqual(analysis["account_results"]["admin@server"]["max_severity"], "CRITICAL")
        # The success is the last line of the evidence.
        finding = analysis["account_results"]["admin@server"]["findings"][0]
        self.assertEqual((finding["evidence"], finding["last_seen"]), ([1, 2, 3, 4, 5, 6], "2026-07-10T08:01:00"))
        self.assertEqual((finding["count"], finding["source_count"]), (5, 5))

    # Changed on purpose: a CRITICAL finding used to show the busiest window
    # with the login added at its end, whichever burst the login belonged to.
    def test_a_critical_finding_shows_the_burst_that_ended_in_the_login(self):
        # A first burst from seven sources that got nowhere. Half an hour
        # later a second one from five other sources, and then a login.
        first_burst = rotating_sources(7)
        second_burst = [f"192.0.2.{number}" for number in range(1, 6)]
        lines = self.one_guess_each(first_burst)
        lines += [ssh_fail(1800 + 10 * position, source, "admin") for position, source in enumerate(second_burst)]
        lines.append(ssh_ok(1860, "203.0.113.77", "admin"))
        finding = helpers.analyze_lines(lines)["account_results"]["admin@server"]["findings"][0]
        self.assertEqual(finding["severity"], "CRITICAL")
        self.assertEqual(
            finding["details"],
            "Account 'admin' on host 'server' received failed logins from 5 source IPs within 5 minutes; "
            "a login then succeeded from 203.0.113.77",
        )
        # Lines 8 to 12 are the second burst, line 13 is the login.
        self.assertEqual(finding["evidence"], [8, 9, 10, 11, 12, 13])
        self.assertEqual((finding["first_seen"], finding["last_seen"]), ("2026-07-10T08:30:00", "2026-07-10T08:31:00"))
        self.assertEqual((finding["sources"], finding["source_count"]), (second_burst, 5))
        # "count" is the most sources any window had: the seven of the first burst.
        self.assertEqual(finding["count"], 7)

    def test_guesses_after_the_login_are_not_part_of_a_critical_finding(self):
        # Five sources, the login, and a sixth source ten seconds later.
        lines = self.one_guess_each(rotating_sources(5))
        lines += [ssh_ok(60, "192.0.2.9", "admin"), ssh_fail(70, "192.0.2.10", "admin")]
        finding = helpers.analyze_lines(lines)["account_results"]["admin@server"]["findings"][0]
        self.assertEqual(finding["severity"], "CRITICAL")
        # The evidence ends with the login, in time order.
        self.assertEqual((finding["evidence"], finding["last_seen"]), ([1, 2, 3, 4, 5, 6], "2026-07-10T08:01:00"))
        self.assertEqual((finding["count"], finding["source_count"]), (6, 5))
        self.assertIn("from 5 source IPs", finding["details"])

    def test_without_a_login_the_busiest_burst_is_shown_as_before(self):
        first_burst = rotating_sources(5)
        second_burst = [f"192.0.2.{number}" for number in range(1, 8)]
        lines = self.one_guess_each(first_burst)
        lines += [ssh_fail(1800 + 10 * position, source, "admin") for position, source in enumerate(second_burst)]
        finding = helpers.analyze_lines(lines)["account_results"]["admin@server"]["findings"][0]
        self.assertEqual((finding["severity"], finding["count"], finding["source_count"]), ("HIGH", 7, 7))
        self.assertEqual(finding["evidence"], [6, 7, 8, 9, 10, 11, 12])

    def test_a_successful_login_at_another_time_or_to_another_account_leaves_it_high(self):
        guesses = self.one_guess_each(rotating_sources(5))
        for description, success in (
            ("before the attack", ssh_ok(-60, "192.0.2.9", "admin")),
            # 301 seconds after the first guess: only four sources are left in the window before it.
            ("when the attack is over", ssh_ok(301, "192.0.2.9", "admin")),
            ("for another user", ssh_ok(60, "192.0.2.9", "guest")),
            ("on another host", ssh_ok(60, "192.0.2.9", "admin", "db01")),
        ):
            with self.subTest(success=description):
                analysis = helpers.analyze_lines(guesses + [success])
                self.assertEqual(
                    [(row[1], row[2]) for row in self.account_rows(analysis)],
                    [("Distributed Brute Force", "HIGH")],
                )

    def test_threshold_setting_is_used(self):
        two = self.one_guess_each(rotating_sources(2))
        analysis = helpers.analyze_lines(two, distributed_threshold=2)
        self.assertEqual(self.account_rows(analysis), [
            ("admin@server", "Distributed Brute Force", "HIGH",
             "Account 'admin' on host 'server' received failed logins from 2 source IPs within 5 minutes"),
        ])
        five = self.one_guess_each(rotating_sources(5))
        self.assertEqual(helpers.analyze_lines(five, distributed_threshold=6)["account_results"], {})

    def test_sources_are_not_added_up_across_users_or_hosts(self):
        sources = rotating_sources(5)
        across_users = self.one_guess_each(sources[:3], "admin") + self.one_guess_each(sources[3:], "root")
        self.assertEqual(helpers.analyze_lines(across_users)["account_results"], {})
        across_hosts = self.one_guess_each(sources[:3], "admin", "web01")
        across_hosts += self.one_guess_each(sources[3:], "admin", "db01")
        self.assertEqual(helpers.analyze_lines(across_hosts)["account_results"], {})

    def test_accounts_come_in_the_order_they_first_appear_in_the_log(self):
        sources = rotating_sources(5)
        lines = [ssh_fail(0, sources[0], "zoe", "web01")]
        lines += self.one_guess_each(sources, "adam", "db01")
        lines += [ssh_fail(100 + 10 * position, source, "zoe", "web01") for position, source in enumerate(sources[1:])]
        analysis = helpers.analyze_lines(lines)
        self.assertEqual(list(analysis["account_results"]), ["zoe@web01", "adam@db01"])
        zoe = analysis["account_results"]["zoe@web01"]
        self.assertEqual((zoe["user"], zoe["host"]), ("zoe", "web01"))

    def test_a_source_that_does_enough_alone_has_its_own_finding_as_well(self):
        # Five sources against one account, and the first of them guesses five times.
        sources = rotating_sources(5)
        lines = self.one_guess_each(sources) + [ssh_fail(60 + second, sources[0], "admin") for second in range(4)]
        analysis = helpers.analyze_lines(lines)
        self.assertEqual(list(analysis["account_results"]), ["admin@server"])
        self.assertEqual(types_for(analysis["ip_results"], sources[0]), ["Brute Force"])
        self.assertEqual(list(analysis["ip_results"]), [sources[0]])

    def test_past_fifty_sources_the_list_is_cut_and_the_count_is_not(self):
        sources = [f"198.51.100.{number}" for number in range(100, 160)]
        lines = [ssh_fail(position, source, "admin") for position, source in enumerate(sources)]
        finding = helpers.analyze_lines(lines)["account_results"]["admin@server"]["findings"][0]
        self.assertEqual((finding["count"], finding["source_count"]), (60, 60))
        self.assertEqual(finding["sources"], sources[:50])

    def test_key_failures_are_not_counted(self):
        events = helpers.parse(self.one_guess_each(rotating_sources(5)))
        for event in events:
            event["auth_method"] = "publickey"
        analysis = detection.analyze_events(events)
        self.assertEqual(analysis["account_results"], {})

    def test_windows_accounts_are_named_in_small_letters(self):
        names = ("Administrator", "ADMINISTRATOR", "administrator", "aDMINISTRATOR", "Administrator")
        lines = [
            win_fail(10 * position, source, name, "DC01")
            for position, (source, name) in enumerate(zip(rotating_sources(5), names))
        ]
        analysis = helpers.analyze_lines(lines)
        self.assertEqual(list(analysis["account_results"]), ["administrator@dc01"])


# === Days apart, time zones, spellings and letter case: what the rules are given ===
class DaysApartTests(unittest.TestCase):
    """
    The window measures all the time between two events, whole days included.

    Someone who tries once a day, always at the same time of day, is slower than
    any window. These tests fail if a rule ever compares the time of day alone.
    """

    def test_one_failure_a_day_is_not_brute_force(self):
        # Jul 5, 6, 7, 8 and 9, each at 08:00:00.
        lines = [ssh_fail(day * helpers.SECONDS_PER_DAY, EXTERNAL_IP, "admin") for day in (-5, -4, -3, -2, -1)]
        self.assertTrue(lines[0].startswith("Jul  5 08:00:00 "))
        self.assertTrue(lines[4].startswith("Jul  9 08:00:00 "))
        self.assertEqual(helpers.detect(lines), {})
        lines = [win_fail(day * helpers.SECONDS_PER_DAY, EXTERNAL_IP, "admin") for day in (0, 1, 2, 3, 4)]
        self.assertEqual(helpers.detect(lines), {})

    def test_one_username_a_day_is_not_spraying(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "alice"),
            ssh_fail(helpers.SECONDS_PER_DAY + 10, EXTERNAL_IP, "bob"),
            ssh_fail(2 * helpers.SECONDS_PER_DAY + 20, EXTERNAL_IP, "carol"),
        ]
        self.assertEqual(helpers.detect(lines), {})

    def test_one_host_a_day_is_not_multi_host_targeting(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin", "web01"),
            ssh_fail(helpers.SECONDS_PER_DAY + 10, EXTERNAL_IP, "admin", "db01"),
            ssh_fail(2 * helpers.SECONDS_PER_DAY + 20, EXTERNAL_IP, "admin", "mail01"),
        ]
        self.assertEqual(helpers.detect(lines), {})

    def test_a_success_a_day_after_the_failures_does_not_fire(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin"), ssh_fail(10, EXTERNAL_IP, "admin"),
            ssh_fail(20, EXTERNAL_IP, "admin"), ssh_ok(helpers.SECONDS_PER_DAY + 30, EXTERNAL_IP, "admin"),
        ]
        self.assertEqual(helpers.detect(lines), {})


def win_line(event_id: int, time_text: str, ip: str, user: str, host: str = "win01") -> str:
    """Build one Windows event as a JSON line whose TimeCreated is exactly `time_text`."""
    record = {
        "EventID": event_id,
        "IpAddress": ip,
        "TargetUserName": user,
        "TimeCreated": time_text,
        "Computer": host,
    }
    return json.dumps(record)


class MixedTimeZoneTests(unittest.TestCase):
    """
    One log may hold times with a zone ("Z", "+02:00") and times without one.

    Every time with a zone is converted to UTC, and the rules compare when
    things really happened, not what the clock on the wall read. A time
    without a zone is taken as written.
    """

    maxDiff = None

    BRUTE_FORCE = [
        (EXTERNAL_IP, "Brute Force", "HIGH",
         "5 failed logins against user 'admin' on host 'win01' within 5 minutes"),
    ]

    def test_failures_with_and_without_a_zone_are_counted_together(self):
        # Python refuses to put a time that knows its zone and one that does
        # not in order. Without the conversion this log would crash the rules.
        lines = [
            win_line(4625, "2026-07-10T08:00:00", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:00:10Z", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:00:20", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:00:30Z", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:00:40.1234567Z", EXTERNAL_IP, "admin"),
        ]
        self.assertEqual(helpers.flat_findings(helpers.detect(lines)), self.BRUTE_FORCE)

    def test_failures_written_in_different_zones_are_compared_by_when_they_happened(self):
        # Five failures ten seconds apart, 08:00:00 to 08:00:40 UTC. Each is
        # written the way a machine in another zone would write it, and the
        # lines are not in time order.
        lines = [
            win_line(4625, "2026-07-10T10:00:20+02:00", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T03:00:00-05:00", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:00:40Z", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T13:30:10+0530", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:00:30", EXTERNAL_IP, "admin"),
        ]
        result = helpers.detect(lines)
        self.assertEqual(helpers.flat_findings(result), self.BRUTE_FORCE)
        # The times of a finding are the converted ones.
        finding = only_finding(result, EXTERNAL_IP, "Brute Force")
        self.assertEqual((finding["first_seen"], finding["last_seen"]),
                         ("2026-07-10T08:00:00", "2026-07-10T08:00:40"))

    def test_the_same_clock_reading_in_different_zones_is_not_the_same_moment(self):
        # Every line reads 08:00 and a few seconds, but in five zones an hour
        # apart. In UTC the failures are an hour apart: far outside the window.
        lines = [
            win_line(4625, "2026-07-10T08:00:00+00:00", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:00:10+01:00", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:00:20+02:00", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:00:30+03:00", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:00:40+04:00", EXTERNAL_IP, "admin"),
        ]
        self.assertEqual(helpers.detect(lines), {})

    def test_the_window_edge_is_measured_in_utc(self):
        # First failure 08:00:00 UTC. The last one is written as 10:05:00 on a
        # clock two hours ahead, which is 08:05:00 UTC: exactly 300 seconds on.
        start = [
            win_line(4625, "2026-07-10T08:00:00Z", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:01:00", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:02:00Z", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:03:00", EXTERNAL_IP, "admin"),
        ]
        at_the_edge = start + [win_line(4625, "2026-07-10T10:05:00+02:00", EXTERNAL_IP, "admin")]
        self.assertEqual(types_for(helpers.detect(at_the_edge), EXTERNAL_IP), ["Brute Force"])
        one_second_late = start + [win_line(4625, "2026-07-10T10:05:01+02:00", EXTERNAL_IP, "admin")]
        self.assertEqual(helpers.detect(one_second_late), {})

    def test_a_success_counts_as_after_the_failures_only_if_it_really_was(self):
        failures = [
            win_line(4625, "2026-07-10T08:00:00Z", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:00:10", EXTERNAL_IP, "admin"),
            win_line(4625, "2026-07-10T08:00:20Z", EXTERNAL_IP, "admin"),
        ]
        # 10:00:30 on a clock two hours ahead is 08:00:30 UTC: after the failures.
        really_after = failures + [win_line(4624, "2026-07-10T10:00:30+02:00", EXTERNAL_IP, "admin")]
        self.assertEqual(types_for(helpers.detect(really_after), EXTERNAL_IP), ["Suspicious Login Success"])
        # 08:00:30 on that clock reads later than the failures, but it is
        # 06:00:30 UTC: two hours before the first of them.
        really_before = failures + [win_line(4624, "2026-07-10T08:00:30+02:00", EXTERNAL_IP, "admin")]
        self.assertEqual(helpers.detect(really_before), {})

    def test_ssh_and_windows_times_of_one_source_can_stand_in_one_log(self):
        # SSH times never have a zone, Windows times may. Both kinds for one
        # source, host and user in one log are counted together. The SSH lines
        # are given the year of BASE_TIME, which is the year of the Windows lines.
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin", "gateway"),
            win_line(4625, "2026-07-10T08:00:10Z", EXTERNAL_IP, "admin", "gateway"),
            ssh_fail(20, EXTERNAL_IP, "admin", "gateway"),
            win_line(4625, "2026-07-10T10:00:30+02:00", EXTERNAL_IP, "admin", "gateway"),
            ssh_fail(40, EXTERNAL_IP, "admin", "gateway"),
        ]
        self.assertEqual(helpers.flat_findings(helpers.detect(lines)), [
            (EXTERNAL_IP, "Brute Force", "HIGH",
             "5 failed logins against user 'admin' on host 'gateway' within 5 minutes"),
        ])


class AddressSpellingTests(unittest.TestCase):
    """
    One source may stand in a log under several spellings of its address.

    ::ffff:10.0.0.5 is the IPv6 way of writing the IPv4 address 10.0.0.5, and
    an IPv6 address may be written in capital letters or with its zeros
    written out. The parsers write every address in one standard spelling
    (parsing.normalize_ip), so the rules see one source, with the label that
    belongs to the address. Otherwise a source could split its failures over
    two spellings and stay under every threshold.
    """

    maxDiff = None

    MAPPED_INTERNAL_IP = "::ffff:10.0.0.5"  # INTERNAL_IP, written the IPv6 way

    def test_failures_under_both_spellings_of_one_address_are_added_up(self):
        plain = [ssh_fail(second, INTERNAL_IP, "admin") for second in (0, 10, 20)]
        ipv6_form = [ssh_fail(second, self.MAPPED_INTERNAL_IP, "admin") for second in (30, 40)]
        # Neither spelling has enough failures of its own.
        self.assertEqual(helpers.detect(plain), {})
        self.assertEqual(helpers.detect(ipv6_form), {})
        result = helpers.detect(ipv6_form + plain)
        self.assertEqual(helpers.flat_findings(result), [
            (INTERNAL_IP, "Brute Force", "HIGH",
             "5 failed logins against user 'admin' on host 'server' within 5 minutes"),
        ])
        self.assertEqual(result[INTERNAL_IP]["ip_context"], "internal")

    def test_spraying_from_the_ipv6_form_of_an_internal_address_is_rated_as_internal(self):
        # Spraying is HIGH from an internal source and MEDIUM from an external one.
        lines = [
            ssh_fail(0, self.MAPPED_INTERNAL_IP, "alice"), ssh_fail(10, INTERNAL_IP, "bob"),
            ssh_fail(20, self.MAPPED_INTERNAL_IP, "carol"),
        ]
        self.assertEqual(helpers.flat_findings(helpers.detect(lines)), [
            (INTERNAL_IP, "Password Spraying", "HIGH",
             "Tried 3 usernames on 1 host within 5 minutes: alice, bob, carol"),
        ])

    def test_a_success_under_one_spelling_follows_failures_under_the_other(self):
        lines = [win_fail(second, self.MAPPED_INTERNAL_IP, "admin") for second in (0, 10, 20)]
        lines.append(win_ok(30, INTERNAL_IP, "admin"))
        self.assertEqual(types_for(helpers.detect(lines), INTERNAL_IP), ["Suspicious Login Success"])

    def test_hosts_reached_under_two_spellings_are_the_hosts_of_one_source(self):
        lines = [
            ssh_fail(0, INTERNAL_IP, "admin", "web01"),
            ssh_fail(10, self.MAPPED_INTERNAL_IP, "admin", "db01"),
            ssh_fail(20, "::FFFF:A00:5", "admin", "mail01"),
        ]
        self.assertEqual(helpers.flat_findings(helpers.detect(lines)), [
            (INTERNAL_IP, "Multi-Host Targeting", "HIGH",
             "Failed logins on 3 hosts within 5 minutes: db01, mail01, web01"),
        ])

    def test_spellings_of_one_ipv6_address_are_one_source(self):
        spellings = [
            "2001:db8::5",
            "2001:DB8::5",
            "2001:db8:0:0:0:0:0:5",
            "2001:0db8:0000:0000:0000:0000:0000:0005",
            "2001:Db8:0::5",
        ]
        lines = [ssh_fail(10 * position, spelling, "admin") for position, spelling in enumerate(spellings)]
        self.assertEqual(helpers.flat_findings(helpers.detect(lines)), [
            ("2001:db8::5", "Brute Force", "HIGH",
             "5 failed logins against user 'admin' on host 'server' within 5 minutes"),
        ])

    def test_a_source_that_is_not_an_address_is_kept_as_the_log_wrote_it(self):
        # sshd can log a host name in place of an address. A name is not
        # rewritten, so two names that differ in letter case stay two sources.
        lines = [ssh_fail(second, "Scanner.Example", "admin") for second in (0, 10, 20)]
        lines += [ssh_fail(second, "scanner.example", "admin") for second in (30, 40)]
        self.assertEqual(helpers.detect(lines), {})
        lines += [ssh_fail(second, "Scanner.Example", "admin") for second in (50, 60)]
        result = helpers.detect(lines)
        self.assertEqual(types_for(result, "Scanner.Example"), ["Brute Force"])
        self.assertEqual(result["Scanner.Example"]["ip_context"], "unknown")


class LetterCaseTests(unittest.TestCase):
    """
    The names in SSH lines are compared exactly as the log wrote them.

    Linux user names are case-sensitive: Admin and admin are two accounts. The
    tool treats the host names of SSH lines the same way: Server and server are
    two hosts. The rules must not add up what belongs to two different names.

    Windows names are another matter: see WindowsLetterCaseTests below.
    """

    def test_failures_against_users_that_differ_in_letter_case_are_not_added_up(self):
        lines = [ssh_fail(second, EXTERNAL_IP, "Admin") for second in (0, 10, 20)]
        lines += [ssh_fail(second, EXTERNAL_IP, "admin") for second in (30, 40)]
        self.assertEqual(helpers.detect(lines), {})

    def test_users_that_differ_in_letter_case_are_separate_sprayed_usernames(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "Admin"), ssh_fail(10, EXTERNAL_IP, "admin"),
            ssh_fail(20, EXTERNAL_IP, "ADMIN"),
        ]
        # Capital letters sort before small ones.
        self.assertEqual(details_for(helpers.detect(lines), EXTERNAL_IP, "Password Spraying"), [
            "Tried 3 usernames on 1 host within 5 minutes: ADMIN, Admin, admin",
        ])

    def test_success_for_a_user_written_in_another_letter_case_does_not_fire(self):
        for failed_user, accepted_user in (("Admin", "admin"), ("admin", "Admin")):
            with self.subTest(failed_user=failed_user, accepted_user=accepted_user):
                lines = [ssh_fail(second, EXTERNAL_IP, failed_user) for second in (0, 10, 20)]
                lines.append(ssh_ok(30, EXTERNAL_IP, accepted_user))
                self.assertEqual(helpers.detect(lines), {})

    def test_hosts_that_differ_in_letter_case_are_separate_hosts(self):
        lines = [
            ssh_fail(0, EXTERNAL_IP, "admin", "Server"), ssh_fail(10, EXTERNAL_IP, "admin", "server"),
            ssh_fail(20, EXTERNAL_IP, "admin", "SERVER"),
        ]
        self.assertEqual(details_for(helpers.detect(lines), EXTERNAL_IP, "Multi-Host Targeting"), [
            "Failed logins on 3 hosts within 5 minutes: SERVER, Server, server",
        ])

    def test_failures_on_hosts_that_differ_in_letter_case_are_not_added_up(self):
        lines = [ssh_fail(second, EXTERNAL_IP, "admin", "Server") for second in (0, 10, 20)]
        lines += [ssh_fail(second, EXTERNAL_IP, "admin", "server") for second in (30, 40)]
        self.assertEqual(helpers.detect(lines), {})

    def test_success_on_a_host_written_in_another_letter_case_does_not_fire(self):
        lines = [ssh_fail(second, EXTERNAL_IP, "admin", "Server") for second in (0, 10, 20)]
        lines.append(ssh_ok(30, EXTERNAL_IP, "admin", "server"))
        self.assertEqual(helpers.detect(lines), {})


class WindowsLetterCaseTests(unittest.TestCase):
    """
    Windows names are compared without looking at capital and small letters.

    To Windows, Administrator and ADMINISTRATOR are one account, and DC01 and
    dc01 are one computer. The Windows readers store both kinds of name in
    small letters (parsing.normalize_windows_name), so the rules add up what
    belongs to one name. Otherwise a source could write the account name
    differently at every attempt and stay under every threshold.

    Each test is the Windows counterpart of a test in LetterCaseTests, with
    the opposite result.
    """

    maxDiff = None

    def test_failures_against_one_user_in_several_letter_cases_are_added_up(self):
        names = ("Administrator", "ADMINISTRATOR", "administrator", "aDMINISTRATOR", "Administrator")
        lines = [win_fail(10 * position, EXTERNAL_IP, name) for position, name in enumerate(names)]
        self.assertEqual(helpers.flat_findings(helpers.detect(lines)), [
            (EXTERNAL_IP, "Brute Force", "HIGH",
             "5 failed logins against user 'administrator' on host 'win01' within 5 minutes"),
        ])

    def test_one_user_in_several_letter_cases_is_one_sprayed_username(self):
        lines = [
            win_fail(0, EXTERNAL_IP, "Admin"), win_fail(10, EXTERNAL_IP, "admin"),
            win_fail(20, EXTERNAL_IP, "ADMIN"),
        ]
        # One account tried three times: not spraying, and too few failures for brute force.
        self.assertEqual(helpers.detect(lines), {})

        lines += [win_fail(30, EXTERNAL_IP, "Bob"), win_fail(40, EXTERNAL_IP, "CAROL")]
        self.assertEqual(details_for(helpers.detect(lines), EXTERNAL_IP, "Password Spraying"), [
            "Tried 3 usernames on 1 host within 5 minutes: admin, bob, carol",
        ])

    def test_success_for_a_user_written_in_another_letter_case_fires(self):
        for failed_user, accepted_user in (("Admin", "admin"), ("admin", "ADMIN")):
            with self.subTest(failed_user=failed_user, accepted_user=accepted_user):
                lines = [win_fail(second, EXTERNAL_IP, failed_user) for second in (0, 10, 20)]
                lines.append(win_ok(30, EXTERNAL_IP, accepted_user))
                self.assertEqual(details_for(helpers.detect(lines), EXTERNAL_IP, "Suspicious Login Success"), [
                    "Login as 'admin' on host 'win01' succeeded after 3 failed logins from this source "
                    "within 5 minutes (3 against this account; 1 username and 1 host tried)",
                ])

    def test_computers_that_differ_in_letter_case_are_one_host(self):
        # Three hosts would be Multi-Host Targeting. This is one host, so nothing is found.
        lines = [
            win_fail(0, EXTERNAL_IP, "admin", "DC01"), win_fail(10, EXTERNAL_IP, "admin", "dc01"),
            win_fail(20, EXTERNAL_IP, "admin", "Dc01"),
        ]
        self.assertEqual(helpers.detect(lines), {})

    def test_failures_on_one_computer_in_several_letter_cases_are_added_up(self):
        computers = ("DC01", "dc01", "Dc01", "dC01", "DC01")
        lines = [
            win_fail(10 * position, EXTERNAL_IP, "admin", computer)
            for position, computer in enumerate(computers)
        ]
        self.assertEqual(helpers.flat_findings(helpers.detect(lines)), [
            (EXTERNAL_IP, "Brute Force", "HIGH",
             "5 failed logins against user 'admin' on host 'dc01' within 5 minutes"),
        ])

    def test_success_on_a_computer_written_in_another_letter_case_fires(self):
        lines = [win_fail(second, EXTERNAL_IP, "admin", "DC01") for second in (0, 10, 20)]
        lines.append(win_ok(30, EXTERNAL_IP, "admin", "dc01"))
        self.assertEqual(types_for(helpers.detect(lines), EXTERNAL_IP), ["Suspicious Login Success"])


# === Near misses and the sweep ===
class NearMissTests(unittest.TestCase):
    """
    A near miss is what stayed just under a threshold: by default one short of
    it (near_miss_margin=1). It is listed under "near_misses" in the analysis.
    """

    maxDiff = None

    def near_miss_rows(self, lines: list, **thresholds) -> list:
        """Analyse the lines and shorten the near misses to (type, subject, details) rows."""
        analysis = helpers.analyze_lines(lines, **thresholds)
        return [(entry["type"], entry["subject"], entry["details"]) for entry in analysis["near_misses"]]

    def test_one_under_the_threshold_is_a_near_miss(self):
        # A fifth failure long after the others is not part of it.
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30, 5000)]
        analysis = helpers.analyze_lines(lines)
        self.assertEqual(analysis["ip_results"], {})
        self.assertEqual(analysis["near_misses"], [{
            "type": "Brute Force",
            "subject": EXTERNAL_IP,
            "subject_kind": "ip",
            "count": 4,
            "threshold": 5,
            "hosts": ["server"],
            "users": ["admin"],
            "details": "4 of 5 failed logins against user 'admin' on host 'server' within 5 minutes",
            "first_seen": "2026-07-10T08:00:00",
            "last_seen": "2026-07-10T08:00:30",
            "evidence": [1, 2, 3, 4],
            "evidence_total": 4,
        }])

    def test_what_reached_the_threshold_is_a_finding_and_not_a_near_miss(self):
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30, 40)]
        analysis = helpers.analyze_lines(lines)
        self.assertEqual(types_for(analysis["ip_results"], EXTERNAL_IP), ["Brute Force"])
        self.assertEqual(analysis["near_misses"], [])

    def test_the_margin_says_how_far_under_the_threshold_still_counts(self):
        three = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20)]
        # Two short of five: too far with the default margin of 1.
        self.assertEqual(self.near_miss_rows(three), [])
        self.assertEqual(self.near_miss_rows(three, near_miss_margin=2), [
            ("Brute Force", EXTERNAL_IP,
             "3 of 5 failed logins against user 'admin' on host 'server' within 5 minutes"),
        ])

    def test_a_margin_of_zero_switches_near_misses_off(self):
        four = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30)]
        self.assertEqual(len(self.near_miss_rows(four)), 1)
        self.assertEqual(self.near_miss_rows(four, near_miss_margin=0), [])

    def test_a_single_event_is_never_a_near_miss(self):
        # One failed login is what every mistyped password leaves behind.
        one = [ssh_fail(0, EXTERNAL_IP, "admin")]
        self.assertEqual(self.near_miss_rows(one, bf_threshold=2, spray_threshold=2, multi_host_threshold=2), [])
        self.assertEqual(self.near_miss_rows(one, near_miss_margin=10), [])
        # Two events can be one, when the margin reaches down to them.
        two = one + [ssh_fail(10, EXTERNAL_IP, "admin")]
        self.assertEqual(self.near_miss_rows(two, near_miss_margin=10), [
            ("Brute Force", EXTERNAL_IP,
             "2 of 5 failed logins against user 'admin' on host 'server' within 5 minutes"),
        ])

    def test_the_sentence_of_each_rule(self):
        two_usernames = [ssh_fail(0, EXTERNAL_IP, "alice"), ssh_fail(10, EXTERNAL_IP, "bob")]
        self.assertEqual(self.near_miss_rows(two_usernames), [
            ("Password Spraying", EXTERNAL_IP, "2 of 3 usernames tried within 5 minutes: alice, bob"),
        ])

        two_hosts = [ssh_fail(0, EXTERNAL_IP, "admin", "web01"), ssh_fail(10, EXTERNAL_IP, "admin", "db01")]
        self.assertEqual(self.near_miss_rows(two_hosts), [
            ("Multi-Host Targeting", EXTERNAL_IP,
             "2 of 3 hosts with failed logins within 5 minutes: db01, web01"),
        ])

        two_failures_then_success = [
            ssh_fail(0, EXTERNAL_IP, "admin"), ssh_fail(10, EXTERNAL_IP, "admin"),
            ssh_ok(20, EXTERNAL_IP, "admin"),
        ]
        self.assertEqual(self.near_miss_rows(two_failures_then_success), [
            ("Suspicious Login Success", EXTERNAL_IP,
             "2 of 3 failed logins, then a login as 'admin' on host 'server'"),
        ])

        nineteen_slow_failures = [ssh_fail(600 * position, EXTERNAL_IP, "admin") for position in range(19)]
        self.assertEqual(self.near_miss_rows(nineteen_slow_failures), [
            ("Slow Brute Force", EXTERNAL_IP,
             "19 of 20 failed logins against user 'admin' on host 'server' within 24 hours"),
        ])

    def test_an_account_can_be_a_near_miss_too(self):
        lines = [ssh_fail(10 * position, source, "admin") for position, source in enumerate(rotating_sources(4))]
        analysis = helpers.analyze_lines(lines)
        self.assertEqual(analysis["account_results"], {})
        self.assertEqual(len(analysis["near_misses"]), 1)
        entry = analysis["near_misses"][0]
        self.assertEqual(
            (entry["type"], entry["subject"], entry["subject_kind"], entry["count"], entry["threshold"]),
            ("Distributed Brute Force", "admin@server", "account", 4, 5),
        )
        self.assertEqual(
            entry["details"],
            "4 of 5 source IPs against account 'admin' on host 'server' within 5 minutes",
        )

    def test_the_evidence_of_a_success_after_too_few_failures_ends_with_the_success(self):
        lines = [
            ssh_ok(20, EXTERNAL_IP, "admin"),
            ssh_fail(0, EXTERNAL_IP, "admin"), ssh_fail(10, EXTERNAL_IP, "admin"),
        ]
        entry = helpers.analyze_lines(lines)["near_misses"][0]
        self.assertEqual((entry["count"], entry["threshold"]), (2, 3))
        self.assertEqual((entry["evidence"], entry["last_seen"]), ([1, 2, 3], "2026-07-10T08:00:20"))

    def test_slow_brute_force_is_no_near_miss_for_an_account_that_brute_force_reports(self):
        # Nineteen failures ten seconds apart: Brute Force fires, and that says it all.
        lines = [ssh_fail(10 * position, EXTERNAL_IP, "admin") for position in range(19)]
        analysis = helpers.analyze_lines(lines)
        self.assertEqual(types_for(analysis["ip_results"], EXTERNAL_IP), ["Brute Force"])
        self.assertEqual(analysis["near_misses"], [])

    def test_the_closest_come_first_then_rule_order_then_the_subject(self):
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30)]          # 4 of 5
        lines += [ssh_fail(40, OTHER_EXTERNAL_IP, "alice"), ssh_fail(50, OTHER_EXTERNAL_IP, "bob")]   # 2 of 3 names
        lines += [ssh_fail(second, INTERNAL_IP, "root") for second in (60, 70, 80)]                # 3 of 5
        lines += [ssh_fail(second, "192.0.2.7", "guest") for second in (90, 100, 110, 120)]      # 4 of 5
        rows = self.near_miss_rows(lines, near_miss_margin=2)
        self.assertEqual([(row[0], row[1]) for row in rows], [
            # One short of the threshold. Brute Force stands before Password
            # Spraying in the rule order, and 192.0.2.7 sorts before 203.0.113.5.
            ("Brute Force", "192.0.2.7"),
            ("Brute Force", EXTERNAL_IP),
            ("Password Spraying", OTHER_EXTERNAL_IP),
            # Two short of it.
            ("Brute Force", INTERNAL_IP),
        ])

    # Changed on purpose: equally close near misses of one rule used to be
    # ordered by the text of the address, which put 10.0.0.5 before 9.9.9.9.
    def test_equally_close_sources_are_ordered_by_address_as_a_number(self):
        sources = ["203.0.113.5", "10.0.0.5", "scanner.example", "2001:db8::5", "9.9.9.9", "100.64.0.1"]
        lines = []
        for source in sources:
            lines += [ssh_fail(second, source, "admin") for second in (0, 10, 20, 30)]
        rows = self.near_miss_rows(lines)
        self.assertEqual({row[0] for row in rows}, {"Brute Force"})
        self.assertEqual([row[1] for row in rows], [
            # IPv4 by number, then IPv6, then what is not an address.
            "9.9.9.9", "10.0.0.5", "100.64.0.1", "203.0.113.5", "2001:db8::5", "scanner.example",
        ])

    def test_equally_close_accounts_are_ordered_by_name(self):
        lines = []
        for user in ("zoe", "adam"):
            lines += [
                ssh_fail(10 * position, source, user) for position, source in enumerate(rotating_sources(4))
            ]
        rows = self.near_miss_rows(lines)
        self.assertEqual(
            [(row[0], row[1]) for row in rows if row[0] == "Distributed Brute Force"],
            [("Distributed Brute Force", "adam@server"), ("Distributed Brute Force", "zoe@server")],
        )


class SweepTests(unittest.TestCase):
    """
    The sweep says, per rule, how many sources (or accounts) would be flagged
    at other thresholds, with the time window left as it is.
    """

    maxDiff = None

    def flagged_by_threshold(self, analysis: dict, rule: str) -> list:
        """Return the steps of one rule as (threshold, flagged) pairs."""
        return [(step["threshold"], step["flagged"]) for step in analysis["sweep"][rule]["steps"]]

    def brute_force_log(self) -> list:
        """Three sources whose busiest accounts have 5, 4 and 1 failed logins."""
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30, 40)]
        lines += [ssh_fail(second, EXTERNAL_IP, "root") for second in (50, 60)]
        lines += [ssh_fail(second, OTHER_EXTERNAL_IP, "admin") for second in (0, 10, 20, 30)]
        lines += [ssh_fail(0, INTERNAL_IP, "admin")]
        return lines

    def test_the_rules_it_covers_with_their_flag_and_current_threshold(self):
        analysis = helpers.analyze_lines(self.brute_force_log())
        self.assertEqual(
            [(rule, data["flag"], data["current"]) for rule, data in analysis["sweep"].items()],
            [
                ("Brute Force", "--bf-threshold", 5),
                ("Password Spraying", "--spray-threshold", 3),
                ("Multi-Host Targeting", "--multi-host-threshold", 3),
                ("Suspicious Login Success", "--success-after-fail-threshold", 3),
                ("Distributed Brute Force", "--distributed-threshold", 5),
                ("Web Login Brute Force", "--web-login-threshold", 5),
                ("Web Scanning", "--web-scan-threshold", 15),
                ("Possible Web Login Success", "--success-after-fail-threshold", 3),
            ],
        )
        for data in analysis["sweep"].values():
            self.assertEqual(list(data), ["flag", "current", "steps"])

    def test_each_source_counts_once_with_its_largest_count(self):
        # EXTERNAL_IP has two accounts (5 and 2 failures) and is one source with 5.
        analysis = helpers.analyze_lines(self.brute_force_log())
        self.assertEqual(self.flagged_by_threshold(analysis, "Brute Force"), [
            (1, 3), (2, 2), (3, 2), (4, 2), (5, 1), (6, 0),
        ])

    def test_the_step_at_the_current_threshold_is_what_the_rule_flags_now(self):
        analysis = helpers.analyze_lines(self.brute_force_log())
        flagged_now = [ip for ip in analysis["ip_results"] if "Brute Force" in types_for(analysis["ip_results"], ip)]
        self.assertEqual(flagged_now, [EXTERNAL_IP])
        self.assertIn((5, 1), self.flagged_by_threshold(analysis, "Brute Force"))

        lower = helpers.analyze_lines(self.brute_force_log(), bf_threshold=4)
        self.assertEqual(lower["sweep"]["Brute Force"]["current"], 4)
        # The counts do not depend on the threshold in use, so the steps are the same.
        self.assertEqual(
            self.flagged_by_threshold(lower, "Brute Force"), self.flagged_by_threshold(analysis, "Brute Force"))

    def test_the_steps_end_one_past_the_largest_count_or_one_past_the_current_threshold(self):
        # The largest count is 5 and the threshold is 5: the last step is 6.
        analysis = helpers.analyze_lines(self.brute_force_log())
        self.assertEqual(self.flagged_by_threshold(analysis, "Brute Force")[-1], (6, 0))
        # Nothing comes near a threshold of 9: the steps still reach one past it.
        analysis = helpers.analyze_lines(self.brute_force_log(), bf_threshold=9)
        self.assertEqual(self.flagged_by_threshold(analysis, "Brute Force")[-2:], [(9, 0), (10, 0)])
        # Seven failures: the steps reach 8.
        seven = [ssh_fail(second, EXTERNAL_IP, "admin") for second in range(7)]
        self.assertEqual(self.flagged_by_threshold(helpers.analyze_lines(seven), "Brute Force")[-2:], [(7, 1), (8, 0)])

    def test_usernames_hosts_and_failures_before_a_success_are_swept_the_same_way(self):
        lines = [
            # Four usernames on three hosts.
            ssh_fail(0, EXTERNAL_IP, "alice", "web01"), ssh_fail(10, EXTERNAL_IP, "bob", "db01"),
            ssh_fail(20, EXTERNAL_IP, "carol", "mail01"), ssh_fail(30, EXTERNAL_IP, "dave", "mail01"),
            # Two failures against one account, then a success.
            ssh_fail(40, INTERNAL_IP, "admin"), ssh_fail(50, INTERNAL_IP, "admin"),
            ssh_ok(60, INTERNAL_IP, "admin"),
        ]
        analysis = helpers.analyze_lines(lines)
        self.assertEqual(self.flagged_by_threshold(analysis, "Password Spraying"), [
            (1, 2), (2, 1), (3, 1), (4, 1), (5, 0),
        ])
        self.assertEqual(self.flagged_by_threshold(analysis, "Multi-Host Targeting"), [
            (1, 2), (2, 1), (3, 1), (4, 0),
        ])
        self.assertEqual(self.flagged_by_threshold(analysis, "Suspicious Login Success"), [
            (1, 1), (2, 1), (3, 0), (4, 0),
        ])

    def test_distributed_brute_force_counts_accounts_and_starts_at_two(self):
        sources = rotating_sources(6)
        lines = [ssh_fail(10 * position, source, "admin") for position, source in enumerate(sources)]
        lines += [ssh_fail(100 + 10 * position, source, "root") for position, source in enumerate(sources[:3])]
        analysis = helpers.analyze_lines(lines)
        self.assertEqual(self.flagged_by_threshold(analysis, "Distributed Brute Force"), [
            (2, 2), (3, 2), (4, 1), (5, 1), (6, 1), (7, 0),
        ])

    def test_a_rule_that_saw_nothing_still_has_its_steps(self):
        analysis = helpers.analyze_lines([ssh_ok(0, EXTERNAL_IP, "admin")])
        self.assertEqual(self.flagged_by_threshold(analysis, "Brute Force"), [
            (1, 0), (2, 0), (3, 0), (4, 0), (5, 0), (6, 0),
        ])

    def test_there_are_at_most_fifty_steps_and_they_stay_around_the_current_threshold(self):
        # Sixty failures in one minute: thresholds 1 to 61 would be 61 steps.
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in range(60)]
        steps = self.flagged_by_threshold(helpers.analyze_lines(lines), "Brute Force")
        self.assertEqual(len(steps), 50)
        self.assertEqual((steps[0], steps[-1]), ((1, 1), (50, 1)))

        # With a threshold of 40 the steps start 25 below it and run to the end.
        steps = self.flagged_by_threshold(helpers.analyze_lines(lines, bf_threshold=40), "Brute Force")
        self.assertEqual((steps[0], steps[-1]), ((15, 1), (61, 0)))
        self.assertIn((40, 1), steps)

    def test_sweep_thresholds(self):
        self.assertEqual(detection.sweep_thresholds(1, 5, 3), [1, 2, 3, 4, 5, 6])
        self.assertEqual(detection.sweep_thresholds(1, 5, 8), [1, 2, 3, 4, 5, 6, 7, 8, 9])
        self.assertEqual(detection.sweep_thresholds(2, 5, 0), [2, 3, 4, 5, 6])
        self.assertEqual(detection.sweep_thresholds(1, 5, 49), list(range(1, 51)))
        self.assertEqual(detection.sweep_thresholds(1, 5, 500), list(range(1, 51)))
        self.assertEqual(detection.sweep_thresholds(1, 100, 500), list(range(75, 125)))
        self.assertEqual(detection.sweep_thresholds(1, 100, 3), list(range(75, 102)))


# === Speed ===
def numbered_address(number: int) -> str:
    """Return a different internal address for every number from 0 to 65535: 10.0.0.0, 10.0.0.1, ..."""
    return f"10.0.{number // 256}.{number % 256}"


class SpeedTests(unittest.TestCase):
    """
    The work must grow with the size of the log, not with its square.

    Each test analyses a log of 20,000 lines of a shape that would be slow
    with a loop inside a loop, and allows it five seconds. That is many times
    what it takes, so the tests only fail when something has gone badly wrong.
    """

    def seconds_to_analyse(self, events: list) -> tuple:
        """Run the rules on the events. Returns (the analysis, how many seconds it took)."""
        started = time.perf_counter()
        analysis = detection.analyze_events(events)
        return analysis, time.perf_counter() - started

    def test_one_failure_from_each_of_20000_addresses_is_analysed_in_under_5_seconds(self):
        # The original program went through the whole log again for every
        # source. It needed about 4 seconds for 10,000 addresses, and four
        # times as long whenever the number doubled.
        lines = [ssh_fail(number % 250, numbered_address(number), "admin") for number in range(20000)]
        analysis, seconds = self.seconds_to_analyse(helpers.parse(lines))
        self.assertLess(seconds, 5)

        # No source did enough alone. Seen from the account, all 20,000 add up.
        self.assertEqual(analysis["ip_results"], {})
        finding = analysis["account_results"]["admin@server"]["findings"][0]
        self.assertEqual((finding["type"], finding["source_count"]), ("Distributed Brute Force", 20000))
        self.assertEqual((len(finding["sources"]), finding["evidence_total"]), (50, 20000))

    def test_one_source_that_tries_20000_usernames_is_analysed_in_under_5_seconds(self):
        lines = [ssh_fail(number % 250, EXTERNAL_IP, f"user{number}") for number in range(20000)]
        analysis, seconds = self.seconds_to_analyse(helpers.parse(lines))
        self.assertLess(seconds, 5)

        finding = only_finding(analysis["ip_results"], EXTERNAL_IP, "Password Spraying")
        self.assertEqual((finding["count"], len(finding["users"]), finding["evidence_total"]), (20000, 50, 20000))

    def test_a_spray_followed_by_10000_successful_logins_is_analysed_in_under_5_seconds(self):
        # One source makes 10,000 guesses at 50 usernames, and then 10,000
        # different accounts log in from it. Every one of those logins is a
        # finding, and the window before each holds all 10,000 guesses. When
        # the whole window was copied for every login, this took about 20
        # seconds, and four times as long for a log twice the size.
        lines = [ssh_fail(number % 250, EXTERNAL_IP, f"user{number % 50}") for number in range(10000)]
        lines += [ssh_ok(250 + number % 40, EXTERNAL_IP, f"staff{number}") for number in range(10000)]
        analysis, seconds = self.seconds_to_analyse(helpers.parse(lines))
        self.assertLess(seconds, 5)

        successes = findings_of(analysis["ip_results"], EXTERNAL_IP, "Suspicious Login Success")
        self.assertEqual(len(successes), 10000)
        self.assertEqual(successes[0]["failures_before"], 10000)
        self.assertEqual((len(successes[0]["evidence"]), successes[0]["evidence_total"]), (50, 10001))


# === The result as a whole ===
class ResultShapeTests(unittest.TestCase):
    maxDiff = None

    def test_every_finding_has_the_same_keys_followed_by_the_extras_of_its_rule(self):
        # One internal source that triggers every per-source rule, and five
        # other sources that guess at one account.
        lines = [ssh_fail(second, INTERNAL_IP, "admin") for second in (0, 10, 20, 30, 40)]
        lines.append(ssh_fail(50, INTERNAL_IP, "bob", "web01"))
        lines.append(ssh_fail(60, INTERNAL_IP, "carol", "db01"))
        lines.append(ssh_ok(70, INTERNAL_IP, "admin"))
        lines += [ssh_fail(1000 + 600 * position, INTERNAL_IP, "root") for position in range(20)]
        lines += [ssh_fail(position, source, "dave", "mail01") for position, source in enumerate(rotating_sources(5))]
        # Long after everything else, so that its odd user name is not one more sprayed name.
        lines.append(forged_login(90000, INTERNAL_IP, "192.0.2.77"))
        analysis = helpers.analyze_lines(lines, [INTERNAL_IP])
        self.assertEqual(list(analysis["ip_results"]), [INTERNAL_IP])
        self.assertEqual(list(analysis["account_results"]), ["dave@mail01"])

        extras_by_type = {
            "Suspicious Login Success": ["failures_before", "usernames_tried", "hosts_tried"],
            "Password Spraying": ["invalid_users"],
            "Log Injection Attempt": ["forged_sources"],
            "Distributed Brute Force": ["sources", "source_count"],
        }
        findings = analysis["ip_results"][INTERNAL_IP]["findings"]
        findings += analysis["account_results"]["dave@mail01"]["findings"]
        types = []
        for finding in findings:
            types.append(finding["type"])
            with self.subTest(finding_type=finding["type"]):
                self.assertEqual(list(finding), FINDING_KEYS + extras_by_type.get(finding["type"], []))
        # Every login rule the engine has was seen, and every rule has its ATT&CK entry.
        login_rules = [rule for rule in detection.RULE_ORDER if rule not in helpers.webrules.WEB_RULES]
        self.assertEqual(sorted(types), sorted(login_rules))
        self.assertEqual(sorted(detection.MITRE_ATTACK), sorted(detection.RULE_ORDER))

    def test_findings_of_one_source_come_most_severe_first_then_in_rule_order(self):
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30, 40)]
        lines.append(ssh_fail(50, EXTERNAL_IP, "bob", "web01"))
        lines.append(ssh_fail(60, EXTERNAL_IP, "carol", "db01"))
        result = helpers.detect(lines, [EXTERNAL_IP])
        self.assertEqual([(row[1], row[2]) for row in helpers.flat_findings(result)], [
            ("IOC Match", "HIGH"),
            ("Brute Force", "HIGH"),
            ("Password Spraying", "MEDIUM"),
            ("Multi-Host Targeting", "MEDIUM"),
        ])
        self.assertEqual(result[EXTERNAL_IP]["max_severity"], "HIGH")

        # Log Injection Attempt is HIGH and the last per-source rule: it
        # comes after Brute Force and before the MEDIUM findings.
        with_a_forged_name = lines + [forged_login(90000, EXTERNAL_IP, "192.0.2.77")]
        result = helpers.detect(with_a_forged_name, [EXTERNAL_IP])
        self.assertEqual([(row[1], row[2]) for row in helpers.flat_findings(result)], [
            ("IOC Match", "HIGH"),
            ("Brute Force", "HIGH"),
            ("Log Injection Attempt", "HIGH"),
            ("Password Spraying", "MEDIUM"),
            ("Multi-Host Targeting", "MEDIUM"),
        ])

        # A successful login at the end puts two CRITICAL findings in front.
        lines.append(ssh_ok(70, EXTERNAL_IP, "admin"))
        result = helpers.detect(lines, [EXTERNAL_IP])
        self.assertEqual([(row[1], row[2]) for row in helpers.flat_findings(result)], [
            ("IOC Match", "CRITICAL"),
            ("Suspicious Login Success", "CRITICAL"),
            ("Brute Force", "HIGH"),
            ("Password Spraying", "MEDIUM"),
            ("Multi-Host Targeting", "MEDIUM"),
        ])
        self.assertEqual(result[EXTERNAL_IP]["max_severity"], "CRITICAL")

    def test_severity_comes_before_rule_order(self):
        # From an internal source spraying is HIGH. Slow Brute Force stands
        # earlier in the rule order but is only MEDIUM, so it comes second.
        lines = [ssh_fail(600 * position, INTERNAL_IP, "root") for position in range(20)]
        lines += [ssh_fail(5, INTERNAL_IP, "alice"), ssh_fail(15, INTERNAL_IP, "bob")]
        result = helpers.detect(lines)
        self.assertEqual([(row[1], row[2]) for row in helpers.flat_findings(result)], [
            ("Password Spraying", "HIGH"),
            ("Slow Brute Force", "MEDIUM"),
        ])
        self.assertEqual(result[INTERNAL_IP]["max_severity"], "HIGH")

    def test_sources_come_in_the_order_they_first_appear_in_the_log_with_their_label(self):
        # EXTERNAL_IP is seen first, but most of its failures come last.
        lines = [ssh_fail(0, EXTERNAL_IP, "admin")]
        lines += [ssh_fail(second, INTERNAL_IP, "admin") for second in (10, 20, 30, 40, 50)]
        lines += [ssh_fail(second, OTHER_EXTERNAL_IP, "admin") for second in (60, 70, 80, 90, 100)]
        lines += [ssh_fail(second, EXTERNAL_IP, "admin") for second in (110, 120, 130, 140)]
        result = helpers.detect(lines)
        self.assertEqual(list(result), [EXTERNAL_IP, INTERNAL_IP, OTHER_EXTERNAL_IP])
        self.assertEqual(
            [result[ip]["ip_context"] for ip in result], ["external", "internal", "external"])
        for ip in result:
            self.assertEqual(list(result[ip]), ["ip_context", "max_severity", "findings"])

    def test_a_finding_is_reported_only_for_the_source_that_caused_it(self):
        # A noisy source, a quiet one that touches the same account, and one that only logs in.
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30, 40)]
        lines.append(ssh_fail(50, OTHER_EXTERNAL_IP, "admin"))
        lines.append(ssh_ok(60, OTHER_EXTERNAL_IP, "admin"))
        lines.append(ssh_ok(70, INTERNAL_IP, "analyst"))
        self.assertEqual(list(helpers.detect(lines)), [EXTERNAL_IP])

    def test_no_events_give_an_empty_result(self):
        self.assertEqual(helpers.detect([]), {})

    def test_events_without_a_readable_time_are_left_out_of_the_window_rules(self):
        # Enough for every window rule, but no event has a time. IOC Match still sees them.
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30, 40)]
        lines.append(ssh_fail(50, EXTERNAL_IP, "bob", "web01"))
        lines.append(ssh_fail(60, EXTERNAL_IP, "carol", "db01"))
        lines.append(ssh_ok(70, EXTERNAL_IP, "admin"))
        events = helpers.parse(lines)
        for event in events:
            event["parsed_time"] = None
        self.assertEqual(helpers.detect_events(events), {})

        result = helpers.detect_events(events, [EXTERNAL_IP])
        finding = only_finding(result, EXTERNAL_IP, "IOC Match")
        self.assertEqual(types_for(result, EXTERNAL_IP), ["IOC Match"])
        self.assertEqual((finding["count"], finding["first_seen"], finding["last_seen"]), (8, None, None))
        self.assertEqual(finding["evidence"], [1, 2, 3, 4, 5, 6, 7, 8])

    def test_one_event_without_a_readable_time_is_simply_not_counted(self):
        events = helpers.parse([ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30, 40, 50)])
        events[2]["parsed_time"] = None
        finding = only_finding(helpers.detect_events(events), EXTERNAL_IP, "Brute Force")
        self.assertEqual((finding["count"], finding["evidence"]), (5, [1, 2, 4, 5, 6]))
        events[4]["parsed_time"] = None
        self.assertEqual(helpers.detect_events(events), {})

        events = helpers.parse([
            ssh_fail(0, EXTERNAL_IP, "admin"), ssh_fail(10, EXTERNAL_IP, "admin"),
            ssh_fail(20, EXTERNAL_IP, "admin"), ssh_ok(30, EXTERNAL_IP, "admin"),
        ])
        events[3]["parsed_time"] = None
        self.assertEqual(helpers.detect_events(events), {})

    def test_the_lists_of_a_finding_are_cut_at_fifty_and_the_counts_are_not(self):
        # Sixty failures against one account in one minute.
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in range(60)]
        finding = only_finding(helpers.detect(lines), EXTERNAL_IP, "Brute Force")
        self.assertEqual(finding["count"], 60)
        self.assertEqual(finding["evidence"], list(range(1, 51)))
        self.assertEqual(finding["evidence_total"], 60)

        # Sixty usernames on sixty hosts in one minute.
        lines = [ssh_fail(second, EXTERNAL_IP, f"user{second:02d}", f"host{second:02d}") for second in range(60)]
        result = helpers.detect(lines)
        for finding_type in ("Password Spraying", "Multi-Host Targeting"):
            with self.subTest(finding_type=finding_type):
                finding = only_finding(result, EXTERNAL_IP, finding_type)
                self.assertEqual(finding["count"], 60)
                self.assertEqual(finding["users"], [f"user{number:02d}" for number in range(50)])
                self.assertEqual(finding["hosts"], [f"host{number:02d}" for number in range(50)])
                self.assertEqual((len(finding["evidence"]), finding["evidence_total"]), (50, 60))

    def test_events_built_by_hand_need_no_line_number_and_no_source_label(self):
        events = helpers.parse([
            ssh_fail(0, INTERNAL_IP, "alice"), ssh_fail(10, INTERNAL_IP, "bob"),
            ssh_fail(20, INTERNAL_IP, "carol"),
        ])
        for event in events:
            del event["ip_context"]
            del event["line_no"]
        result = helpers.detect_events(events)
        finding = only_finding(result, INTERNAL_IP, "Password Spraying")
        # The label is worked out from the address.
        self.assertEqual((result[INTERNAL_IP]["ip_context"], finding["severity"]), ("internal", "HIGH"))
        self.assertEqual((finding["evidence"], finding["evidence_total"]), ([], 0))

    def test_the_source_label_of_an_event_is_used_as_it_is(self):
        # The parsers never write a label that disagrees with the address. Events
        # built by hand can, and then the event's own label counts.
        events = helpers.parse([
            ssh_fail(0, EXTERNAL_IP, "alice"), ssh_fail(10, EXTERNAL_IP, "bob"),
            ssh_fail(20, EXTERNAL_IP, "carol"),
        ])
        for event in events:
            self.assertEqual(event["ip_context"], "external")
            event["ip_context"] = "internal"
        result = helpers.detect_events(events)
        self.assertEqual(result[EXTERNAL_IP]["ip_context"], "internal")
        self.assertEqual(only_finding(result, EXTERNAL_IP, "Password Spraying")["severity"], "HIGH")


def hand_built_web_event(seconds: int, ip: str, line_no: int) -> dict:
    """
    Build one web request as an event by hand, with the keys a web event has and no others.

    It has no "status", "username" or "auth_method": the engine must not
    expect them on an event that is not a login. It is an ordinary page
    view, which no web rule counts either.
    """
    return {
        "kind": "web",
        "timestamp": "10/Jul/2026:08:00:00 +0000",
        "parsed_time": helpers.at(seconds),
        "ip": ip,
        "ip_context": parsing.classify_ip_context(ip),
        "line_no": line_no,
        "host": "web",
        "service": "http",
        "log_type": "web",
        "method": "GET",
        "path": "/index.html",
        "query": "",
        "status_code": 200,
        "size": 4512,
        "referer": "-",
        "user_agent": "Mozilla/5.0",
        "remote_user": None,
    }


class EventKindTests(unittest.TestCase):
    """
    Events of another kind than "login" (web requests) go past the login rules.

    The engine keeps the kinds apart where the events come in (group_events),
    so no login rule ever meets an event without the keys of a login.
    """

    maxDiff = None

    def test_the_readers_make_login_events(self):
        events = helpers.parse([ssh_fail(0, EXTERNAL_IP, "admin"), win_fail(10, EXTERNAL_IP, "admin")])
        self.assertEqual([event["kind"] for event in events], ["login", "login"])

    def test_events_of_kind_keeps_the_order_and_takes_an_event_without_a_kind_for_a_login(self):
        login = helpers.parse([ssh_fail(0, EXTERNAL_IP, "admin")])[0]
        del login["kind"]
        web = hand_built_web_event(5, EXTERNAL_IP, 2)
        other_login = helpers.parse([ssh_ok(10, EXTERNAL_IP, "admin")])[0]
        events = [login, web, other_login]
        self.assertEqual(detection.events_of_kind(events, "login"), [login, other_login])
        self.assertEqual(detection.events_of_kind(events, "web"), [web])

    def test_has_address_wants_a_text_that_is_not_empty(self):
        for ip, expected in ((EXTERNAL_IP, True), (NOT_AN_IP, True), ("", False), (None, False)):
            with self.subTest(ip=ip):
                self.assertEqual(detection.has_address({"ip": ip}), expected)
        self.assertFalse(detection.has_address({}))

    def test_web_events_between_login_events_change_nothing(self):
        # Every login rule fires or nearly fires here. The web requests come
        # from an attacking source and from a source that sends nothing else.
        lines = [ssh_fail(second, EXTERNAL_IP, "admin") for second in (0, 10, 20, 30, 40)]
        lines.append(ssh_fail(50, EXTERNAL_IP, "bob", "web01"))
        lines.append(ssh_fail(60, EXTERNAL_IP, "carol", "db01"))
        lines.append(ssh_ok(70, EXTERNAL_IP, "admin"))
        lines += [ssh_fail(position, source, "dave", "mail01") for position, source in enumerate(rotating_sources(5))]
        lines += [ssh_fail(second, OTHER_EXTERNAL_IP, "eve") for second in (100, 110, 120, 130)]
        login_events = helpers.parse(lines)

        mixed = list(login_events)
        mixed.insert(3, hand_built_web_event(25, EXTERNAL_IP, 100))
        mixed.insert(8, hand_built_web_event(45, "192.0.2.200", 101))
        mixed.append(hand_built_web_event(200, OTHER_EXTERNAL_IP, 102))

        for thresholds in (detection.Thresholds(), detection.Thresholds(bf_threshold=1, spray_threshold=1)):
            with self.subTest(thresholds=thresholds):
                with_web = detection.analyze_events(mixed, None, thresholds)
                without_web = detection.analyze_events(login_events, None, thresholds)
                # Only the count of web requests tells the two apart.
                self.assertEqual((with_web["input"]["web_requests"], without_web["input"]["web_requests"]), (3, 0))
                with_web["input"]["web_requests"] = 0
                self.assertEqual(with_web, without_web)

    def test_a_source_seen_only_in_web_requests_has_its_place_among_the_sources(self):
        events = [hand_built_web_event(0, "192.0.2.200", 1)] + helpers.parse([ssh_fail(10, EXTERNAL_IP, "admin")])
        groups = detection.group_events(events)
        self.assertEqual(list(groups.events_by_ip), ["192.0.2.200", EXTERNAL_IP])
        self.assertEqual(groups.context_by_ip["192.0.2.200"], "external")
        # The three login groups hold login events only.
        self.assertEqual(list(groups.logins_by_ip), [EXTERNAL_IP])
        self.assertEqual(list(groups.logins_by_account), [("server", "admin")])
        self.assertEqual(list(groups.guesses_by_source_account), [(EXTERNAL_IP, "server", "admin")])

    def test_the_input_part_counts_login_events_only(self):
        events = helpers.parse([ssh_fail(0, EXTERNAL_IP, "admin")]) + [hand_built_web_event(5, EXTERNAL_IP, 2)]
        self.assertEqual(detection.analyze_events(events)["input"]["events"], 1)

    def test_a_web_request_adds_no_user_name_to_a_finding(self):
        events = helpers.parse([ssh_fail(0, EXTERNAL_IP, "admin")]) + [hand_built_web_event(5, EXTERNAL_IP, 2)]
        finding = only_finding(helpers.detect_events(events, [EXTERNAL_IP]), EXTERNAL_IP, "IOC Match")
        self.assertEqual((finding["users"], finding["hosts"]), (["admin"], ["server", "web"]))
        self.assertEqual(finding["severity"], "HIGH")


if __name__ == "__main__":
    unittest.main()
