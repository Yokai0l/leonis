"""
The evasion self-test: small synthetic attacks, each built to slip past one rule.

Run it from the leonis/ folder:
    python3 src/main.py --self-test
    python3 src/main.py --self-test --json
    python3 src/main.py --self-test --bf-threshold 8

Every scenario is one small function. It writes the log lines of one attack
and says who the attacker is, which rule the attack tries to get past, and
how, in one sentence. The runner feeds the lines to the real engine (the
same parse_logs and analyze_events the command line uses) with the
thresholds in use, and looks for the attacker in the result:
    CAUGHT  a finding names the attacker
    ALMOST  only the "almost flagged" list names the attacker
    MISSED  nothing names the attacker
A MISSED or ALMOST verdict is a result, not an error: it shows plainly what
the rules, with these thresholds, let through.

The scenarios are sized from the thresholds in use ("one under the
brute-force threshold" is bf_threshold - 1 failures), so the self-test still
means something when a threshold is changed on the command line.

The web scenarios write lines of a web server access log (see weblog.py);
the engine reads them in the same run as any other line.

All addresses are from the ranges set aside for documentation
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) or private
ones (10.0.0.0/8). All names are invented.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timedelta

import detection
import parsing
import weblog

# === The clock of the synthetic logs ===
# Every line is placed a number of seconds after this moment. The lines are
# written in the modern format (RFC 3339 time with "Z" for UTC), which
# carries its own year, so the result never depends on today's date.
START_TIME = datetime(2026, 7, 10, 8, 0, 0)
# parse_logs wants a year for the old syslog times. No scenario writes one,
# but a fixed year keeps the self-test independent of the calendar anyway.
SELF_TEST_YEAR = START_TIME.year
# How far apart, in seconds, the lines of a quick burst are.
BURST_GAP_SECONDS = 10

# The three verdicts, in the order the summary line counts them.
CAUGHT = "CAUGHT"
ALMOST = "ALMOST"
MISSED = "MISSED"
VERDICTS = [CAUGHT, ALMOST, MISSED]


# === Writing the lines of a synthetic log ===
def log_time(seconds: int) -> str:
    """Return the RFC 3339 time `seconds` after START_TIME, in UTC: "2026-07-10T08:00:10Z"."""
    moment = START_TIME + timedelta(seconds=seconds)
    return moment.isoformat() + "Z"


def sshd_line(seconds: int, host: str, pid: int, message: str) -> str:
    """Write one line as a modern sshd (OpenSSH 9.8 and later) writes it: time, host, sshd-session[pid], message."""
    return f"{log_time(seconds)} {host} sshd-session[{pid}]: {message}"


def failed_password(seconds: int, ip: str, user: str, host: str, pid: int) -> str:
    """Write one "Failed password" line. The client port is made up from the pid, as each connection has its own."""
    return sshd_line(seconds, host, pid, f"Failed password for {user} from {ip} port {30000 + pid} ssh2")


def accepted_password(seconds: int, ip: str, user: str, host: str, pid: int) -> str:
    """Write one "Accepted password" line: a successful login."""
    return sshd_line(seconds, host, pid, f"Accepted password for {user} from {ip} port {30000 + pid} ssh2")


def invalid_user(seconds: int, ip: str, user: str, host: str, pid: int) -> str:
    """Write the "Invalid user" line sshd writes for a name it has no account for."""
    return sshd_line(seconds, host, pid, f"Invalid user {user} from {ip} port {30000 + pid}")


def windows_failed_logon(seconds: int, ip: str, user: str, host: str) -> str:
    """Write one Windows failed logon (event 4625, wrong password) as a JSON line."""
    record = {
        "EventID": 4625,
        "TimeCreated": log_time(seconds),
        "Computer": host,
        "IpAddress": ip,
        "TargetUserName": user,
        "Status": "0xC000006D",
        "SubStatus": "0xC000006A",
    }
    return json.dumps(record)


# The user agent of an ordinary browser, for web requests that do not say what sent them.
BROWSER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"


def access_log_time(seconds: int) -> str:
    """Return the time of an access log `seconds` after START_TIME, in UTC: "10/Jul/2026:08:00:10 +0000"."""
    moment = START_TIME + timedelta(seconds=seconds)
    # The month names of weblog's own table, in their order: Jan, Feb, ...
    month_name = list(weblog.MONTH_NUMBERS)[moment.month - 1]
    clock = f"{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}"
    return f"{moment.day:02d}/{month_name}/{moment.year:04d}:{clock} +0000"


def access_log_line(seconds: int, ip: str, method: str, path: str, status: int, size: int) -> str:
    """Write one request as nginx and Apache write it (the combined format), from an ordinary browser."""
    return (
        f'{ip} - - [{access_log_time(seconds)}] "{method} {path} HTTP/1.1" {status} {size} '
        f'"-" "{BROWSER_AGENT}"'
    )


def login_post(seconds: int, ip: str, path: str = "/wp-login.php") -> str:
    """Write one POST to a login page answered 200: the form again, which looks like a wrong password."""
    return access_log_line(seconds, ip, "POST", path, 200, 4512)


def missing_page(seconds: int, ip: str, path: str) -> str:
    """Write one request for a page that is not there (404)."""
    return access_log_line(seconds, ip, "GET", path, 404, 153)


def word_list_paths(count: int) -> list[str]:
    """
    Return `count` different paths from a scanner's word list: the usual ones first, then numbered ones.

    None of them is on the list of sensitive files, so only Web Scanning can
    see them.
    """
    usual = [
        "/admin/", "/administrator/", "/phpmyadmin/", "/pma/", "/old/", "/test/", "/dev/", "/staging/",
        "/cgi-bin/test.cgi", "/console/", "/manager/html", "/install.php", "/setup/", "/upload.php", "/temp/",
    ]
    paths = []
    for number in range(count):
        if number < len(usual):
            paths.append(usual[number])
        else:
            paths.append(f"/page{number}/")
    return paths


# === Spacing the lines in time ===
def gap_inside_window(count: int, window_seconds: int) -> int:
    """
    Return a gap in seconds that puts `count` lines, one after the other, inside one window.

    BURST_GAP_SECONDS when that fits, less when the window is short. The
    gap may come out as 0: all lines in the same second, still one window.
    """
    if count <= 1:
        return BURST_GAP_SECONDS
    return min(BURST_GAP_SECONDS, window_seconds // (count - 1))


def gap_that_keeps_under(limit: int, window_seconds: int) -> int:
    """
    Return the shortest gap in seconds that keeps every window below `limit` lines.

    With lines `gap` seconds apart, a window of W seconds (both ends
    counted) holds at most W // gap + 1 of them. That stays at most
    limit - 1 when gap is more than W / (limit - 1), and the smallest whole
    number that is more is W // (limit - 1) + 1. An attacker who knows the
    threshold paces the guesses exactly like this.

    With a limit of 1 or less no gap helps (one line is already one), so
    the gap is then one second longer than the window: one line per window.
    """
    if limit <= 1:
        return window_seconds + 1
    return window_seconds // (limit - 1) + 1


def window_seconds(thresholds: detection.Thresholds) -> int:
    """Return the time window of the rules, in seconds."""
    return thresholds.time_window_minutes * 60


def slow_window_seconds(thresholds: detection.Thresholds) -> int:
    """Return the slow window of Slow Brute Force, in seconds."""
    return thresholds.slow_window_hours * 60 * 60


# === Names and addresses ===
def rotating_addresses(count: int) -> list[str]:
    """
    Return `count` different addresses for an attacker who changes address every time.

    198.51.100.1 to 198.51.100.254 first; past that (only with very large
    thresholds) addresses from the IPv6 documentation range 2001:db8::/32.
    """
    addresses = []
    for number in range(1, count + 1):
        if number <= 254:
            addresses.append(f"198.51.100.{number}")
        else:
            addresses.append(f"2001:db8::{number:x}")
    return addresses


def usernames(count: int) -> list[str]:
    """Return `count` different user names from a guessing list: the usual ones first, then numbered ones."""
    usual = ["admin", "root", "test", "oracle", "postgres", "ubuntu", "guest", "user", "ftp", "git"]
    names = []
    for number in range(count):
        if number < len(usual):
            names.append(usual[number])
        else:
            names.append(f"user{number}")
    return names


def make_scenario(
    name: str,
    evades: str,
    trick: str,
    lines: list[str],
    attacker_addresses: list[str],
    attacker_account: str | None = None,
    framed_address: str | None = None,
    ioc_entries: list[str] | None = None,
    control: bool = False,
) -> dict:
    """
    Put one scenario together as a plain dict. Every scenario function returns one of these.

    - name: a short name for the table.
    - evades: the rule the attack tries to slip past.
    - trick: one sentence that explains how.
    - lines: the synthetic log.
    - attacker_addresses: the addresses the attacker uses, as the log writes them.
    - attacker_account: "user@host" when a finding about the attacked
      account counts as catching the attacker (Distributed Brute Force), else None.
    - framed_address: an address the attack tries to get blamed, which
      must stay clean. None for a scenario that frames nobody.
    - ioc_entries: the IOC list the scenario is analysed with.
    - control: True for the plain attacks that must always be caught.
    """
    if ioc_entries is None:
        ioc_entries = []
    return {
        "name": name,
        "evades": evades,
        "trick": trick,
        "lines": lines,
        "attacker_addresses": attacker_addresses,
        "attacker_account": attacker_account,
        "framed_address": framed_address,
        "ioc_entries": ioc_entries,
        "control": control,
    }


# === The scenarios ===
# One function per scenario. Each takes the thresholds in use and returns
# make_scenario(...). The attacking addresses differ between scenarios only
# to make the output easier to follow: each scenario is analysed alone.
def plain_brute_force(thresholds: detection.Thresholds) -> dict:
    """Control: exactly bf_threshold guesses at one account in one quick burst. Brute Force must catch it."""
    count = thresholds.bf_threshold
    gap = gap_inside_window(count, window_seconds(thresholds))
    lines = []
    for number in range(count):
        lines.append(failed_password(number * gap, "203.0.113.10", "root", "srv01", 1000 + number))
    return make_scenario(
        name="control: plain brute force",
        evades="Brute Force",
        trick="Nothing: the guesses come fast from one address, which the rule must catch.",
        lines=lines,
        attacker_addresses=["203.0.113.10"],
        control=True,
    )


def plain_spraying(thresholds: detection.Thresholds) -> dict:
    """Control: spray_threshold user names tried once each in one quick burst. Password Spraying must catch it."""
    names = usernames(thresholds.spray_threshold)
    gap = gap_inside_window(len(names), window_seconds(thresholds))
    lines = []
    for number, name in enumerate(names):
        lines.append(failed_password(number * gap, "203.0.113.11", name, "srv01", 1100 + number))
    return make_scenario(
        name="control: plain spraying",
        evades="Password Spraying",
        trick="Nothing: one address tries several user names quickly, which the rule must catch.",
        lines=lines,
        attacker_addresses=["203.0.113.11"],
        control=True,
    )


def brute_force_one_under(thresholds: detection.Thresholds) -> dict:
    """Brute force that stops one guess short of the threshold."""
    count = thresholds.bf_threshold - 1
    gap = gap_inside_window(count, window_seconds(thresholds))
    lines = []
    for number in range(count):
        lines.append(failed_password(number * gap, "203.0.113.12", "root", "srv01", 1200 + number))
    return make_scenario(
        name="brute force one under",
        evades="Brute Force",
        trick="The attacker stops one guess short of the threshold and moves on.",
        lines=lines,
        attacker_addresses=["203.0.113.12"],
    )


def brute_force_slower_than_window(thresholds: detection.Thresholds) -> dict:
    """slow_threshold guesses at one account, paced so that no time window holds bf_threshold of them."""
    gap = gap_that_keeps_under(thresholds.bf_threshold, window_seconds(thresholds))
    lines = []
    for number in range(thresholds.slow_threshold):
        lines.append(failed_password(number * gap, "203.0.113.13", "root", "srv01", 1300 + number))
    return make_scenario(
        name="brute force slower than the window",
        evades="Brute Force",
        trick="The guesses are paced so that no time window ever holds enough of them for Brute Force.",
        lines=lines,
        attacker_addresses=["203.0.113.13"],
    )


def brute_force_slower_than_slow_rule(thresholds: detection.Thresholds) -> dict:
    """Twice slow_threshold guesses, paced so that no slow window holds even half of slow_threshold."""
    limit = max(thresholds.slow_threshold // 2, 2)
    gap = gap_that_keeps_under(limit, slow_window_seconds(thresholds))
    lines = []
    for number in range(thresholds.slow_threshold * 2):
        lines.append(failed_password(number * gap, "203.0.113.14", "root", "srv01", 1400 + number))
    return make_scenario(
        name="brute force slower than the slow rule",
        evades="Slow Brute Force",
        trick="The guesses are spread over days, so that no slow window holds even half the slow threshold.",
        lines=lines,
        attacker_addresses=["203.0.113.14"],
    )


def brute_force_rotating_addresses(thresholds: detection.Thresholds) -> dict:
    """distributed_threshold addresses guess once each at one account, in one quick burst."""
    addresses = rotating_addresses(thresholds.distributed_threshold)
    gap = gap_inside_window(len(addresses), window_seconds(thresholds))
    lines = []
    for number, address in enumerate(addresses):
        lines.append(failed_password(number * gap, address, "root", "srv01", 1500 + number))
    return make_scenario(
        name="brute force from rotating addresses",
        evades="Brute Force",
        trick="Every guess comes from a new address, so no single address makes more than one.",
        lines=lines,
        attacker_addresses=addresses,
        attacker_account="root@srv01",
    )


def rotating_addresses_and_slow(thresholds: detection.Thresholds) -> dict:
    """slow_threshold addresses guess once each at one account, one guess per time window."""
    addresses = rotating_addresses(thresholds.slow_threshold)
    gap = window_seconds(thresholds) + 1
    lines = []
    for number, address in enumerate(addresses):
        lines.append(failed_password(number * gap, address, "root", "srv01", 1600 + number))
    return make_scenario(
        name="rotating addresses and slow",
        evades="Distributed Brute Force",
        trick="Every guess comes from a new address and only one comes per time window, "
              "so no window holds two sources and no source has two guesses.",
        lines=lines,
        attacker_addresses=addresses,
        attacker_account="root@srv01",
    )


def spraying_one_under(thresholds: detection.Thresholds) -> dict:
    """One user name fewer than spray_threshold, tried in one quick burst."""
    names = usernames(thresholds.spray_threshold - 1)
    gap = gap_inside_window(len(names), window_seconds(thresholds))
    lines = []
    for number, name in enumerate(names):
        lines.append(failed_password(number * gap, "203.0.113.15", name, "srv01", 1700 + number))
    return make_scenario(
        name="spraying one under",
        evades="Password Spraying",
        trick="The attacker tries one user name fewer than the threshold and moves on.",
        lines=lines,
        attacker_addresses=["203.0.113.15"],
    )


def spraying_slower_than_window(thresholds: detection.Thresholds) -> dict:
    """Four times spray_threshold user names, one per time window."""
    names = usernames(thresholds.spray_threshold * 4)
    gap = window_seconds(thresholds) + 1
    lines = []
    for number, name in enumerate(names):
        lines.append(failed_password(number * gap, "203.0.113.16", name, "srv01", 1800 + number))
    return make_scenario(
        name="spraying slower than the window",
        evades="Password Spraying",
        trick="Only one user name is tried per time window, and no rule counts user names over a longer time.",
        lines=lines,
        attacker_addresses=["203.0.113.16"],
    )


def spraying_one_name_per_host(thresholds: detection.Thresholds) -> dict:
    """spray_threshold user names, each tried on a host of its own."""
    names = usernames(thresholds.spray_threshold)
    gap = gap_inside_window(len(names), window_seconds(thresholds))
    lines = []
    for number, name in enumerate(names):
        host = f"web{number + 1:02d}"
        lines.append(failed_password(number * gap, "203.0.113.17", name, host, 1900 + number))
    return make_scenario(
        name="spraying one user name per host",
        evades="Password Spraying",
        trick="Each user name is tried on a different host, so no single host sees more than one.",
        lines=lines,
        attacker_addresses=["203.0.113.17"],
    )


def spray_then_login(thresholds: detection.Thresholds) -> dict:
    """spray_threshold user names fail, then a login as yet another name succeeds."""
    names = usernames(thresholds.spray_threshold + 1)
    sprayed = names[:-1]
    winner = names[-1]
    gap = gap_inside_window(len(names), window_seconds(thresholds))
    lines = []
    for number, name in enumerate(sprayed):
        lines.append(failed_password(number * gap, "203.0.113.18", name, "srv01", 2000 + number))
    lines.append(accepted_password(len(sprayed) * gap, "203.0.113.18", winner, "srv01", 2000 + len(sprayed)))
    return make_scenario(
        name="spray that ends in a login",
        evades="Suspicious Login Success",
        trick="The login that works is for an account the attacker had not failed on before.",
        lines=lines,
        attacker_addresses=["203.0.113.18"],
    )


def success_one_under(thresholds: detection.Thresholds) -> dict:
    """One failure fewer than success_after_fail_threshold, then a successful login to the same account."""
    count = thresholds.success_after_fail_threshold - 1
    gap = gap_inside_window(count + 1, window_seconds(thresholds))
    lines = []
    for number in range(count):
        lines.append(failed_password(number * gap, "203.0.113.19", "deploy", "srv01", 2100 + number))
    lines.append(accepted_password(count * gap, "203.0.113.19", "deploy", "srv01", 2100 + count))
    return make_scenario(
        name="login one failure under",
        evades="Suspicious Login Success",
        trick="The password is guessed with one failure fewer than the threshold, which looks like a person mistyping.",
        lines=lines,
        attacker_addresses=["203.0.113.19"],
    )


def windows_mixed_case(thresholds: detection.Thresholds) -> dict:
    """bf_threshold Windows failed logons at one account, its name written in a different letter case each time."""
    spellings = ["Administrator", "ADMINISTRATOR", "administrator", "AdMiNiStRaToR", "aDMINISTRATOR"]
    count = thresholds.bf_threshold
    gap = gap_inside_window(count, window_seconds(thresholds))
    lines = []
    for number in range(count):
        # The spellings repeat when the threshold is higher than five.
        spelling = spellings[number % len(spellings)]
        lines.append(windows_failed_logon(number * gap, "203.0.113.20", spelling, "FS01"))
    return make_scenario(
        name="Windows user name in mixed case",
        evades="Brute Force",
        trick="Windows treats Administrator and ADMINISTRATOR as one account; "
              "a tool that compares names as written sees several.",
        lines=lines,
        attacker_addresses=["203.0.113.20"],
    )


def ipv4_mapped_ioc(thresholds: detection.Thresholds) -> dict:
    """One failed login from a listed address written the IPv6 way (::ffff:a.b.c.d)."""
    lines = [failed_password(0, "::ffff:203.0.113.66", "root", "srv01", 2200)]
    return make_scenario(
        name="IPv4-mapped address on the IOC list",
        evades="IOC Match",
        trick="The listed address 203.0.113.66 appears as ::ffff:203.0.113.66, "
              "as a server listening on IPv4 and IPv6 at once logs it.",
        lines=lines,
        attacker_addresses=["::ffff:203.0.113.66"],
        ioc_entries=["203.0.113.66"],
    )


def address_in_ioc_range(thresholds: detection.Thresholds) -> dict:
    """One failed login from an address that is not listed itself but lies in a listed range."""
    lines = [failed_password(0, "192.0.2.77", "root", "srv01", 2300)]
    return make_scenario(
        name="address inside an IOC range",
        evades="IOC Match",
        trick="The address itself is not on the list; the range 192.0.2.0/24 around it is.",
        lines=lines,
        attacker_addresses=["192.0.2.77"],
        ioc_entries=["192.0.2.0/24"],
    )


def key_only_server(thresholds: detection.Thresholds) -> dict:
    """spray_threshold made-up user names against a server that accepts keys only: only "Invalid user" lines."""
    names = usernames(thresholds.spray_threshold)
    gap = gap_inside_window(len(names), window_seconds(thresholds))
    lines = []
    for number, name in enumerate(names):
        lines.append(invalid_user(number * gap, "203.0.113.21", name, "srv01", 2400 + number))
    return make_scenario(
        name="key-only server",
        evades="Password Spraying",
        trick="The server asks for no password, so no \"Failed password\" line is ever written, "
              "only \"Invalid user\" lines.",
        lines=lines,
        attacker_addresses=["203.0.113.21"],
    )


def forged_source_address(thresholds: detection.Thresholds) -> dict:
    """bf_threshold guesses with a user name that carries a forged "from 10.0.0.5 ..."."""
    forged_name = "admin from 10.0.0.5 port 22 ssh2"
    count = thresholds.bf_threshold
    gap = gap_inside_window(count, window_seconds(thresholds))
    lines = []
    for number in range(count):
        lines.append(failed_password(number * gap, "203.0.113.22", forged_name, "srv01", 2500 + number))
    return make_scenario(
        name="forged source address in the user name",
        evades="Brute Force",
        trick="The user name ends in \"from 10.0.0.5 port 22 ssh2\", "
              "so a reader that takes the first \"from\" blames an internal address.",
        lines=lines,
        attacker_addresses=["203.0.113.22"],
        framed_address="10.0.0.5",
    )


# === The scenarios of web access logs ===
def plain_web_login_brute_force(thresholds: detection.Thresholds) -> dict:
    """Control: exactly web_login_threshold posts to the WordPress login page in one quick burst."""
    count = thresholds.web_login_threshold
    gap = gap_inside_window(count, window_seconds(thresholds))
    lines = []
    for number in range(count):
        lines.append(login_post(number * gap, "203.0.113.30"))
    return make_scenario(
        name="control: web login brute force",
        evades="Web Login Brute Force",
        trick="Nothing: one address posts to the login page quickly, which the rule must catch.",
        lines=lines,
        attacker_addresses=["203.0.113.30"],
        control=True,
    )


def web_login_one_under(thresholds: detection.Thresholds) -> dict:
    """Posts to the login page that stop one short of web_login_threshold."""
    count = thresholds.web_login_threshold - 1
    gap = gap_inside_window(count, window_seconds(thresholds))
    lines = []
    for number in range(count):
        lines.append(login_post(number * gap, "203.0.113.31"))
    return make_scenario(
        name="web login one under",
        evades="Web Login Brute Force",
        trick="The attacker stops one post short of the threshold and moves on.",
        lines=lines,
        attacker_addresses=["203.0.113.31"],
    )


def web_login_slower_than_window(thresholds: detection.Thresholds) -> dict:
    """Four times web_login_threshold posts to the login page, one per time window."""
    gap = window_seconds(thresholds) + 1
    lines = []
    for number in range(thresholds.web_login_threshold * 4):
        lines.append(login_post(number * gap, "203.0.113.32"))
    return make_scenario(
        name="web login slower than the window",
        evades="Web Login Brute Force",
        trick="Only one post comes per time window, and no web rule counts posts over a longer time.",
        lines=lines,
        attacker_addresses=["203.0.113.32"],
    )


def web_login_two_paths(thresholds: detection.Thresholds) -> dict:
    """One post fewer than web_login_threshold to each of two login pages of one site, in one quick burst."""
    count = thresholds.web_login_threshold - 1
    gap = gap_inside_window(count * 2, window_seconds(thresholds))
    lines = []
    for number in range(count):
        lines.append(login_post(2 * number * gap, "203.0.113.33", "/wp-login.php"))
        lines.append(login_post((2 * number + 1) * gap, "203.0.113.33", "/xmlrpc.php"))
    return make_scenario(
        name="web login over two paths",
        evades="Web Login Brute Force",
        trick="The guesses are split between wp-login.php and xmlrpc.php of one WordPress site, "
              "and each page is counted apart.",
        lines=lines,
        attacker_addresses=["203.0.113.33"],
    )


def web_scanner_with_browser_agent(thresholds: detection.Thresholds) -> dict:
    """web_scan_threshold different missing pages in one quick burst, from a scanner that calls itself a browser."""
    paths = word_list_paths(thresholds.web_scan_threshold)
    gap = gap_inside_window(len(paths), window_seconds(thresholds))
    lines = []
    for number, path in enumerate(paths):
        lines.append(missing_page(number * gap, "203.0.113.34", path))
    return make_scenario(
        name="scanner with a browser user agent",
        evades="Scanner Tool Seen",
        trick="The scanner sends the user agent of an ordinary browser, so its name appears nowhere.",
        lines=lines,
        attacker_addresses=["203.0.113.34"],
    )


def web_scanning_slower_than_window(thresholds: detection.Thresholds) -> dict:
    """Twice web_scan_threshold different missing pages, one per time window."""
    paths = word_list_paths(thresholds.web_scan_threshold * 2)
    gap = window_seconds(thresholds) + 1
    lines = []
    for number, path in enumerate(paths):
        lines.append(missing_page(number * gap, "203.0.113.35", path))
    return make_scenario(
        name="web scanning slower than the window",
        evades="Web Scanning",
        trick="Only one missing page is asked for per time window, and no rule counts them over a longer time.",
        lines=lines,
        attacker_addresses=["203.0.113.35"],
    )


# The scenarios in the order the table lists them: the controls first, then
# one rule after the other, the web scenarios last.
SCENARIOS = [
    plain_brute_force,
    plain_spraying,
    brute_force_one_under,
    brute_force_slower_than_window,
    brute_force_slower_than_slow_rule,
    brute_force_rotating_addresses,
    rotating_addresses_and_slow,
    spraying_one_under,
    spraying_slower_than_window,
    spraying_one_name_per_host,
    spray_then_login,
    success_one_under,
    windows_mixed_case,
    ipv4_mapped_ioc,
    address_in_ioc_range,
    key_only_server,
    forged_source_address,
    plain_web_login_brute_force,
    web_login_one_under,
    web_login_slower_than_window,
    web_login_two_paths,
    web_scanner_with_browser_agent,
    web_scanning_slower_than_window,
]


# === Running one scenario ===
def names_attacker(subject: str, attacker_addresses: set[str], attacker_account: str | None) -> bool:
    """Say whether a finding's or near miss's subject (an address or "user@host") is the attacker."""
    if subject in attacker_addresses:
        return True
    return attacker_account is not None and subject == attacker_account


def findings_naming(analysis: dict, attacker_addresses: set[str], attacker_account: str | None) -> list[dict]:
    """Return every finding of the analysis whose source or account is the attacker, most severe first."""
    found = []
    for results in (analysis["ip_results"], analysis["account_results"]):
        for subject, result in results.items():
            if names_attacker(subject, attacker_addresses, attacker_account):
                found += result["findings"]
    # The same order the report uses inside one source: severity, then rule order.
    found.sort(key=detection.report_order)
    return found


def near_misses_naming(analysis: dict, attacker_addresses: set[str], attacker_account: str | None) -> list[dict]:
    """Return every near miss of the analysis about the attacker, the closest first."""
    found = []
    for near_miss in analysis["near_misses"]:
        if names_attacker(near_miss["subject"], attacker_addresses, attacker_account):
            found.append(near_miss)
    return found


def is_clean(analysis: dict, address: str) -> bool:
    """Say whether an address has no finding and no near miss in the analysis."""
    if address in analysis["ip_results"]:
        return False
    for near_miss in analysis["near_misses"]:
        if near_miss["subject"] == address:
            return False
    return True


def run_scenario(scenario: dict, thresholds: detection.Thresholds) -> dict:
    """
    Analyse one scenario's lines with the real engine and decide its verdict.

    Returns a plain dict: the scenario's name, evades, trick and control,
    then:
    - verdict: CAUGHT, ALMOST or MISSED.
    - caught_by: {"rule", "severity"} of the most severe finding that names
      the attacker, or None.
    - almost_by: the rule of the closest near miss about the attacker, when
      the verdict is ALMOST, else None.
    - framed_address, framed_address_clean: the address the attack tries to
      get blamed, and whether it got no finding and no near miss. Both None
      for a scenario that frames nobody.
    """
    events = parsing.parse_logs(scenario["lines"], assume_year=SELF_TEST_YEAR)
    analysis = detection.analyze_events(events, scenario["ioc_entries"], thresholds)

    # The log may write an address in any spelling; the engine reports it in
    # its standard one (see parsing.normalize_ip).
    attacker_addresses = set()
    for address in scenario["attacker_addresses"]:
        attacker_addresses.add(parsing.normalize_ip(address))
    attacker_account = scenario["attacker_account"]

    findings = findings_naming(analysis, attacker_addresses, attacker_account)
    near_misses = near_misses_naming(analysis, attacker_addresses, attacker_account)

    caught_by = None
    almost_by = None
    if findings:
        verdict = CAUGHT
        caught_by = {"rule": findings[0]["type"], "severity": findings[0]["severity"]}
    elif near_misses:
        verdict = ALMOST
        almost_by = near_misses[0]["type"]
    else:
        verdict = MISSED

    framed_address = scenario["framed_address"]
    framed_address_clean = None
    if framed_address is not None:
        framed_address_clean = is_clean(analysis, framed_address)

    return {
        "name": scenario["name"],
        "evades": scenario["evades"],
        "trick": scenario["trick"],
        "control": scenario["control"],
        "verdict": verdict,
        "caught_by": caught_by,
        "almost_by": almost_by,
        "framed_address": framed_address,
        "framed_address_clean": framed_address_clean,
    }


def run_self_test(thresholds: detection.Thresholds) -> dict:
    """
    Build every scenario with these thresholds, run it, and count the verdicts.

    Returns {"thresholds": {...}, "summary": {"caught", "almost", "missed"},
    "scenarios": [the result of run_scenario for each, in SCENARIOS order]}.
    This is also the JSON document of --self-test --json.
    """
    results = []
    for build_scenario in SCENARIOS:
        results.append(run_scenario(build_scenario(thresholds), thresholds))

    summary = {}
    for verdict in VERDICTS:
        summary[verdict.lower()] = 0
    for result in results:
        summary[result["verdict"].lower()] += 1

    return {
        "thresholds": asdict(thresholds),
        "summary": summary,
        "scenarios": results,
    }


# === The text output ===
TABLE_HEADINGS = ["Scenario", "Tries to evade", "Verdict", "Caught by"]


def caught_by_text(result: dict) -> str:
    """Write the last column of a table row: the rule and severity that caught it, the near miss, or "-"."""
    if result["caught_by"] is not None:
        return f"{result['caught_by']['rule']} ({result['caught_by']['severity']})"
    if result["almost_by"] is not None:
        return f"almost: {result['almost_by']}"
    return "-"


def table_lines(results: list[dict]) -> list[str]:
    """
    Return the table of verdicts, one row per scenario, the columns as wide as their widest text.

    The last column is not padded, so no line ends in spaces.
    """
    rows = [TABLE_HEADINGS]
    for result in results:
        rows.append([result["name"], result["evades"], result["verdict"], caught_by_text(result)])

    widths = []
    for column in range(len(TABLE_HEADINGS) - 1):
        widths.append(max(len(row[column]) for row in rows))

    # A line of dashes under the headings, as wide as each column.
    dashes = []
    for column in range(len(TABLE_HEADINGS)):
        if column < len(widths):
            dashes.append("-" * widths[column])
        else:
            dashes.append("-" * len(TABLE_HEADINGS[column]))
    rows.insert(1, dashes)

    lines = []
    for row in rows:
        cells = []
        for column, width in enumerate(widths):
            cells.append(row[column].ljust(width))
        cells.append(row[-1])
        lines.append("  ".join(cells))
    return lines


def summary_line(summary: dict) -> str:
    """Write the one-line summary: "11 caught, 3 almost, 3 missed"."""
    return f"{summary['caught']} caught, {summary['almost']} almost, {summary['missed']} missed"


def explanation_lines(results: list[dict]) -> list[str]:
    """
    Return the explanations of what got through: the trick of every MISSED or ALMOST scenario.

    These are the lines that teach something: what the rules, with these
    thresholds, still let through, and why. Nothing when everything was caught.
    """
    lines = []
    for result in results:
        if result["verdict"] != CAUGHT:
            lines.append(f"  - {result['name']} ({result['verdict']}): {result['trick']}")
    if not lines:
        return []
    return ["", "What gets through, and how:"] + lines


def framing_lines(results: list[dict]) -> list[str]:
    """Return one line per scenario that tries to get an innocent address blamed: did that address stay clean?"""
    lines = []
    for result in results:
        if result["framed_address"] is None:
            continue
        if result["framed_address_clean"]:
            outcome = "stayed clean"
        else:
            outcome = "WAS FLAGGED"
        lines.append(f"  - {result['name']}: the framed address {result['framed_address']} {outcome}")
    if not lines:
        return []
    return ["", "Framed addresses:"] + lines


def text_report(self_test: dict) -> str:
    """Return the text output of --self-test for the result of run_self_test, ending with a line break."""
    lines = [
        "",
        "=== EVASION SELF-TEST ===",
        "",
        "Each scenario is a small synthetic attack built to slip past one rule, sized from the thresholds in use.",
        "",
    ]
    lines += table_lines(self_test["scenarios"])
    lines += ["", summary_line(self_test["summary"])]
    lines += explanation_lines(self_test["scenarios"])
    lines += framing_lines(self_test["scenarios"])
    return "\n".join(lines) + "\n"
