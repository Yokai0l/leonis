"""
Detection: the thresholds, the IOC list, the rules, and the two analysis entry points.

The rules see only events (see parsing.py) and never read a file themselves,
except through analyze(), which reads one log with parsing.py and then runs
the rules on its events.

The way through this file:
1. group_events() sorts the events into groups, once: by source IP, by
   source IP and account, and by account.
2. Every rule is one function that goes through its groups and returns
   candidates: for each source (or account), the strongest thing the rule
   saw there. The rules that count inside a time window all use best_window().
3. Three things are made from the candidates: the findings (the candidates
   that reach their threshold, listed per source IP and per account), the
   near misses (those that stay just under it) and the sweep (how many
   would be flagged at other thresholds).
"""

from __future__ import annotations

import bisect
import ipaddress
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, fields
from datetime import datetime
from pathlib import Path

# The module is imported whole and its functions are called as
# parsing.name(...). A test can then put a stand-in in its place.
import parsing

# === Severity levels ===
# One policy for every rule:
#   MEDIUM    probing from outside with no sign that it worked, or slow persistent failures
#   HIGH      a clear attack pattern with no sign that it worked, or any probing from an internal address,
#             or a request for a sensitive file that was answered 200
#   CRITICAL  a login succeeded: after an attack pattern, or from a known-bad address
# So CRITICAL always means "someone probably got in".
SEVERITY_ORDER = {
    "MEDIUM": 1,
    "HIGH": 2,
    "CRITICAL": 3,
}

# === The rules by name ===
# The order in which the findings of one source are listed when they are equally severe.
RULE_ORDER = [
    "IOC Match",
    "Suspicious Login Success",
    "Possible Web Login Success",
    "Brute Force",
    "Slow Brute Force",
    "Web Login Brute Force",
    "Password Spraying",
    "Multi-Host Targeting",
    "Log Injection Attempt",
    "Sensitive File Request",
    "Web Scanning",
    "Scanner Tool Seen",
    "Distributed Brute Force",
]

# The MITRE ATT&CK technique each rule points to, or None. It is the closest
# label for what the rule looks for, not proof that this technique was used.
MITRE_ATTACK = {
    "IOC Match": None,
    "Suspicious Login Success": {"id": "T1078", "name": "Valid Accounts"},
    "Brute Force": {"id": "T1110.001", "name": "Brute Force: Password Guessing"},
    "Slow Brute Force": {"id": "T1110.001", "name": "Brute Force: Password Guessing"},
    "Password Spraying": {"id": "T1110.003", "name": "Brute Force: Password Spraying"},
    "Multi-Host Targeting": {"id": "T1110", "name": "Brute Force"},
    "Log Injection Attempt": None,
    "Distributed Brute Force": {"id": "T1110", "name": "Brute Force"},
    "Possible Web Login Success": {"id": "T1078", "name": "Valid Accounts"},
    "Web Login Brute Force": {"id": "T1110", "name": "Brute Force"},
    "Sensitive File Request": {"id": "T1595.003", "name": "Active Scanning: Wordlist Scanning"},
    "Web Scanning": {"id": "T1595.003", "name": "Active Scanning: Wordlist Scanning"},
    "Scanner Tool Seen": {"id": "T1595.002", "name": "Active Scanning: Vulnerability Scanning"},
}

# === Limits that keep one noisy source from blowing up the report ===
# No list inside a finding (hosts, users, sources, evidence lines) is longer than this.
LIST_LIMIT = 50
# This many names are written out in a details sentence; the rest become "(+N more)".
NAMES_IN_DETAILS = 10
# A sweep tries at most this many thresholds per rule.
SWEEP_STEP_LIMIT = 50

# === The rules a sweep covers ===
# Rule -> (the Thresholds field that holds its threshold, the command-line flag that sets it).
SWEEP_RULES = {
    "Brute Force": ("bf_threshold", "--bf-threshold"),
    "Password Spraying": ("spray_threshold", "--spray-threshold"),
    "Multi-Host Targeting": ("multi_host_threshold", "--multi-host-threshold"),
    "Suspicious Login Success": ("success_after_fail_threshold", "--success-after-fail-threshold"),
    "Distributed Brute Force": ("distributed_threshold", "--distributed-threshold"),
    "Web Login Brute Force": ("web_login_threshold", "--web-login-threshold"),
    "Web Scanning": ("web_scan_threshold", "--web-scan-threshold"),
    # The same flag as Suspicious Login Success: one threshold serves both.
    "Possible Web Login Success": ("success_after_fail_threshold", "--success-after-fail-threshold"),
}


# === Detection thresholds ===
# The smallest value each number may have. A number that is not named here must be 1 or more.
SMALLEST_ALLOWED = {
    # "Distributed" means several sources. One source is ordinary brute force.
    "distributed_threshold": 2,
    # 0 switches the list of near misses off.
    "near_miss_margin": 0,
}


@dataclass(frozen=True)
class Thresholds:
    """
    The numbers that decide when a rule fires. The defaults are the CLI defaults.

    frozen=True means the numbers cannot be changed once the object is made,
    so the same Thresholds can be handed to several analyses safely.
    """

    # Brute Force: this many failed logins against one user on one host within the time window.
    bf_threshold: int = 5
    # Password Spraying: this many different usernames tried within the time window.
    spray_threshold: int = 3
    # Suspicious Login Success: a success after this many failed logins against the same account.
    success_after_fail_threshold: int = 3
    # The time window of every rule but Slow Brute Force, in minutes.
    time_window_minutes: int = 5
    # Multi-Host Targeting: failed logins on this many different hosts within the time window.
    multi_host_threshold: int = 3
    # Distributed Brute Force: this many different sources against one account within the time window.
    distributed_threshold: int = 5
    # Slow Brute Force: this many failed logins against one user on one host within the slow window.
    slow_threshold: int = 20
    slow_window_hours: int = 24
    # A rule that stays this far or less under its threshold is listed as a near miss.
    near_miss_margin: int = 1
    # Web Login Brute Force: this many posts to one login page answered like failed logins within the time window.
    web_login_threshold: int = 5
    # Web Scanning: this many different paths answered 400, 403 or 404 within the time window.
    web_scan_threshold: int = 15

    def __post_init__(self) -> None:
        """
        Refuse any number that is not a whole number, or is too small, naming the field.

        Python calls this right after the object is made. A threshold of 0 or
        less would make every single failed login an attack, and a fraction or
        a text would only break the rules later with a less helpful message.
        """
        for field in fields(self):
            value = getattr(self, field.name)
            smallest = SMALLEST_ALLOWED.get(field.name, 1)
            if not is_whole_number_from(value, smallest):
                raise ValueError(f"{field.name} must be a whole number of {smallest} or more, not {value!r}")


def is_whole_number_from(value: object, smallest: int) -> bool:
    """Say whether value is a whole number that is not smaller than `smallest`."""
    # To Python, True and False are the whole numbers 1 and 0. Nobody means them as a threshold.
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    return value >= smallest


# === The IOC list ===
# An IPv4 address written the IPv6 way ("::ffff:198.51.100.7") is 96 fixed
# bits followed by the 32 bits of the IPv4 address. So "/120" on such an
# address leaves 120 - 96 = 24 bits of the IPv4 address fixed: a "/24".
IPV4_IN_IPV6_PREFIX_BITS = 96


def entry_of_line(line: str) -> str:
    """
    Return the entry on one line of an IOC list, without its comment. "" when the line has none.

    No address contains a "#", so everything from the first "#" on is a
    comment. A blank line and a line that is only a comment hold no entry.

    Control characters in the entry are replaced by "?" (see
    parsing.replace_control_characters). An entry is repeated in the report
    of an IOC Match, and an IPv6 address may end in "%" and a zone name,
    in which Python's ipaddress accepts any character at all.
    """
    entry = line.split("#", 1)[0].strip()
    return parsing.replace_control_characters(entry)


def is_single_address(entry: str) -> bool:
    """Say whether the entry is one IP address, such as "203.0.113.5" or "2001:db8::5"."""
    try:
        # This call is here for its ValueError: that is how ipaddress says "not an address".
        ipaddress.ip_address(entry)
    except ValueError:
        return False
    return True


def read_network(entry: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """
    Read an address range in CIDR form, such as "198.51.100.0/24". None when the entry is not one.

    "/24" means: every address that starts with the same 24 bits. strict=False
    accepts an entry whose address is not the first of its range
    ("198.51.100.7/24"); it means the same range.

    A range of IPv4 addresses written the IPv6 way ("::ffff:198.51.100.0/120")
    comes back as the IPv4 range it means (198.51.100.0/24). The addresses
    of events are kept as plain IPv4 (see parsing.normalize_ip), so the IPv6
    form of the range would never hold one of them.
    """
    try:
        network = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return None

    if network.version == 6 and network.prefixlen >= IPV4_IN_IPV6_PREFIX_BITS:
        # ipv4_mapped is the IPv4 address inside "::ffff:a.b.c.d", and None for every other IPv6 address.
        first_ipv4_address = network.network_address.ipv4_mapped
        if first_ipv4_address is not None:
            ipv4_prefix_bits = network.prefixlen - IPV4_IN_IPV6_PREFIX_BITS
            return ipaddress.ip_network(f"{first_ipv4_address}/{ipv4_prefix_bits}")
    return network


def range_order(address_range: tuple) -> tuple:
    """Sort key for ranges: by their first address, and of two that start together the bigger one first."""
    first, last, entry = address_range
    return (first, -last)


def drop_ranges_inside_others(ranges: list[tuple]) -> list[tuple]:
    """
    Return the ranges sorted by their first address, without those that lie inside another one.

    Two CIDR ranges never overlap halfway: they are apart, or one lies wholly
    inside the other. So after sorting, a range that starts at or before the
    end of the range kept just before it lies inside that range, and adds
    nothing to the list. The same range written twice is dropped the same way.
    """
    kept = []
    for address_range in sorted(ranges, key=range_order):
        first, last, entry = address_range
        if kept:
            kept_first, kept_last, kept_entry = kept[-1]
            if first <= kept_last:
                continue
        kept.append(address_range)
    return kept


class IocList:
    """
    An IOC list: addresses and address ranges known to be bad, ready to be asked about one address.

    How it is kept:
    - addresses: the single addresses, in a dict. Looking one up is one step.
    - ranges: the CIDR ranges as (first, last, entry) with first and last as
      plain numbers, sorted, none inside another (see
      drop_ranges_inside_others). IPv4 and IPv6 ranges have a list each,
      because the same number is a different address in each.
    - range_starts: the first numbers alone. bisect searches this list.
    - rejected: the lines that were neither an address nor a range.

    Because the kept ranges do not touch each other and are sorted, a binary
    search finds the one range that could hold an address without looking at
    the others. A list of 100,000 ranges is asked in about 17 steps.

    The file format: one entry per line. Blank lines and text behind a "#" are ignored.
    """

    def __init__(self, entries: Iterable[str] = (), on_skip: Callable[[str], None] | None = None) -> None:
        """
        Build the list from its lines.

        on_skip is called with one message for every line that is neither an
        address nor a range. Without it such lines are only collected in rejected.
        """
        self.addresses: dict[str, str] = {}
        self.ranges: dict[int, list[tuple]] = {4: [], 6: []}
        self.range_starts: dict[int, list[int]] = {4: [], 6: []}
        self.rejected: list[str] = []

        for line in entries:
            entry = entry_of_line(line)
            if not entry:
                continue

            if is_single_address(entry):
                # Stored in the spelling the parsers give the addresses of
                # events, so that the two can be compared as text. The first
                # entry that names an address is the one reported for it.
                address = parsing.normalize_ip(entry)
                if address not in self.addresses:
                    self.addresses[address] = entry
                continue

            network = read_network(entry)
            if network is None:
                # An IOC list is often copied together from other people's
                # lists. What is repeated from it is cleaned like a name
                # from a log, so that no control character in a broken
                # line reaches the terminal.
                rejected_line = parsing.replace_control_characters(line.strip())
                self.rejected.append(rejected_line)
                # The caller decides what happens with the message: main() passes print.
                if on_skip is not None:
                    on_skip(f"Skipping invalid IOC entry: {rejected_line}")
                continue

            first = int(network.network_address)
            last = int(network.broadcast_address)
            self.ranges[network.version].append((first, last, entry))

        for version in (4, 6):
            self.ranges[version] = drop_ranges_inside_others(self.ranges[version])
            self.range_starts[version] = [first for first, last, entry in self.ranges[version]]

    def match(self, ip: str) -> str | None:
        """
        Return the entry of the list that this address falls under. None when it is not on the list.

        The address may be written in any spelling (see parsing.normalize_ip).
        """
        ip = parsing.normalize_ip(ip)
        if ip in self.addresses:
            return self.addresses[ip]

        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            # A host name. Only an address can lie in a range.
            return None

        number = int(address)
        ranges = self.ranges[address.version]
        # bisect_right says how many ranges start at or before this address.
        # The last of those is the only one that can hold it: every range
        # before it has already ended, and every range after it starts later.
        position = bisect.bisect_right(self.range_starts[address.version], number) - 1
        if position < 0:
            return None
        first, last, entry = ranges[position]
        if number <= last:
            return entry
        return None


def load_iocs(file_path: Path | str, on_skip: Callable[[str], None] | None = None) -> IocList:
    """Read an IOC list from a file. on_skip hears about every line that is not an entry (see IocList)."""
    return IocList(parsing.load_lines(file_path), on_skip)


def as_ioc_list(ioc: IocList | Iterable[str] | None) -> IocList:
    """
    Return ioc as an IocList: unchanged when it is one, empty for None, otherwise built from the entries given.

    A program that calls the engine may hand over its own entries, for
    example a set of addresses, without building the list itself.
    """
    if ioc is None:
        return IocList()
    if isinstance(ioc, IocList):
        return ioc
    return IocList(ioc)


# === Time windows ===
def within_minutes(start: datetime, end: datetime, minutes: int) -> bool:
    """
    Say whether `end` is at or after `start` and at most `minutes` later.

    This is the one definition of "inside the window" in the tool. Both ends
    count: with a window of 5 minutes, exactly 300 seconds later is inside
    and 301 seconds later is not.
    """
    delta_seconds = (end - start).total_seconds()
    return 0 <= delta_seconds <= minutes * 60


def count_up(counts: dict, key: object) -> None:
    """Count one more of `key`."""
    counts[key] = counts.get(key, 0) + 1


def count_down(counts: dict, key: object) -> None:
    """
    Count one fewer of `key`. A key whose count reaches zero is removed.

    len(counts) is therefore always the number of different keys still counted.
    """
    counts[key] -= 1
    if counts[key] == 0:
        del counts[key]


def best_window(events: list[dict], window_minutes: int, distinct: Callable | None = None) -> tuple[int, int, int]:
    """
    Find the busiest stretch of `window_minutes` in a list of events that is sorted by time.

    Returns (count, first_index, last_index): the highest count any window
    reaches, and the events of the FIRST window that reaches it, which are
    events[first_index] to events[last_index].

    Without `distinct` the count is the number of events in the window. With
    `distinct`, a function that takes an event and returns one of its values
    (its username, say), the count is the number of DIFFERENT values.

    How it works: two positions walk through the list once. `right` is the
    newest event looked at, `left` the oldest event that is still within the
    window of it. Each step takes in the event at `right` and lets go of the
    events at `left` that have become too old. No event is looked at more
    than twice, so the work grows with the length of the list and not with
    its square. Every window rule uses this function; none scans on its own.

    An empty list gives (0, 0, -1), which is an empty stretch.
    """
    best_count = 0
    best_first = 0
    best_last = -1
    left = 0
    # Only used with `distinct`: value -> how many events in the window have it.
    values_in_window = {}

    for right, newest in enumerate(events):
        if distinct is not None:
            count_up(values_in_window, distinct(newest))

        while not within_minutes(events[left]["parsed_time"], newest["parsed_time"], window_minutes):
            if distinct is not None:
                count_down(values_in_window, distinct(events[left]))
            left += 1

        if distinct is None:
            count = right - left + 1
        else:
            count = len(values_in_window)

        if count > best_count:
            best_count = count
            best_first = left
            best_last = right
        elif count == best_count and left == best_first:
            # Still the best window, and this event falls inside it too.
            best_last = right

    return best_count, best_first, best_last


# === Events and their groups ===
# Events come in kinds (the key "kind"): "login" for SSH and Windows logins,
# "web" for a request to a web server. The login rules work on login events
# only, and the web rules (webrules.py) on web events only. The kinds are
# kept apart once, where the events come in (see group_events and
# analyze_events), not by a test inside every rule.
def kind_of(event: dict) -> str:
    """
    Return the kind of an event: "login", "web", ...

    An event without the key "kind" is a login event: an event built by
    hand, as many tests and other programs build them, may have no such key.
    """
    return event.get("kind", "login")


def events_of_kind(events: list[dict], kind: str) -> list[dict]:
    """Return the events of one kind (see kind_of), in the order they came."""
    found = []
    for event in events:
        if kind_of(event) == kind:
            found.append(event)
    return found


def has_address(event: dict) -> bool:
    """Say whether an event names its source: its "ip" is a text that is not empty."""
    ip = event.get("ip")
    return isinstance(ip, str) and ip != ""


def counts_as_guess(event: dict) -> bool:
    """
    Say whether an event is one tried password: a failed login that the counting rules count.

    A failed login counts when the log does not say how it was tried
    ("auth_method" is None, as in every Windows event and in an SSH event
    made from an "Invalid user" line, or missing, as it may be in an event
    built by hand), or says "password" or "keyboard-interactive" (a
    password the server asked for, the usual way with PAM).

    A failure with any other method does not count: "publickey", "none",
    "hostbased", "gssapi-with-mic". An SSH client routinely offers several
    keys before the right one, so such failures are no sign of guessing. The
    event is still an event (IOC Match sees it), but no counting rule counts it.

    Every rule asks this function. Which methods count is written down
    once, in parsing.method_counts_as_guess, because the SSH reader needs
    to know it too.
    """
    if event["status"] != "FAIL":
        return False

    # .get(): an event built by hand may not have the key.
    return parsing.method_counts_as_guess(event.get("auth_method"))


def time_order(event: dict) -> tuple:
    """
    Sort key: events in time order, and at the same instant a failure before a success.

    Log times are whole seconds, so a wrong password and the right one can
    carry the same time. The failure is then taken to have come first, which
    is the usual order and the cautious reading.
    """
    if event["status"] == "FAIL":
        return (event["parsed_time"], 0)
    return (event["parsed_time"], 1)


def time_and_line_order(event: dict) -> tuple:
    """
    Sort key for events of any kind: in time order, and at the same instant in the order of the log.

    time_order above reads "status", which only a login event has. The web
    rules (webrules.py) sort with this key instead.
    """
    # .get(): an event built by hand may have no line number.
    return (event["parsed_time"], event.get("line_no") or 0)


def username_of(event: dict) -> str:
    """Return the user name of an event. Password Spraying counts different ones of these."""
    return event["username"]


def host_of(event: dict) -> str:
    """Return the host of an event. Multi-Host Targeting counts different ones of these."""
    return event["host"]


def source_of(event: dict) -> str:
    """Return the source IP of an event. Distributed Brute Force counts different ones of these."""
    return event["ip"]


def account_name(host: str, user: str) -> str:
    """Return the name an account goes by in the analysis: "user@host"."""
    return f"{user}@{host}"


def only_guesses(logins: list[dict]) -> list[dict]:
    """Return the failed logins of a list of logins (see EventGroups), in the same order."""
    return [event for event in logins if event["status"] == "FAIL"]


class EventGroups:
    """
    The events of one log, sorted into the groups the rules work on (see group_events).

    events_by_ip and context_by_ip hold events of every kind. The other three
    groups hold login events only, so no login rule ever meets a web request.

    Each rule goes through one of these dicts once. No rule searches the whole
    log for the events of one source, which is what made the original slow.

    An account is one user on one host, written (host, user).
    """

    def __init__(self) -> None:
        """Start with empty groups; group_events fills them."""
        # source IP -> every event from it, of every kind, in file order. The
        # keys are the sources in the order they first appear in the log.
        self.events_by_ip = {}
        # source IP -> "external", "internal", "loopback" or "unknown".
        self.context_by_ip = {}
        # source IP -> its guesses and its successful logins, in time order.
        self.logins_by_ip = {}
        # (source IP, host, user) -> the guesses of one source against one account, in time order.
        self.guesses_by_source_account = {}
        # (host, user) -> the guesses against one account and the successful
        # logins to it, from every source, in time order. The keys are the
        # accounts in the order they first appear in the log.
        self.logins_by_account = {}


def group_events(events: list[dict]) -> EventGroups:
    """
    Sort the events into the groups of EventGroups: one pass over the log, then each group is sorted once.

    events_by_ip holds every event that names its source, of every kind, so
    that a source seen only in web requests has its place in the order of
    the sources too.

    The time-ordered groups hold only what the login rules can use: guesses
    (see counts_as_guess) and successful logins, and only those with a
    readable time. An event without one cannot be placed in a window. This
    is the one place where events of other kinds are kept away from the
    login rules: every login rule works on these groups.
    """
    groups = EventGroups()

    for event in events:
        if has_address(event):
            ip = event["ip"]
            if ip not in groups.events_by_ip:
                groups.events_by_ip[ip] = []
                # The parsers label every event. Events built by hand may have no label.
                groups.context_by_ip[ip] = event.get("ip_context") or parsing.classify_ip_context(ip)
            groups.events_by_ip[ip].append(event)

        if kind_of(event) != "login":
            continue
        # A login without a source or without a readable time cannot be
        # judged per source or placed in a window. The readers never make
        # one without a source; an event built by hand might.
        if not has_address(event) or event.get("parsed_time") is None:
            continue
        ip = event["ip"]
        is_guess = counts_as_guess(event)
        if not is_guess and event["status"] != "SUCCESS":
            # A failed key offer and the like.
            continue

        account = (event["host"], event["username"])
        groups.logins_by_ip.setdefault(ip, []).append(event)
        groups.logins_by_account.setdefault(account, []).append(event)
        if is_guess:
            source_account = (ip, event["host"], event["username"])
            groups.guesses_by_source_account.setdefault(source_account, []).append(event)

    for group in (groups.logins_by_ip, groups.logins_by_account, groups.guesses_by_source_account):
        for events_of_group in group.values():
            events_of_group.sort(key=time_order)

    return groups


# === Candidates ===
# Every rule returns candidates: for each subject it looked at (a source IP,
# or an account for Distributed Brute Force), the strongest thing it saw,
# whether or not that reaches the threshold. The findings, the near misses
# and the sweep are all made from the candidates, so the counting itself is
# written once, in the rules.
#
# The "details" of a candidate is its sentence for the report. A candidate
# that fired says what was found ("5 failed logins against ..."). One that
# did not says how far it got ("4 of 5 failed logins against ...").
def plural(number: int, noun: str) -> str:
    """Return the number with its noun: "1 host", "2 hosts"."""
    if number == 1:
        return f"1 {noun}"
    return f"{number} {noun}s"


def short_of(count: int, threshold: int, noun: str) -> str:
    """Start the sentence of a candidate that stayed under its threshold: "4 of 5 failed logins"."""
    return f"{count} of {plural(threshold, noun)}"


def name_list(names: list[str]) -> str:
    """Join names with commas. Past the first ten, only say how many more there are."""
    if len(names) <= NAMES_IN_DETAILS:
        return ", ".join(names)
    shown = ", ".join(names[:NAMES_IN_DETAILS])
    return f"{shown} (+{len(names) - NAMES_IN_DETAILS} more)"


def different_values(events: list[dict], key: str) -> list[str]:
    """
    Return the different values the events have under `key` ("host", "username" or "ip"), sorted.

    An event without the key, or with None under it, adds nothing: a web
    request has no user name.
    """
    values = set()
    for event in events:
        value = event.get(key)
        if value is not None:
            values.add(value)
    return sorted(values)


def probing_severity(ip_context: str) -> str:
    """
    Rate probing that shows no sign of having worked: MEDIUM from outside, HIGH from anywhere else.

    Guessing from the internet is background noise worth knowing about. The
    same from an internal address means a machine inside is doing it. A
    loopback or unknown source is treated like an internal one.
    """
    if ip_context == "external":
        return "MEDIUM"
    return "HIGH"


def make_candidate(
    rule: str,
    subject: str,
    subject_kind: str,
    count: int,
    threshold: int,
    fired: bool,
    severity: str,
    details: str,
    events: list[dict],
    extras: dict | None = None,
    more_evidence: int = 0,
) -> dict:
    """
    Put together one candidate: what one rule saw for one subject.

    events are the evidence, in time order. The hosts and users of a candidate
    are the ones its evidence touches. extras are the fields only this rule
    has; they are copied into the finding as they are. more_evidence is the
    number of further evidence events that the rule saw but did not keep
    (see login_success_candidates); for every other rule it is 0.
    """
    if extras is None:
        extras = {}
    return {
        "rule": rule,
        "subject": subject,
        "subject_kind": subject_kind,
        "count": count,
        "threshold": threshold,
        "fired": fired,
        "severity": severity,
        "details": details,
        "hosts": different_values(events, "host"),
        "users": different_values(events, "username"),
        "events": events,
        "more_evidence": more_evidence,
        "extras": extras,
    }


# === The rules ===
def ioc_match_candidates(groups: EventGroups, ioc_list: IocList) -> list[dict]:
    """
    IOC Match: the source address is on the IOC list, as a single address or inside a listed range.

    HIGH when the address only tried, CRITICAL when one of its logins
    succeeded: a known-bad address got in. A web request is never a
    successful login, however it was answered. Every event from the
    address is evidence, logins and web requests, also those without a
    readable time.

    The sentence counts the two kinds apart. The login part is always
    there ("0 login events, 0 successful" for an address seen only in web
    requests); the web part only when there are web requests.
    """
    candidates = []
    for ip, events in groups.events_by_ip.items():
        entry = ioc_list.match(ip)
        if entry is None:
            continue

        logins = events_of_kind(events, "login")
        web_requests = events_of_kind(events, "web")
        successes = 0
        for event in logins:
            if event["status"] == "SUCCESS":
                successes += 1
        severity = "CRITICAL" if successes > 0 else "HIGH"

        hosts = different_values(events, "host")
        details = (
            f"Address is on the IOC list (entry {entry}): {plural(len(logins), 'login event')}, "
            f"{successes} successful"
        )
        if web_requests:
            details += f"; {plural(len(web_requests), 'web request')}"
        details += f"; hosts: {name_list(hosts)}"
        candidates.append(make_candidate(
            rule="IOC Match",
            subject=ip,
            subject_kind="ip",
            count=len(events),
            threshold=1,
            fired=True,
            severity=severity,
            details=details,
            events=events,
        ))
    return candidates


def brute_force_candidates(groups: EventGroups, thresholds: Thresholds) -> list[dict]:
    """
    Brute Force: one source makes many guesses against one user on one host within the time window.

    The count is the number of guesses in the busiest window, not the total.
    """
    window = thresholds.time_window_minutes
    candidates = []
    for (ip, host, user), guesses in groups.guesses_by_source_account.items():
        count, first, last = best_window(guesses, window)
        fired = count >= thresholds.bf_threshold
        target = f"against user '{user}' on host '{host}' within {plural(window, 'minute')}"
        if fired:
            details = f"{plural(count, 'failed login')} {target}"
        else:
            details = f"{short_of(count, thresholds.bf_threshold, 'failed login')} {target}"
        candidates.append(make_candidate(
            rule="Brute Force",
            subject=ip,
            subject_kind="ip",
            count=count,
            threshold=thresholds.bf_threshold,
            fired=fired,
            severity="HIGH",
            details=details,
            events=guesses[first:last + 1],
        ))
    return candidates


def slow_brute_force_candidates(groups: EventGroups, thresholds: Thresholds) -> list[dict]:
    """
    Slow Brute Force: many guesses against one user on one host, spread over hours.

    Someone who waits a minute between guesses never has five of them inside
    five minutes, so Brute Force stays silent. This rule counts over the slow
    window (24 hours by default) with a higher threshold. It leaves out the
    accounts for which Brute Force fires: that is already reported, as the
    more serious finding.
    """
    window = thresholds.time_window_minutes
    slow_window = thresholds.slow_window_hours * 60
    candidates = []
    for (ip, host, user), guesses in groups.guesses_by_source_account.items():
        busiest, _, _ = best_window(guesses, window)
        if busiest >= thresholds.bf_threshold:
            continue

        count, first, last = best_window(guesses, slow_window)
        fired = count >= thresholds.slow_threshold
        target = (
            f"against user '{user}' on host '{host}' "
            f"within {plural(thresholds.slow_window_hours, 'hour')}"
        )
        if fired:
            details = (
                f"{plural(count, 'failed login')} {target}, "
                f"at most {busiest} in any {plural(window, 'minute')}"
            )
        else:
            details = f"{short_of(count, thresholds.slow_threshold, 'failed login')} {target}"
        candidates.append(make_candidate(
            rule="Slow Brute Force",
            subject=ip,
            subject_kind="ip",
            count=count,
            threshold=thresholds.slow_threshold,
            fired=fired,
            severity="MEDIUM",
            details=details,
            events=guesses[first:last + 1],
        ))
    return candidates


def names_that_do_not_exist(events: list[dict]) -> list[str]:
    """
    Return the user names of these events for which the log says that there is no such account, sorted.

    sshd says so with the words "invalid user", Windows with the status
    code for "no such user" (see "user_exists" in parsing.py). A name is
    listed when at least one of the events says it.
    """
    names = set()
    for event in events:
        # .get(): an event built by hand may not have the key.
        if event.get("user_exists") is False:
            names.add(event["username"])
    return sorted(names)


def do_not_exist(number: int) -> str:
    """Write how many of the sprayed user names do not exist: "1 of them does not exist", "3 of them do not exist"."""
    if number == 1:
        return "1 of them does not exist"
    return f"{number} of them do not exist"


def password_spraying_candidates(groups: EventGroups, thresholds: Thresholds) -> list[dict]:
    """
    Password Spraying: one source tries many different usernames within the time window.

    All hosts are counted together. One username per host on ten hosts is
    spraying as much as ten usernames on one host.

    The finding also says which of the names do not exist, where the log
    tells (the extra field "invalid_users"). Names that do not exist are
    the mark of a scanner working through a list; names that all exist
    suggest someone who knows the place.
    """
    window = thresholds.time_window_minutes
    candidates = []
    for ip, logins in groups.logins_by_ip.items():
        guesses = only_guesses(logins)
        if not guesses:
            continue

        count, first, last = best_window(guesses, window, distinct=username_of)
        fired = count >= thresholds.spray_threshold
        evidence = guesses[first:last + 1]
        names = different_values(evidence, "username")
        hosts = different_values(evidence, "host")
        invalid_users = names_that_do_not_exist(evidence)
        if fired:
            details = (
                f"Tried {plural(count, 'username')} on {plural(len(hosts), 'host')} "
                f"within {plural(window, 'minute')}: {name_list(names)}"
            )
            if invalid_users:
                details += f"; {do_not_exist(len(invalid_users))}"
        else:
            details = (
                f"{short_of(count, thresholds.spray_threshold, 'username')} tried "
                f"within {plural(window, 'minute')}: {name_list(names)}"
            )
        candidates.append(make_candidate(
            rule="Password Spraying",
            subject=ip,
            subject_kind="ip",
            count=count,
            threshold=thresholds.spray_threshold,
            fired=fired,
            severity=probing_severity(groups.context_by_ip[ip]),
            details=details,
            events=evidence,
            extras={"invalid_users": invalid_users[:LIST_LIMIT]},
        ))
    return candidates


def multi_host_candidates(groups: EventGroups, thresholds: Thresholds) -> list[dict]:
    """
    Multi-Host Targeting: one source has failed logins on many different hosts within the time window.

    Only guesses count. An administrator who logs in successfully on many
    hosts is doing their job and is not reported.
    """
    window = thresholds.time_window_minutes
    candidates = []
    for ip, logins in groups.logins_by_ip.items():
        guesses = only_guesses(logins)
        if not guesses:
            continue

        count, first, last = best_window(guesses, window, distinct=host_of)
        fired = count >= thresholds.multi_host_threshold
        evidence = guesses[first:last + 1]
        hosts = different_values(evidence, "host")
        if fired:
            details = (
                f"Failed logins on {plural(count, 'host')} "
                f"within {plural(window, 'minute')}: {name_list(hosts)}"
            )
        else:
            details = (
                f"{short_of(count, thresholds.multi_host_threshold, 'host')} with failed logins "
                f"within {plural(window, 'minute')}: {name_list(hosts)}"
            )
        candidates.append(make_candidate(
            rule="Multi-Host Targeting",
            subject=ip,
            subject_kind="ip",
            count=count,
            threshold=thresholds.multi_host_threshold,
            fired=fired,
            severity=probing_severity(groups.context_by_ip[ip]),
            details=details,
            events=evidence,
        ))
    return candidates


def log_injection_candidates(groups: EventGroups) -> list[dict]:
    """
    Log Injection Attempt: the user name of an SSH login carries a forged source address.

    sshd writes the user name into its log as the client sent it. Someone
    who logs in as "admin from 10.0.0.5 port 22 ssh2" gets a line that a
    careless reader takes for a failed login FROM 10.0.0.5. Tools that
    block addresses have been made to block their own administrators that
    way. The SSH reader is not fooled (see parsing.split_user_and_source):
    it takes the real source and keeps the address inside the name as
    "injected_from". This rule reports every source that tried it.

    Always HIGH: nobody has such a user name by accident, so it is a
    deliberate attack on whatever reads the log, from inside or outside.
    The count is the number of such login events. The forged address gets
    no event and so no finding from these lines.
    """
    candidates = []
    for ip, events in groups.events_by_ip.items():
        forged_events = []
        for event in events:
            # .get(): an event built by hand may not have the key.
            if event.get("injected_from") is not None:
                forged_events.append(event)
        if not forged_events:
            continue

        forged_sources = sorted(
            {event["injected_from"] for event in forged_events},
            key=parsing.address_order,
        )
        hosts = different_values(forged_events, "host")
        details = (
            f"Username contains a forged source address ({name_list(forged_sources)}); "
            f"the real source is {ip}; hosts involved: {name_list(hosts)}"
        )
        candidates.append(make_candidate(
            rule="Log Injection Attempt",
            subject=ip,
            subject_kind="ip",
            count=len(forged_events),
            threshold=1,
            fired=True,
            severity="HIGH",
            details=details,
            events=forged_events,
            extras={"forged_sources": forged_sources[:LIST_LIMIT]},
        ))
    return candidates


# === The rules: a successful login after failures ===
class RecentGuesses:
    """
    The guesses of the last minutes, with running counts of what they were aimed at.

    Guesses are added in time order. forget_before(moment) then drops those
    that lie more than the window before that moment. What is left are the
    guesses "in the window before" it, and the four dicts say how many of
    them there are per account, per username, per host and per source IP.
    len() of a dict is the number of different accounts, usernames, hosts or
    sources.
    """

    def __init__(self, window_minutes: int) -> None:
        """Start with no guesses."""
        self.window_minutes = window_minutes
        # A deque is a list that is fast to shorten at the front.
        self.guesses = deque()
        self.per_account = {}
        self.per_user = {}
        self.per_host = {}
        self.per_source = {}

    def add(self, guess: dict) -> None:
        """Take in one guess, which must not be older than the ones added before."""
        self.guesses.append(guess)
        count_up(self.per_account, (guess["host"], guess["username"]))
        count_up(self.per_user, guess["username"])
        count_up(self.per_host, guess["host"])
        count_up(self.per_source, guess["ip"])

    def newest(self, limit: int) -> list[dict]:
        """Return the newest `limit` guesses that are in the window, oldest first. All of them when there are fewer."""
        kept = []
        # Walking a deque from its newest end stops after `limit` steps,
        # however many guesses the window holds.
        for guess in reversed(self.guesses):
            if len(kept) == limit:
                break
            kept.append(guess)
        kept.reverse()
        return kept

    def oldest_and_newest(self, limit: int) -> list[dict]:
        """
        Return at most `limit` guesses of the window, oldest first: all of them, or the oldest one and the newest `limit - 1`.

        The oldest guess is always among them, because its time is when
        the window really started. A finding that showed only the newest
        guesses of a busy window would name a start that is too late.
        """
        if len(self.guesses) <= limit:
            return list(self.guesses)
        return [self.guesses[0]] + self.newest(limit - 1)

    def forget_before(self, moment: datetime) -> None:
        """Drop the guesses that lie more than the window before `moment`."""
        while self.guesses and not within_minutes(self.guesses[0]["parsed_time"], moment, self.window_minutes):
            oldest = self.guesses.popleft()
            count_down(self.per_account, (oldest["host"], oldest["username"]))
            count_down(self.per_user, oldest["username"])
            count_down(self.per_host, oldest["host"])
            count_down(self.per_source, oldest["ip"])


def success_qualifies(seen: dict, thresholds: Thresholds) -> bool:
    """
    Say whether a successful login is suspicious, given what the same source did just before it.

    It is when enough guesses went against the same account, or when the
    source had been spraying usernames or probing hosts: the account that
    opened may be one it had not tried before.
    """
    if seen["account_failures"] >= thresholds.success_after_fail_threshold:
        return True
    if seen["usernames"] >= thresholds.spray_threshold:
        return True
    return seen["hosts"] >= thresholds.multi_host_threshold


def login_success_severity(seen: dict, thresholds: Thresholds) -> str:
    """
    Rate a suspicious successful login: CRITICAL after an attack pattern, HIGH otherwise.

    An attack pattern is enough failures for Brute Force, or usernames or
    hosts tried the way the spraying and multi-host rules look for. A few
    failures and then a success is often a person mistyping, but it is what
    a guessed password looks like too, so it is still HIGH.
    """
    if seen["account_failures"] >= thresholds.bf_threshold:
        return "CRITICAL"
    if seen["usernames"] >= thresholds.spray_threshold:
        return "CRITICAL"
    if seen["hosts"] >= thresholds.multi_host_threshold:
        return "CRITICAL"
    return "HIGH"


def takes_the_place_of_the_reported(seen: dict, qualifies: bool, record: dict, thresholds: Thresholds) -> bool:
    """
    Say whether a success should be reported for its account in place of the one kept so far.

    seen is what was seen before this success, and qualifies says whether
    that makes it suspicious (see success_qualifies). record is what is
    kept for the account (see successes_worth_keeping).

    One finding is made per account, so one success has to be chosen:
    - Among the successes that qualify, the most severe one, and of
      several equally severe ones the first. A HIGH one (three failures,
      then a login) must not hide a CRITICAL one that follows (thirty
      failures, then a login): the second is the one that looks like a
      guessed password.
    - While none qualifies, the one with the most failures against the
      account. It is what a near miss shows.
    """
    reported = record["reported"]
    if reported is None:
        return True

    if record["fired"]:
        if not qualifies:
            return False
        severity = login_success_severity(seen, thresholds)
        reported_severity = login_success_severity(reported, thresholds)
        return SEVERITY_ORDER[severity] > SEVERITY_ORDER[reported_severity]

    return qualifies or seen["account_failures"] > reported["account_failures"]


def successes_worth_keeping(logins: list[dict], thresholds: Thresholds) -> dict:
    """
    Walk the guesses and successful logins of one source in time order. Return what to report per account.

    The result is {(host, user): record} for every account the source logged
    in to after failures. A record holds:
    - "reported": what was seen before the success that is reported. That is
      the account's most severe success that qualifies (see
      success_qualifies), the first one of that severity, or, if none
      qualifies, the one with the most failures against the account (see
      takes_the_place_of_the_reported).
    - "fired": whether that success qualifies.
    - "largest": the most failures against the account before any of its successes.

    "seen" is a dict: the success, the guesses in the window before it, and
    how many of them there are in all, against the same account, and over how
    many usernames and hosts. Of the guesses themselves at most
    LIST_LIMIT - 1 are kept: the oldest one and the newest (see
    login_success_candidates for why).
    """
    recent = RecentGuesses(thresholds.time_window_minutes)
    records = {}

    for event in logins:
        if event["status"] == "FAIL":
            recent.add(event)
            continue

        recent.forget_before(event["parsed_time"])
        account = (event["host"], event["username"])
        seen = {
            "success": event,
            "guesses": [],
            "account_failures": recent.per_account.get(account, 0),
            "failures": len(recent.guesses),
            "usernames": len(recent.per_user),
            "hosts": len(recent.per_host),
        }
        qualifies = success_qualifies(seen, thresholds)

        record = records.get(account)
        if record is None:
            if not qualifies and seen["account_failures"] == 0:
                # An ordinary login: nothing went wrong before it.
                continue
            record = {"reported": None, "fired": False, "largest": 0}
            records[account] = record

        record["largest"] = max(record["largest"], seen["account_failures"])
        if takes_the_place_of_the_reported(seen, qualifies, record, thresholds):
            # The guesses are copied only now, for a success that is kept.
            # That happens a few times per account at most: a success only
            # takes the place of another by being more severe, or, while
            # none qualifies, by having more failures before it.
            seen["guesses"] = recent.oldest_and_newest(LIST_LIMIT - 1)
            record["reported"] = seen
            record["fired"] = qualifies

    return records


def login_success_candidates(groups: EventGroups, thresholds: Thresholds) -> list[dict]:
    """
    Suspicious Login Success: a successful login that follows failed logins from the same source.

    The failures need not be against the account that opened. A source that
    fails on five accounts and gets into a sixth is exactly the case to catch.

    The evidence is the guesses in the window before the success, then the
    success. When the window holds more guesses than a finding can show,
    the oldest one and the newest ones are kept, and "more_evidence" says
    how many were left out. The oldest one stays so that "first_seen" is
    the moment the window really started. The windows of two successes
    overlap, so without that cut every success after a big spray would
    copy the whole spray again, and the work would grow with the number of
    guesses times the number of successes.
    """
    window = thresholds.time_window_minutes
    candidates = []
    for ip, logins in groups.logins_by_ip.items():
        records = successes_worth_keeping(logins, thresholds)
        for (host, user), record in records.items():
            seen = record["reported"]
            if record["fired"]:
                details = (
                    f"Login as '{user}' on host '{host}' succeeded after {plural(seen['failures'], 'failed login')} "
                    f"from this source within {plural(window, 'minute')} "
                    f"({seen['account_failures']} against this account; "
                    f"{plural(seen['usernames'], 'username')} and {plural(seen['hosts'], 'host')} tried)"
                )
            else:
                short = short_of(record["largest"], thresholds.success_after_fail_threshold, "failed login")
                details = f"{short}, then a login as '{user}' on host '{host}'"
            candidates.append(make_candidate(
                rule="Suspicious Login Success",
                subject=ip,
                subject_kind="ip",
                count=record["largest"],
                threshold=thresholds.success_after_fail_threshold,
                fired=record["fired"],
                severity=login_success_severity(seen, thresholds),
                details=details,
                events=seen["guesses"] + [seen["success"]],
                more_evidence=seen["failures"] - len(seen["guesses"]),
                extras={
                    "failures_before": seen["failures"],
                    "usernames_tried": seen["usernames"],
                    "hosts_tried": seen["hosts"],
                },
            ))
    return candidates


# === The rules: one account, many sources ===
def first_success_under_attack(logins: list[dict], thresholds: Thresholds) -> dict | None:
    """
    Find the first successful login to an account that came while the account was under a distributed attack.

    logins are the guesses against one account and the successes for it, from
    every source, in time order. "Under attack" means that in the window
    before the success, guesses came from at least distributed_threshold
    different sources. The success may come from any address: the one that
    guessed right need not have guessed before.

    Returns {"success": that login, "guesses": the guesses in the window
    before it, in time order}. None when there is no such success.
    """
    recent = RecentGuesses(thresholds.time_window_minutes)
    for event in logins:
        if event["status"] == "FAIL":
            recent.add(event)
            continue

        recent.forget_before(event["parsed_time"])
        if len(recent.per_source) >= thresholds.distributed_threshold:
            # list() makes a copy of the guesses that are in the window right now.
            return {"success": event, "guesses": list(recent.guesses)}
    return None


def distributed_brute_force_candidates(groups: EventGroups, thresholds: Thresholds) -> list[dict]:
    """
    Distributed Brute Force: one account receives guesses from many different sources within the time window.

    Someone who guesses from a new address every time stays under the
    threshold of every per-source rule. Seen from the account, the guesses
    add up. The subject of this rule is therefore the account, not a source.

    HIGH, and CRITICAL when a login to the account then succeeded (see
    first_success_under_attack).

    What a finding shows:
    - HIGH: the first of the busiest windows, the one with the most sources.
    - CRITICAL: the guesses in the window before the login that succeeded,
      then that login. An account can be attacked in several bursts, and
      the busiest one need not be the one that ended in a login. The
      sentence, the evidence, "sources" and "source_count" are then all
      about the burst that did.
    "count" is in both cases the most sources any window had. The near
    misses and the sweep work with that number.
    """
    window = thresholds.time_window_minutes
    candidates = []
    for (host, user), logins in groups.logins_by_account.items():
        guesses = only_guesses(logins)
        if not guesses:
            continue

        count, first, last = best_window(guesses, window, distinct=source_of)
        fired = count >= thresholds.distributed_threshold
        evidence = guesses[first:last + 1]
        severity = "HIGH"
        under_attack = None
        if fired:
            under_attack = first_success_under_attack(logins, thresholds)
        if under_attack is not None:
            severity = "CRITICAL"
            evidence = under_attack["guesses"]
        sources = different_values(evidence, "ip")

        if fired:
            details = (
                f"Account '{user}' on host '{host}' received failed logins from "
                f"{plural(len(sources), 'source IP')} within {plural(window, 'minute')}"
            )
        else:
            details = (
                f"{short_of(count, thresholds.distributed_threshold, 'source IP')} against account '{user}' "
                f"on host '{host}' within {plural(window, 'minute')}"
            )
        if under_attack is not None:
            success = under_attack["success"]
            details += f"; a login then succeeded from {success['ip']}"
            # A new list: the guesses, then the login that ends them.
            evidence = evidence + [success]

        candidates.append(make_candidate(
            rule="Distributed Brute Force",
            subject=account_name(host, user),
            subject_kind="account",
            count=count,
            threshold=thresholds.distributed_threshold,
            fired=fired,
            severity=severity,
            details=details,
            events=evidence,
            extras={
                "sources": sources[:LIST_LIMIT],
                "source_count": len(sources),
            },
        ))
    return candidates


def find_candidates(groups: EventGroups, ioc_list: IocList, thresholds: Thresholds) -> list[dict]:
    """Run every rule and return all their candidates in one list."""
    candidates = []
    candidates += ioc_match_candidates(groups, ioc_list)
    candidates += login_success_candidates(groups, thresholds)
    candidates += brute_force_candidates(groups, thresholds)
    candidates += slow_brute_force_candidates(groups, thresholds)
    candidates += password_spraying_candidates(groups, thresholds)
    candidates += multi_host_candidates(groups, thresholds)
    candidates += log_injection_candidates(groups)
    candidates += distributed_brute_force_candidates(groups, thresholds)
    return candidates


# === From candidates to findings, near misses and the sweep ===
def time_span(events: list[dict]) -> tuple[str | None, str | None]:
    """Return the earliest and the latest time among the events as ISO text. (None, None) when none has a time."""
    times = [event["parsed_time"] for event in events if event.get("parsed_time") is not None]
    if not times:
        return None, None
    return min(times).isoformat(), max(times).isoformat()


def evidence_lines(events: list[dict]) -> list[int]:
    """Return the line numbers of the events, each once, in rising order. Events built by hand may have none."""
    line_numbers = set()
    for event in events:
        line_no = event.get("line_no")
        if line_no is not None:
            line_numbers.add(line_no)
    return sorted(line_numbers)


def evidence_fields(candidate: dict) -> dict:
    """
    Return the four fields that say where and when the evidence of a candidate is.

    A finding and a near miss both end with them:
    - first_seen, last_seen: the earliest and the latest time of the evidence
      as ISO text, or None when no evidence event has a time.
    - evidence: the line numbers of the evidence in the log, in rising order,
      at most LIST_LIMIT of them.
    - evidence_total: how many such lines there are in all, including what a
      rule saw but did not keep.
    """
    first_seen, last_seen = time_span(candidate["events"])
    line_numbers = evidence_lines(candidate["events"])
    return {
        "first_seen": first_seen,
        "last_seen": last_seen,
        "evidence": line_numbers[:LIST_LIMIT],
        "evidence_total": len(line_numbers) + candidate["more_evidence"],
    }


def make_finding(candidate: dict) -> dict:
    """
    Turn a candidate that fired into a finding, the form the reports use.

    Every finding has the same keys, whatever its rule:
    - type, severity, details: the rule, its rating and one sentence.
    - mitre: {"id", "name"} of the closest ATT&CK technique, or None.
    - hosts, users: the hosts and user names the evidence touches, sorted.
    - count: the number the rule counted (failed logins, usernames, hosts, ...).
    - first_seen, last_seen, evidence, evidence_total: see evidence_fields.
    The extras of the rule follow.

    The lists are cut at LIST_LIMIT entries so that one noisy source cannot
    blow up the report; "count" and "evidence_total" still say how many there were.
    """
    finding = {
        "type": candidate["rule"],
        "severity": candidate["severity"],
        "details": candidate["details"],
        "mitre": MITRE_ATTACK[candidate["rule"]],
        "hosts": candidate["hosts"][:LIST_LIMIT],
        "users": candidate["users"][:LIST_LIMIT],
        "count": candidate["count"],
    }
    finding.update(evidence_fields(candidate))
    finding.update(candidate["extras"])
    return finding


def report_order(finding: dict) -> tuple:
    """Sort key for the findings of one subject: the most severe first, then in the order of RULE_ORDER."""
    return (-SEVERITY_ORDER[finding["severity"]], RULE_ORDER.index(finding["type"]))


def findings_by_subject(candidates: list[dict], subject_kind: str) -> dict:
    """
    Make the findings: one for every candidate of this kind of subject that fired.

    Returns {subject: [finding, ...]} with the findings of each subject in
    report order (see report_order).
    """
    findings = {}
    for candidate in candidates:
        if candidate["fired"] and candidate["subject_kind"] == subject_kind:
            findings.setdefault(candidate["subject"], []).append(make_finding(candidate))

    for findings_of_subject in findings.values():
        # Sorting keeps findings that compare equal in the order they were
        # made, so two Brute Force findings stay in the order of the log.
        findings_of_subject.sort(key=report_order)
    return findings


def build_ip_results(candidates: list[dict], groups: EventGroups) -> dict:
    """Build the "ip_results" part of the analysis: every source with a finding, in the order of the log."""
    findings = findings_by_subject(candidates, "ip")
    ip_results = {}
    for ip in groups.events_by_ip:
        if ip not in findings:
            continue
        ip_results[ip] = {
            "ip_context": groups.context_by_ip[ip],
            # The findings are sorted with the most severe first.
            "max_severity": findings[ip][0]["severity"],
            "findings": findings[ip],
        }
    return ip_results


def build_account_results(candidates: list[dict], groups: EventGroups) -> dict:
    """Build the "account_results" part of the analysis: every account with a finding, in the order of the log."""
    findings = findings_by_subject(candidates, "account")
    account_results = {}
    for host, user in groups.logins_by_account:
        account = account_name(host, user)
        if account not in findings:
            continue
        account_results[account] = {
            "user": user,
            "host": host,
            "max_severity": findings[account][0]["severity"],
            "findings": findings[account],
        }
    return account_results


def is_near_miss(candidate: dict, margin: int) -> bool:
    """
    Say whether a candidate that did not fire came close enough to be listed as a near miss.

    Close enough means at most `margin` under its threshold. A count of 1 is
    never a near miss, whatever the margin: one failed login is what every
    mistyped password leaves behind. With a margin of 0 nothing is close enough.
    """
    if candidate["fired"]:
        return False
    lowest = max(candidate["threshold"] - margin, 2)
    return lowest <= candidate["count"] < candidate["threshold"]


def make_near_miss(candidate: dict) -> dict:
    """
    Turn a candidate into an entry of the near-miss list.

    It has the fields of a finding that make sense for it (see make_finding),
    and says which subject it is about and how far it got: "count" of "threshold".
    """
    near_miss = {
        "type": candidate["rule"],
        "subject": candidate["subject"],
        "subject_kind": candidate["subject_kind"],
        "count": candidate["count"],
        "threshold": candidate["threshold"],
        "hosts": candidate["hosts"][:LIST_LIMIT],
        "users": candidate["users"][:LIST_LIMIT],
        "details": candidate["details"],
    }
    near_miss.update(evidence_fields(candidate))
    return near_miss


def closeness_order(near_miss: dict) -> tuple:
    """
    Sort key for near misses: the closest to its threshold first, then in rule order, then by subject.

    Subjects that are addresses are ordered by their number, as the blocks
    of the text report are (see parsing.address_order): 9.9.9.9 comes
    before 10.0.0.5. An account, which is no address, is ordered by its name.
    """
    gap = near_miss["threshold"] - near_miss["count"]
    return (gap, RULE_ORDER.index(near_miss["type"]), parsing.address_order(near_miss["subject"]))


def make_near_misses(candidates: list[dict], margin: int) -> list[dict]:
    """
    Make the near misses: the candidates that stayed just under their threshold (see is_near_miss).

    They answer the question a threshold always raises: what did it only just not catch?
    """
    near_misses = []
    for candidate in candidates:
        if is_near_miss(candidate, margin):
            near_misses.append(make_near_miss(candidate))
    near_misses.sort(key=closeness_order)
    return near_misses


def sweep_thresholds(lowest: int, current: int, largest_count: int) -> list[int]:
    """
    Return the thresholds a sweep tries for one rule.

    They run from the lowest threshold the rule allows to one past the
    largest count seen (or one past the current threshold, if that is
    higher). The last step therefore always flags nothing. When that would
    be more than SWEEP_STEP_LIMIT steps, the ones around the current
    threshold are kept.
    """
    first = lowest
    last = max(largest_count, current) + 1
    if last - first + 1 > SWEEP_STEP_LIMIT:
        first = max(lowest, current - SWEEP_STEP_LIMIT // 2)
        last = min(last, first + SWEEP_STEP_LIMIT - 1)
    return list(range(first, last + 1))


def make_sweep(candidates: list[dict], thresholds: Thresholds) -> dict:
    """
    Make the sweep: for each rule in SWEEP_RULES, how many subjects it would flag at other thresholds.

    Returns {rule: {"flag", "current", "steps": [{"threshold", "flagged"}, ...]}}.
    A subject (a source IP, or an account for Distributed Brute Force) is
    flagged at a threshold when the largest count the rule saw for it is at
    least that threshold. The time window stays as it is. For Suspicious
    Login Success the count is the failures against the same account, so the
    successes that qualify through the usernames or hosts tried are not in it.

    For Possible Web Login Success it is the failed-looking answers before
    a success-looking one; it shares its flag with Suspicious Login Success.

    The counts come from the candidates. Nothing is counted again.
    """
    # rule -> {subject: the largest count of any of its candidates}
    largest_counts = {}
    for rule in SWEEP_RULES:
        largest_counts[rule] = {}
    for candidate in candidates:
        rule = candidate["rule"]
        if rule not in SWEEP_RULES:
            continue
        subject = candidate["subject"]
        if candidate["count"] > largest_counts[rule].get(subject, 0):
            largest_counts[rule][subject] = candidate["count"]

    sweep = {}
    for rule, (field_name, flag) in SWEEP_RULES.items():
        current = getattr(thresholds, field_name)
        lowest = SMALLEST_ALLOWED.get(field_name, 1)
        counts = sorted(largest_counts[rule].values())
        largest_count = counts[-1] if counts else 0

        steps = []
        for threshold in sweep_thresholds(lowest, current, largest_count):
            # In a sorted list, bisect_left gives the position of the first
            # count that is at least the threshold. Everything from there on
            # would be flagged.
            flagged = len(counts) - bisect.bisect_left(counts, threshold)
            steps.append({"threshold": threshold, "flagged": flagged})
        sweep[rule] = {"flag": flag, "current": current, "steps": steps}
    return sweep


# === Analysis entry points ===
class SkippedLineCounter:
    """
    Counts the lines the parser did not recognise and passes each message on.

    analyze() hands its note() to the parser as on_skip. The caller's own
    on_skip, if there is one, still gets every message.
    """

    def __init__(self, on_skip: Callable[[str], None] | None) -> None:
        """Start at zero and remember who else wants to hear about skipped lines."""
        self.count = 0
        self.on_skip = on_skip

    def note(self, message: str) -> None:
        """Count one skipped line and pass its message on to the caller's on_skip."""
        self.count += 1
        if self.on_skip is not None:
            self.on_skip(message)


def analyze_events(
    events: list[dict],
    ioc: IocList | Iterable[str] | None = None,
    thresholds: Thresholds | None = None,
    web_login_paths: tuple | list = (),
) -> dict:
    """
    Run the detection rules on already parsed events and return the analysis.

    ioc is an IocList (see load_iocs), or the entries of one as texts in any
    container (a set of addresses, for example), or None for no list.
    thresholds left out means the defaults. web_login_paths are login pages
    to add to the web rules' own list (--web-login-path), such as "/portal/login".

    The analysis is a plain dict:
    - "input": what went in. "events" is the number of login events,
      "web_requests" the number of web requests, and "ioc_rejected" the
      lines of the IOC list that were not entries. "unit",
      "read" and "not_recognised" describe the file the events came from;
      only analyze() knows them, so here "read" and "not_recognised" are None.
    - "thresholds": every number of the Thresholds that were used.
    - "ip_results": {ip: {"ip_context", "max_severity", "findings"}} for every
      source IP with at least one finding, in the order the sources first
      appear in the log. make_finding() describes a finding.
    - "account_results": {"user@host": {"user", "host", "max_severity",
      "findings"}} for every account with a finding of its own. These are
      the findings no single source explains (Distributed Brute Force).
    - "near_misses": what stayed just under a threshold, the closest first
      (see make_near_misses).
    - "sweep": per rule, how many sources or accounts it would flag at other
      thresholds (see make_sweep).

    How it gets there: the events are grouped once (group_events), every rule
    turns its groups into candidates (find_candidates, and
    webrules.web_candidates for the web requests), and the findings, the
    near misses and the sweep are made from the candidates.
    """
    # webrules imports this module for best_window, make_candidate and the
    # rest, so importing it at the top of this file would make each of the
    # two wait for the other. Here, inside the function, both are fully loaded.
    import webrules

    ioc_list = as_ioc_list(ioc)
    if thresholds is None:
        thresholds = Thresholds()

    groups = group_events(events)
    candidates = find_candidates(groups, ioc_list, thresholds)
    candidates += webrules.web_candidates(events_of_kind(events, "web"), groups, thresholds, web_login_paths)

    return {
        "input": {
            "unit": "line",
            "read": None,
            "events": len(events_of_kind(events, "login")),
            "web_requests": len(events_of_kind(events, "web")),
            "not_recognised": None,
            # A copy, so that a caller who changes the analysis leaves the list alone.
            "ioc_rejected": list(ioc_list.rejected),
        },
        "thresholds": asdict(thresholds),
        "ip_results": build_ip_results(candidates, groups),
        "account_results": build_account_results(candidates, groups),
        "near_misses": make_near_misses(candidates, thresholds.near_miss_margin),
        "sweep": make_sweep(candidates, thresholds),
    }


def analyze(
    log_path: Path | str,
    ioc: IocList | Iterable[str] | None = None,
    thresholds: Thresholds | None = None,
    on_skip: Callable[[str], None] | None = None,
    assume_year: int | None = None,
    web_login_paths: tuple | list = (),
) -> dict:
    """
    Read one log file, parse it and run the detection rules on it.

    This is the one call that takes a file and returns findings, so the command
    line and any other program get the same result. The file suffix chooses
    the parser: .evtx (in any letter case) is a raw Windows event log,
    everything else is read line by line.

    ioc is the IOC list: what load_iocs returns, or its entries as texts, or
    None for no list (see analyze_events).

    on_skip is handed to parsing.parse_logs: it receives one message for every line
    that could not be read. Leave it out and those lines are dropped quietly.
    The .evtx reader never calls it: records it cannot use are dropped silently.

    assume_year is handed to parsing.parse_logs too: the year for SSH timestamps,
    which carry none (the current year when left out). Windows events, in
    JSON lines and in .evtx files, carry their own year.

    web_login_paths are login pages to add to the web rules' own list
    (--web-login-path); see analyze_events.

    The "input" part of the analysis says what was read:
    - "unit": "line" for a text log, "record" for an .evtx file. It is the
      thing the "line_no" of an event counts.
    - "read": how many lines the file has, blank ones left out.
    - "events": how many of them were login events.
    - "web_requests": how many of them were web requests.
    - "not_recognised": how many were not understood (the lines on_skip hears about).
    For an .evtx file "read" and "not_recognised" are None: its reader only
    hands back the logon records and does not say how many others it saw.
    """
    # The path may be given as plain text. Path() gives it the .suffix used below.
    log_path = Path(log_path)

    if log_path.suffix.lower() == ".evtx":
        events = parsing.parse_evtx(log_path)
        analysis = analyze_events(events, ioc, thresholds, web_login_paths)
        analysis["input"]["unit"] = "record"
        return analysis

    log_lines = parsing.load_lines(log_path, numbered=True)
    skipped = SkippedLineCounter(on_skip)
    events = parsing.parse_logs(log_lines, skipped.note, assume_year)

    analysis = analyze_events(events, ioc, thresholds, web_login_paths)
    analysis["input"]["read"] = len(log_lines)
    analysis["input"]["not_recognised"] = skipped.count
    return analysis
