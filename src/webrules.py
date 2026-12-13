"""
The web rules: what the tool looks for in web server access logs.

Every rule here works on web events (see weblog.py) and judges one source
address at a time. They use the shared pieces of detection.py: best_window
for counting inside a time window, make_candidate for what a rule saw, and
the same severity policy. detection.analyze_events calls web_candidates
and treats what it returns like the candidates of the login rules: the
findings, the near misses and the sweep are made from them in one place.

What an access log cannot tell, and these rules never pretend to know:
- the user name and the password typed into a login form, and whether
  the login worked. The log holds only the status code of the answer, so
  "answered like a failed login" and "may have succeeded" are guesses from
  the usual habits of login pages, and every finding says so;
- the body of a request;
- the real client behind a proxy or a CDN: the address is then the proxy's.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime
from urllib.parse import unquote

import detection

# === The rules by name ===
# The names of the web rules, in the order of detection.RULE_ORDER.
WEB_RULES = [
    "Possible Web Login Success",
    "Web Login Brute Force",
    "Sensitive File Request",
    "Web Scanning",
    "Scanner Tool Seen",
]

# === Login pages ===
# A login form answers a wrong password by showing the form again (200) or
# by refusing (401, 403), and a right one by sending the browser on to the
# page behind the login (302, 303). No standard says so. It is what
# WordPress, Joomla and Drupal do, and what other tools assume too, but a
# site can differ. That is why every finding says what was counted.
FORM_FAILED_STATUSES = (200, 401, 403)
FORM_SUCCESS_STATUSES = (302, 303)

# The two kinds of login page:
# - a form: answers as above;
# - WordPress's XML-RPC interface: every post may be a login, and one post
#   can carry many password guesses (its "system.multicall"). The answer is
#   200 whether they were right or wrong, so a success cannot be seen.
FORM_LOGIN = "form"
XMLRPC_LOGIN = "xmlrpc"

# The login pages the tool knows, by how their path ends. A request is a
# login attempt when it is a POST and its path ends with one of these (see
# matching_form for how the path is compared). --web-login-path adds more,
# of the form kind.
LOGIN_PATHS = [
    ("/wp-login.php", FORM_LOGIN),              # WordPress
    ("/xmlrpc.php", XMLRPC_LOGIN),              # WordPress
    ("/administrator/index.php", FORM_LOGIN),   # Joomla
    ("/user/login", FORM_LOGIN),                # Drupal
    ("/login", FORM_LOGIN),                     # the usual names of a login page
    ("/login.php", FORM_LOGIN),
    ("/signin", FORM_LOGIN),
    ("/admin/login", FORM_LOGIN),
    ("/account/login", FORM_LOGIN),
    ("/users/sign_in", FORM_LOGIN),             # GitLab and other Ruby on Rails sites
]

# What a post to a login page looks like from its answer.
FAILED_LOOKING = "failed"
SUCCESS_LOOKING = "success"

# A path in a finding is cut to this many characters.
SHOWN_PATH_LENGTH = 80

# === Scanning ===
# The answers a scanner collects when it asks for pages that are not there
# or not for it: 400 "bad request", 403 "forbidden", 404 "not found".
SCANNING_STATUSES = (400, 403, 404)
# How many of the paths a Web Scanning finding writes out, and how many it keeps.
SCANNED_PATHS_IN_DETAILS = 5
SCANNED_PATHS_KEPT = 10

# === Sensitive files ===
# Files that give an attacker secrets or the way in, and that no visitor
# asks for. The path is compared in matching form and taken apart at "/"
# (see is_sensitive_path for how each entry matches).
#
# A segment anywhere in the path:
#   .env         the settings of an application, often with passwords and keys
#                (also .env.local, .env.production, ...)
#   .git, .svn   a version-control folder left on the server: the whole
#                source code, history included (only with something behind
#                it, such as /.git/config)
#   .ssh         SSH keys (only with something behind it)
#   .aws followed by credentials    the keys of an Amazon Web Services account
SENSITIVE_FOLDERS = (".git", ".svn", ".ssh")
# The last segment exactly:
#   id_rsa        a private SSH key
#   .htpasswd     Apache's password file
#   phpinfo.php   a page that shows the whole PHP setup
#   server-status Apache's live view of every request it serves
SENSITIVE_FILE_NAMES = ("id_rsa", ".htpasswd", "phpinfo.php", "server-status")
# The last segment as one of these names with one of the endings behind it:
#   wp-config.php.bak and the like: a copy of WordPress's settings (with the
#   database password) that the server sends as text instead of running it
WP_CONFIG_NAME = "wp-config.php"
WP_CONFIG_BACKUP_ENDINGS = (".bak", ".old", ".save", ".txt", "~", ".swp")
#   backup.sql, dump.zip, db.tar.gz and the like: a copy of a database or site
BACKUP_NAMES = ("backup", "dump", "database", "db")
BACKUP_ENDINGS = (".sql", ".zip", ".tar.gz", ".gz")
# How many of the paths a Sensitive File Request finding writes out.
SENSITIVE_PATHS_IN_DETAILS = 5

# === Scanning tools ===
# Names that scanning tools put into their user agent by default. A user
# agent is whatever the client says, so a careful attacker changes it: the
# absence of this finding means nothing. Compared in small letters.
SCANNER_TOOLS = (
    "sqlmap", "nikto", "nuclei", "wpscan", "gobuster", "dirbuster", "ffuf",
    "feroxbuster", "wfuzz", "masscan", "zgrab", "nmap scripting engine",
    "acunetix", "nessus", "openvas",
)


# === Paths ===
def matching_form(path: str) -> str:
    """
    Return a path in the form the rules compare and count.

    That is: percent-decoded once, in small letters, without any "/" at its end.

    "/WP-Login.php", "/wp%2Dlogin.php", "/wp-login.php/" and "/wp-login.php//"
    are then the same page, as they are to most servers. A path made of
    slashes only ("/", "//") becomes "", which ends with no login page and
    is no sensitive path. This form is only ever compared and
    counted. It is never printed and never kept in a finding: decoding can
    bring back the control characters the reader replaced ("%1b" is the
    escape character).
    """
    # rstrip removes every "/" at the end, not only the last one: a scanner
    # that writes "/wp-login.php//" still asks for the login page.
    return unquote(path).lower().rstrip("/")


def shown_path(path: str) -> str:
    """Return a path as a finding shows it: as logged, cut to 80 characters with "..." behind it when it is longer."""
    if len(path) <= SHOWN_PATH_LENGTH:
        return path
    return path[:SHOWN_PATH_LENGTH] + "..."


def normalized_login_path(text: str) -> str:
    """
    Return a login path given on the command line (--web-login-path) in the form the table holds.

    In small letters and without any "/" at its end, as matching_form leaves
    a path. It is not percent-decoded: the path is given plain. "/" and "//"
    become "", which main.py refuses.
    """
    return text.lower().rstrip("/")


def login_path_table(extra_paths: tuple | list) -> list[tuple[str, str]]:
    """Return LOGIN_PATHS with the extra paths (--web-login-path) behind them, as login forms."""
    table = list(LOGIN_PATHS)
    for path in extra_paths:
        table.append((normalized_login_path(path), FORM_LOGIN))
    return table


def login_kind(path_key: str, table: list[tuple[str, str]]) -> str | None:
    """Return the kind of login page a path (in matching form) is, or None when it is none."""
    for ending, kind in table:
        if path_key.endswith(ending):
            return kind
    return None


def login_answer(event: dict, table: list[tuple[str, str]]) -> str | None:
    """
    Say what a request looks like as a login: FAILED_LOOKING, SUCCESS_LOOKING, or None when it is no login attempt.

    A login attempt is a POST to a login page. Every post to XML-RPC looks
    like a failure, since its answer says nothing either way.
    """
    if event["method"] != "POST":
        return None
    kind = login_kind(matching_form(event["path"]), table)
    if kind is None:
        return None
    if kind == XMLRPC_LOGIN:
        return FAILED_LOOKING
    if event["status_code"] in FORM_FAILED_STATUSES:
        return FAILED_LOOKING
    if event["status_code"] in FORM_SUCCESS_STATUSES:
        return SUCCESS_LOOKING
    return None


# === Events of one source ===
def web_events_by_ip(web_events: list[dict]) -> dict:
    """
    Group web events by source address, each group sorted once (see detection.time_and_line_order).

    The keys come in the order the sources first appear. Events without a
    source or without a time are left out: the readers never make one, and
    no window can hold an event without a time.
    """
    events_by_ip = {}
    for event in web_events:
        if not detection.has_address(event) or event.get("parsed_time") is None:
            continue
        events_by_ip.setdefault(event["ip"], []).append(event)
    for events in events_by_ip.values():
        events.sort(key=detection.time_and_line_order)
    return events_by_ip


def status_counts(events: list[dict]) -> dict:
    """
    Count the answers per status: {"200": 4, "401": 1}, the statuses rising.

    The statuses are written as text, so that the analysis and its JSON
    report (where every key is text) hold the same.
    """
    counts = {}
    for status in sorted(event["status_code"] for event in events):
        detection.count_up(counts, str(status))
    return counts


# === Web Login Brute Force ===
def web_login_brute_force_candidates(events_by_ip: dict, table: list, thresholds: detection.Thresholds) -> list[dict]:
    """
    Web Login Brute Force: many failed-looking posts to one login page from one source within the time window.

    The posts are grouped by source and page (the page in matching form);
    the count is the busiest window. The log does not hold the user name
    that was tried, so "users" stays empty.

    For XML-RPC every post counts, whatever its answer, and the finding says
    that one post can carry many guesses: the count may be far below the
    number of passwords tried.
    """
    window = thresholds.time_window_minutes
    within = f"within {detection.plural(window, 'minute')}"
    candidates = []
    for ip, events in events_by_ip.items():
        failed_by_path = {}
        for event in events:
            if login_answer(event, table) == FAILED_LOOKING:
                failed_by_path.setdefault(matching_form(event["path"]), []).append(event)

        for path_key, failed in failed_by_path.items():
            count, first, last = detection.best_window(failed, window)
            evidence = failed[first:last + 1]
            path = shown_path(evidence[0]["path"])
            fired = count >= thresholds.web_login_threshold
            if fired:
                posts = detection.plural(count, "post")
            else:
                posts = detection.short_of(count, thresholds.web_login_threshold, "post")
            statuses = status_counts(evidence)

            if login_kind(path_key, table) == XMLRPC_LOGIN:
                details = f"{posts} to '{path}' {within}"
                if fired:
                    details += "; one post can carry many password guesses"
            elif fired:
                details = f"{posts} to '{path}' answered like failed logins (status {', '.join(statuses)}) {within}"
            else:
                details = f"{posts} to '{path}' answered like failed logins {within}"

            candidates.append(detection.make_candidate(
                rule="Web Login Brute Force",
                subject=ip,
                subject_kind="ip",
                count=count,
                threshold=thresholds.web_login_threshold,
                fired=fired,
                severity="HIGH",
                details=details,
                events=evidence,
                extras={"path": path, "statuses": statuses},
            ))
    return candidates


# === Possible Web Login Success ===
def answers_like_failed_logins(number: int) -> str:
    """Write "1 answer that looks like a failed login" or "3 answers that look like failed logins"."""
    if number == 1:
        return "1 answer that looks like a failed login"
    return f"{number} answers that look like failed logins"


def failed_looking_first(pair: tuple[dict, str]) -> tuple:
    """Sort key for (event, answer) pairs: in time order, and at the same instant a failed-looking answer first."""
    event, answer = pair
    if answer == FAILED_LOOKING:
        return (event["parsed_time"], 0)
    return (event["parsed_time"], 1)


def forget_older_than_window(recent: deque, moment: datetime, window_minutes: int) -> None:
    """Drop the posts at the front of `recent` that lie more than the window before `moment`."""
    while recent and not detection.within_minutes(recent[0]["parsed_time"], moment, window_minutes):
        recent.popleft()


def success_after_failures(answers: list[tuple[dict, str]], thresholds: detection.Thresholds) -> dict | None:
    """
    Walk the posts to one login page from one source and find the success-looking answer to report.

    answers are (event, FAILED_LOOKING or SUCCESS_LOOKING) pairs in time
    order, at the same instant a failed-looking one first. The failed-looking
    posts of the last minutes are kept in a window, as Suspicious Login
    Success does with failed logins.

    Returns None when no success-looking answer had a failed-looking one in
    the window before it. Otherwise a dict:
    - "largest": the most failed-looking posts in the window before any success;
    - "fired": whether one success had at least success_after_fail_threshold of them;
    - "success", "failed": the reported success and the failed posts in the
      window before it. That is the first success that qualifies, or, while
      none does, the one with the most failed posts before it.
    """
    threshold = thresholds.success_after_fail_threshold
    recent = deque()
    reported = None

    for event, answer in answers:
        if answer == FAILED_LOOKING:
            recent.append(event)
            continue

        forget_older_than_window(recent, event["parsed_time"], thresholds.time_window_minutes)
        count = len(recent)
        if count == 0:
            # An ordinary login: nothing looked wrong before it.
            continue
        if reported is None:
            reported = {"largest": 0, "fired": False, "success": None, "failed": []}
        reported["largest"] = max(reported["largest"], count)
        if reported["fired"]:
            # The first success that qualifies is the one reported. The walk
            # goes on only for "largest", which the sweep uses.
            continue
        if reported["success"] is None or count > len(reported["failed"]):
            # list() copies the window. That happens once per success that
            # qualifies or beats the one kept, so a few times per page at most.
            reported["success"] = event
            reported["failed"] = list(recent)
            reported["fired"] = count >= threshold
    return reported


def web_login_success_candidates(events_by_ip: dict, table: list, thresholds: detection.Thresholds) -> list[dict]:
    """
    Possible Web Login Success: a success-looking answer on a login page right after failed-looking ones.

    Both must be POSTs to the same page (in matching form) from the same
    source, the failed ones within the time window before the success. Not
    for XML-RPC, whose answers never look like a success.

    Always HIGH, also from an internal address. CRITICAL is kept for a login
    the log itself says succeeded; here it is only inferred from status
    codes, and the finding says so.
    """
    window = thresholds.time_window_minutes
    threshold = thresholds.success_after_fail_threshold
    candidates = []
    for ip, events in events_by_ip.items():
        answers_by_path = {}
        for event in events:
            answer = login_answer(event, table)
            if answer is not None:
                answers_by_path.setdefault(matching_form(event["path"]), []).append((event, answer))

        for answers in answers_by_path.values():
            # At the same instant a failed-looking post comes first. The
            # events are in time order already, and sort() keeps the order
            # of pairs that compare equal.
            answers.sort(key=failed_looking_first)
            reported = success_after_failures(answers, thresholds)
            if reported is None:
                continue

            success = reported["success"]
            failed = reported["failed"]
            path = shown_path(failed[0]["path"])
            if reported["fired"]:
                details = (
                    f"A post to '{path}' was answered {success['status_code']} after "
                    f"{answers_like_failed_logins(len(failed))} within {detection.plural(window, 'minute')}: "
                    "the login may have succeeded (inferred from status codes, the log cannot confirm it)"
                )
            else:
                details = (
                    f"{detection.short_of(reported['largest'], threshold, 'answer')} that look like failed logins, "
                    f"then a post to '{path}' answered {success['status_code']}"
                )
            candidates.append(detection.make_candidate(
                rule="Possible Web Login Success",
                subject=ip,
                subject_kind="ip",
                count=reported["largest"],
                threshold=threshold,
                fired=reported["fired"],
                severity="HIGH",
                details=details,
                events=failed + [success],
            ))
    return candidates


# === Web Scanning ===
def first_of_each_path(events: list[dict]) -> list[str]:
    """
    Return the paths of the events as logged (see shown_path), the first of each different path, in time order.

    Two spellings of one path (the same in matching form) are one path.
    """
    seen = set()
    shown = []
    for event in events:
        path_key = matching_form(event["path"])
        if path_key in seen:
            continue
        seen.add(path_key)
        shown.append(shown_path(event["path"]))
    return shown


def path_key_of(event: dict) -> str:
    """Return the path of an event in matching form. Web Scanning counts different ones of these."""
    return matching_form(event["path"])


def web_scanning_candidates(
    events_by_ip: dict,
    groups: detection.EventGroups,
    thresholds: detection.Thresholds,
) -> list[dict]:
    """
    Web Scanning: one source asks for many different paths that are not there, within the time window.

    Requests answered 400, 403 or 404 are counted, with best_window counting
    the different paths (in matching form) of the busiest window. A visitor
    hits a missing page now and then; a scanner working through a word list
    hits dozens in a minute. Any user agent: a scanner that calls itself a
    browser is caught here too.

    MEDIUM from outside, HIGH from an internal address (see probing_severity).
    """
    window = thresholds.time_window_minutes
    threshold = thresholds.web_scan_threshold
    within = f"within {detection.plural(window, 'minute')}"
    candidates = []
    for ip, events in events_by_ip.items():
        refused = [event for event in events if event["status_code"] in SCANNING_STATUSES]
        if not refused:
            continue

        count, first, last = detection.best_window(refused, window, distinct=path_key_of)
        evidence = refused[first:last + 1]
        paths = first_of_each_path(evidence)
        fired = count >= threshold
        answered = "answered 'not found', 'forbidden' or 'bad request'"
        if fired:
            details = (
                f"{detection.plural(count, 'different path')} {answered} {within}, "
                f"for example: {', '.join(paths[:SCANNED_PATHS_IN_DETAILS])}"
            )
        else:
            details = f"{detection.short_of(count, threshold, 'different path')} {answered} {within}"
        candidates.append(detection.make_candidate(
            rule="Web Scanning",
            subject=ip,
            subject_kind="ip",
            count=count,
            threshold=threshold,
            fired=fired,
            severity=detection.probing_severity(groups.context_by_ip[ip]),
            details=details,
            events=evidence,
            extras={"sample_paths": paths[:SCANNED_PATHS_KEPT], "statuses": status_counts(evidence)},
        ))
    return candidates


# === Sensitive File Request ===
def is_sensitive_path(path_key: str) -> bool:
    """
    Say whether a path (in matching form) asks for a sensitive file (see the list at the top).

    The path is taken apart at "/" into segments: "/app/.git/config" is
    "", "app", ".git" and "config". Matching whole segments keeps
    "/blog/my.env-notes" or "/backup-policy.html" from counting.
    """
    segments = path_key.split("/")
    last = segments[-1]

    for position, segment in enumerate(segments):
        if segment == ".env" or segment.startswith(".env."):
            return True
        is_last = position == len(segments) - 1
        if segment in SENSITIVE_FOLDERS and not is_last:
            return True
        if segment == ".aws" and not is_last and segments[position + 1] == "credentials":
            return True

    if last in SENSITIVE_FILE_NAMES:
        return True
    for ending in WP_CONFIG_BACKUP_ENDINGS:
        if last == WP_CONFIG_NAME + ending:
            return True
    for name in BACKUP_NAMES:
        for ending in BACKUP_ENDINGS:
            if last == name + ending:
                return True
    return False


def was_sent(event: dict) -> bool:
    """Say whether a request was answered 200 with something in it: a size above 0 ("-" is nothing)."""
    return event["status_code"] == 200 and event["size"] is not None and event["size"] > 0


def sensitive_file_candidates(events_by_ip: dict, groups: detection.EventGroups) -> list[dict]:
    """
    Sensitive File Request: one source asked for a file that holds secrets, such as /.env or /.git/config.

    One request is enough; no visitor asks for these. One finding per
    source. HIGH when any of them was answered 200 with something in it:
    the file may have been handed over. Otherwise MEDIUM from outside and
    HIGH from an internal address, like other probing.

    The count is the number of such requests; the sentence counts the
    different paths.
    """
    candidates = []
    for ip, events in events_by_ip.items():
        requests = [event for event in events if is_sensitive_path(matching_form(event["path"]))]
        if not requests:
            continue

        paths = first_of_each_path(requests)
        answered_200 = first_of_each_path([event for event in requests if was_sent(event)])
        details = (
            f"Requested {detection.plural(len(paths), 'sensitive path')} "
            f"({', '.join(paths[:SENSITIVE_PATHS_IN_DETAILS])}); "
        )
        if answered_200:
            # The same way as the paths before: the first five, nothing behind them.
            details += f"{len(answered_200)} answered 200: {', '.join(answered_200[:SENSITIVE_PATHS_IN_DETAILS])}"
            severity = "HIGH"
        else:
            details += "none was answered 200"
            severity = detection.probing_severity(groups.context_by_ip[ip])

        candidates.append(detection.make_candidate(
            rule="Sensitive File Request",
            subject=ip,
            subject_kind="ip",
            count=len(requests),
            threshold=1,
            fired=True,
            severity=severity,
            details=details,
            events=requests,
            extras={"paths": paths[:detection.LIST_LIMIT], "answered_200": answered_200[:detection.LIST_LIMIT]},
        ))
    return candidates


# === Scanner Tool Seen ===
def scanner_tools_in(user_agent: str) -> list[str]:
    """Return the entries of SCANNER_TOOLS that a user agent names, in any letter case."""
    agent = user_agent.lower()
    return [tool for tool in SCANNER_TOOLS if tool in agent]


def scanner_tool_candidates(events_by_ip: dict, groups: detection.EventGroups) -> list[dict]:
    """
    Scanner Tool Seen: the user agent of a request names a scanning tool, such as sqlmap or nikto.

    One request is enough. One finding per source; the count is the number
    of such requests. MEDIUM from outside, HIGH from an internal address.
    Easy to avoid by changing the user agent: see SCANNER_TOOLS.
    """
    candidates = []
    for ip, events in events_by_ip.items():
        requests = []
        tools = set()
        for event in events:
            found = scanner_tools_in(event["user_agent"])
            if found:
                requests.append(event)
                tools.update(found)
        if not requests:
            continue

        names = sorted(tools)
        candidates.append(detection.make_candidate(
            rule="Scanner Tool Seen",
            subject=ip,
            subject_kind="ip",
            count=len(requests),
            threshold=1,
            fired=True,
            severity=detection.probing_severity(groups.context_by_ip[ip]),
            details=(
                f"User agent names a scanning tool ({', '.join(names)}) "
                f"on {detection.plural(len(requests), 'request')}"
            ),
            events=requests,
            extras={"tools": names},
        ))
    return candidates


# === All web rules ===
def web_candidates(
    web_events: list[dict],
    groups: detection.EventGroups,
    thresholds: detection.Thresholds,
    web_login_paths: tuple | list = (),
) -> list[dict]:
    """
    Run every web rule and return all their candidates in one list.

    web_events are the events of the kind "web" (see
    detection.events_of_kind). groups is the grouping of the whole log
    (detection.group_events): its context_by_ip gives the label of each
    source for the severities. web_login_paths are the extra login pages of
    --web-login-path.
    """
    table = login_path_table(web_login_paths)
    events_by_ip = web_events_by_ip(web_events)
    candidates = []
    candidates += web_login_success_candidates(events_by_ip, table, thresholds)
    candidates += web_login_brute_force_candidates(events_by_ip, table, thresholds)
    candidates += sensitive_file_candidates(events_by_ip, groups)
    candidates += web_scanning_candidates(events_by_ip, groups, thresholds)
    candidates += scanner_tool_candidates(events_by_ip, groups)
    return candidates
