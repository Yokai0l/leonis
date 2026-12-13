"""
Reading web server access logs: one line of nginx or Apache httpd becomes one web event.

nginx and Apache httpd write the same fields in the same order, the
"combined" format:

    198.51.100.23 - - [12/Dec/2026:10:15:32 +0000] "POST /wp-login.php HTTP/1.1" 200 4512 "https://shop.example.test/wp-login.php" "Mozilla/5.0 (X11; Linux x86_64)"
    address       identd user [time]         "request line"             status size "referer"                               "user agent"

The older "common" format is the same line without the last two fields.

Who wrote what matters here. The server writes the address, the time, the
status and the size. The client chooses the request line, the referer, the
user agent and the user name of HTTP basic authentication, and an attacker
can put anything into them, also text that looks like a status and a size.
So the line is taken apart from the left, one field after the other, and
the status and the size are taken by their POSITION behind the request
field. The client's text is never searched for them.

Inside a quoted field nginx writes a quote as \\x22 and Apache writes it as
\\". Neither ends the field, so a quote that is not escaped always ends it.

No regular expression is used on the quoted fields: they are walked one
character at a time, once. However long and strange a line is, reading it
takes time in proportion to its length.

parsing.parse_logs calls web_event_from_line for every line that is neither
an SSH line nor a Windows JSON record.
"""

from __future__ import annotations

import re
from datetime import datetime

import parsing

# === The time ===
# The month names an access log uses: always these twelve English
# abbreviations, whatever language the server is set to. Python's
# strptime("%b") reads month names in the language of the machine that runs
# the tool, so a German setting would not know "Dec". This table does not
# depend on any setting.
MONTH_NUMBERS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# The time between the brackets: "12/Dec/2026:10:15:32 +0000", always exactly
# 26 characters. [0-9] is written out because \d would also match the digits
# of other scripts. The pattern only ever sees these 26 characters.
ACCESS_TIME_LENGTH = 26
ACCESS_TIME_RE = re.compile(
    r"(?P<day>[0-9]{2})/(?P<month>[A-Za-z]{3})/(?P<year>[0-9]{4})"
    r":(?P<hour>[0-9]{2}):(?P<minute>[0-9]{2}):(?P<second>[0-9]{2})"
    r" (?P<zone>[+-][0-9]{4})"
)

# === The fields behind the request ===
# The status: three digits. Only 100 to 599 are status codes.
STATUS_RE = re.compile(r"[0-9]{3}")
LOWEST_STATUS = 100
HIGHEST_STATUS = 599
# The size in bytes, or "-" when nothing was sent. No real size has more
# than 20 digits (that is far beyond any disk), and Python refuses to turn
# a text of thousands of digits into a number.
SIZE_RE = re.compile(r"[0-9]{1,20}")
NO_SIZE = "-"

# === The request line ===
# "POST /wp-login.php HTTP/1.1": a method, a target and a protocol. A method
# is a short word of letters (GET, POST, HEAD, ...), the protocol HTTP/1.0,
# HTTP/1.1, HTTP/2.0 or the like. These patterns only see one word each.
METHOD_RE = re.compile(r"[A-Za-z]{1,20}")
PROTOCOL_RE = re.compile(r"HTTP/[0-9](?:\.[0-9])?")

# A web event has no host name of its own: the access log does not say
# which server wrote it. Every web event gets this one.
WEB_HOST = "web"


# === Taking a line apart ===
def cut_at_space(text: str) -> tuple[str, str] | None:
    """
    Return (the text up to the first space, the text behind that space).

    None when there is no space, or nothing in front of it: the field is
    then missing.
    """
    before, space, after = text.partition(" ")
    if not space or not before:
        return None
    return before, after


def read_quoted(text: str) -> tuple[str, str] | None:
    """
    Read one quoted field. text starts right behind its opening quote.

    Returns (the field as logged, the text behind its closing quote). None
    when the field has no closing quote.

    The field ends at the first quote that is not escaped. A backslash takes
    the next character with it, so \\" (Apache's way of writing a quote)
    does not end the field; \\x22 (nginx's way) holds no quote at all. Every
    character is looked at once, so a long line costs no more than its length.
    """
    position = 0
    while position < len(text):
        character = text[position]
        if character == "\\":
            # The backslash and the character behind it belong to the field.
            position += 2
            continue
        if character == '"':
            return text[:position], text[position + 1:]
        position += 1
    return None


def split_access_line(line: str) -> dict | None:
    """
    Take one access-log line apart into its fields, from the left. None when it is not an access-log line.

    Returns {"address", "remote_user", "time", "request", "status", "size",
    "referer", "user_agent"}, every value the text as logged ("referer" and
    "user_agent" are "" in the common format, which has neither).

    The steps, each of which must fit or the line is no access-log line:
    1. The address, the identd value and the user name: each the text up
       to the next space. A user name with a space in it makes step 2 fail,
       on purpose: such a line is not recognised rather than half read.
    2. "[", the 26 characters of the time, then '] "'.
    3. The request line, a quoted field (see read_quoted).
    4. A space, the status (three digits), a space, the size (digits or "-").
    5. The end of the line (common format), or a space, the quoted referer,
       a space, the quoted user agent and the end of the line.
    """
    fields = {}

    # Step 1.
    for name in ("address", "identd", "remote_user"):
        cut = cut_at_space(line)
        if cut is None:
            return None
        fields[name], line = cut

    # Step 2.
    time_end = 1 + ACCESS_TIME_LENGTH
    if not line.startswith("[") or line[time_end:time_end + 3] != '] "':
        return None
    fields["time"] = line[1:time_end]
    line = line[time_end + 3:]

    # Step 3.
    quoted = read_quoted(line)
    if quoted is None:
        return None
    fields["request"], line = quoted

    # Step 4. The status stands right behind the request field: it is found
    # by its place, never by searching.
    if not line.startswith(" ") or STATUS_RE.fullmatch(line[1:4]) is None:
        return None
    fields["status"] = line[1:4]
    line = line[4:]
    if not line.startswith(" "):
        return None
    size, space, line = line[1:].partition(" ")
    if size != NO_SIZE and SIZE_RE.fullmatch(size) is None:
        return None
    fields["size"] = size

    # Step 5.
    if not space:
        # The line ends behind the size: the common format.
        fields["referer"] = ""
        fields["user_agent"] = ""
        return fields
    if not line.startswith('"'):
        return None
    quoted = read_quoted(line[1:])
    if quoted is None:
        return None
    fields["referer"], line = quoted
    if not line.startswith(' "'):
        return None
    quoted = read_quoted(line[2:])
    if quoted is None:
        return None
    fields["user_agent"], line = quoted
    if line != "":
        return None
    return fields


# === Reading the fields ===
def read_access_time(text: str) -> datetime | None:
    """
    Read the time of an access log, "12/Dec/2026:10:15:32 +0000". None when it is not one.

    The month comes from MONTH_NUMBERS. The rest is handed to
    parsing.parse_iso_timestamp as "2026-12-12T10:15:32+0000", so the zone is
    treated exactly as in every other time the tool reads: the time is
    converted to UTC and carries no zone. A web request and a Windows logon
    can then be put in order by when they really happened.
    """
    match = ACCESS_TIME_RE.fullmatch(text)
    if match is None:
        return None
    month = MONTH_NUMBERS.get(match.group("month"))
    if month is None:
        return None
    iso_text = (
        f"{match.group('year')}-{month:02d}-{match.group('day')}"
        f"T{match.group('hour')}:{match.group('minute')}:{match.group('second')}"
        f"{match.group('zone')}"
    )
    return parsing.parse_iso_timestamp(iso_text)


def read_status(text: str) -> int | None:
    """Return the status as a number. None when it is not a status code (100 to 599)."""
    status = int(text)
    if status < LOWEST_STATUS or status > HIGHEST_STATUS:
        return None
    return status


def read_size(text: str) -> int | None:
    """Return the size in bytes as a number. None for "-", which means nothing was sent."""
    if text == NO_SIZE:
        return None
    return int(text)


def read_request_line(request: str) -> tuple[str | None, str]:
    """
    Read the request line "METHOD target PROTOCOL". Returns (method in capitals, target).

    Scanners also send garbage: binary bytes, an empty request (logged as
    "-"), a line without a protocol. Such a request is still a request, and
    a 400 answer to it is evidence of scanning. It comes back as (None, the
    whole text), so the text is kept as the path.
    """
    # At most three parts are cut off; a fourth would mean spaces in the target.
    parts = request.split(" ", 3)
    if len(parts) == 3:
        method, target, protocol = parts
        # "GET  HTTP/1.1" (two spaces) also gives three parts, but an empty target.
        method_fits = METHOD_RE.fullmatch(method) is not None
        protocol_fits = PROTOCOL_RE.fullmatch(protocol) is not None
        if method_fits and target != "" and protocol_fits:
            return method.upper(), target
    return None, request


def split_target(target: str) -> tuple[str, str]:
    """Split a target into the path and the query: "/search?q=x" gives ("/search", "q=x"); no "?" gives (target, "")."""
    path, question_mark, query = target.partition("?")
    return path, query


# === The event ===
# A web event has these keys (a login event has others, see parsing.py):
#
#   kind            "web"
#   timestamp       the time as the log wrote it
#   parsed_time     that time in UTC, without a zone (never None: a line
#                   whose time cannot be read is not a web line)
#   ip, ip_context  the client address in its standard spelling and its
#                   label. A host name in its place is kept as text, "unknown".
#   host            "web": the log does not name the server
#   service         "http"
#   log_type        "web"
#   method          GET, POST, ... in capitals, or None for a request line
#                   that is not one (see read_request_line)
#   path, query     the target before and behind "?", as logged. For a
#                   request line that is not one: the whole text, and ""
#   status_code     the status as a number
#   size            the size in bytes, or None for "-"
#   referer, user_agent   as logged; "" in the common format
#   remote_user     the user name of HTTP basic authentication, or None for "-"
#   line_no         the line of the file (added by parsing.parse_logs)
#
# It has no "status", "username" or "auth_method": the log does not say
# who tried to log in, or whether it worked.
#
# Every text is cleaned of control characters (see
# parsing.replace_control_characters), as in every other event.
def make_web_event(fields: dict, parsed_time: datetime, status: int) -> dict:
    """Build the event for one web request from the fields of its line (see split_access_line)."""
    clean = parsing.replace_control_characters
    ip = parsing.normalize_ip(clean(fields["address"]))
    method, target = read_request_line(fields["request"])
    if method is None:
        # Not a request line: the whole text is kept as the path. A "?" in
        # it starts no query, since there is no target to split.
        path, query = target, ""
    else:
        path, query = split_target(target)

    remote_user = None
    if fields["remote_user"] != "-":
        remote_user = clean(fields["remote_user"])

    return {
        "kind": "web",
        "timestamp": clean(fields["time"]),
        "parsed_time": parsed_time,
        "ip": ip,
        "ip_context": parsing.classify_ip_context(ip),
        "host": WEB_HOST,
        "service": "http",
        "log_type": "web",
        "method": method,
        "path": clean(path),
        "query": clean(query),
        "status_code": status,
        "size": read_size(fields["size"]),
        "referer": clean(fields["referer"]),
        "user_agent": clean(fields["user_agent"]),
        "remote_user": remote_user,
    }


def web_event_from_line(line: str) -> dict | None:
    """
    Turn one line of an access log into a web event. None when the line is not one.

    A line is an access-log line only when every field fits (see
    split_access_line), its time can be read and its status is a status
    code. No line is recognised in part, so every web event has a time.
    """
    # A line handed over with its line break still on it is the same line.
    fields = split_access_line(line.rstrip())
    if fields is None:
        return None
    parsed_time = read_access_time(fields["time"])
    if parsed_time is None:
        return None
    status = read_status(fields["status"])
    if status is None:
        return None
    return make_web_event(fields, parsed_time, status)
