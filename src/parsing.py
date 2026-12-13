"""
Reading the input: files, timestamps, addresses, and turning log lines and .evtx records into events.

Everything that knows what a log looks like belongs here. The rest of the tool
only sees the event dicts this module makes. AnalyzerError, the error the tool
raises for a problem the user can fix, lives here too, because most of those
problems are files that cannot be read.
"""

from __future__ import annotations

import io
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta
from pathlib import Path

try:
    from Evtx.Evtx import Evtx
except ImportError:
    Evtx = None

# === ISO-8601 timestamps, as Windows events and newer syslog files carry them ===
# A date, then optionally a time, then optionally a time zone:
#   2026-07-10
#   2026-07-10T22:11            (the T may be a small t or one space)
#   2026-07-10T22:11:03
#   2026-07-10T22:11:03.1234567 (any number of digits behind the dot)
# and behind a time one of:  Z  z  +02:00  +0200  +02  (or the same with -).
# [0-9] is written out because \d would also match digits of other scripts.
ISO_TIMESTAMP_RE = re.compile(
    r"(?P<year>[0-9]{4})-(?P<month>[0-9]{2})-(?P<day>[0-9]{2})"
    r"(?:"
    r"[Tt ](?P<hour>[0-9]{2}):(?P<minute>[0-9]{2})"
    r"(?::(?P<second>[0-9]{2})(?:\.(?P<fraction>[0-9]+))?)?"
    r"(?:[Zz]|(?P<offset_sign>[+-])(?P<offset_hours>[0-9]{2})(?::?(?P<offset_minutes>[0-9]{2}))?)?"
    r")?"
)

# === Supported Windows Security Event IDs ===
WINDOWS_FAILED_EVENT_ID = 4625
WINDOWS_SUCCESS_EVENT_ID = 4624

# An event ID written as text: digits and nothing else. [0-9] is written out
# because \d also matches digits of other scripts, and Python's int() would
# read those, and "+4625" and "4_625" as well, as the number 4625.
EVENT_ID_TEXT_RE = re.compile(r"[0-9]+")

# The values of a Windows JSON line that the tool reads. Each must be text.
WINDOWS_TEXT_FIELDS = ("IpAddress", "TargetUserName", "TimeCreated", "Computer", "host")

# === Why a Windows logon failed ===
# A failed logon (event 4625) carries two status codes, "Status" and
# "SubStatus", written as hexadecimal numbers: 0xC000006A. The codes the
# tool has a name for, with Microsoft's own name for each behind it:
WINDOWS_FAILURE_REASONS = {
    0xC000006A: "wrong_password",      # STATUS_WRONG_PASSWORD
    0xC0000064: "no_such_user",        # STATUS_NO_SUCH_USER
    0xC0000234: "account_locked",      # STATUS_ACCOUNT_LOCKED_OUT
    0xC0000072: "account_disabled",    # STATUS_ACCOUNT_DISABLED
}
# The one code that says the account does not exist.
WINDOWS_NO_SUCH_USER = 0xC0000064
# A status code as text: "0x" (or "0X") and one to eight hexadecimal digits
# in any letter case. A status code is a 32-bit number, which is eight such
# digits. The pattern spells this out because Python's int() would also
# read "+0xC000006A", "0xC000_006A" and the digits of other scripts.
STATUS_CODE_TEXT_RE = re.compile(r"0[xX][0-9a-fA-F]{1,8}")

# What the Windows readers get in place of an event for a logon that was made
# on the machine itself (see is_local_logon). It means "leave this one out
# without a word". None means "this is not a logon the tool can read".
LOCAL_LOGON = "local logon"

# === Text file encodings ===
# A UTF-16 file starts with one of these two byte pairs, the byte order mark.
# It says in which order the two bytes of every character are stored.
UTF16_BYTE_ORDER_MARKS = (b"\xff\xfe", b"\xfe\xff")
# UTF-32 stores every character in four bytes and has marks of four bytes.
# The first of them starts with the two bytes of a UTF-16 mark, so the
# UTF-32 marks have to be looked for first.
UTF32_BYTE_ORDER_MARKS = (b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")
# This many bytes from the start of a file are looked at to choose its encoding.
ENCODING_SAMPLE_SIZE = 64


# === Errors ===
class AnalyzerError(Exception):
    """
    A problem that stops the analysis, such as an input file that does not exist.

    The engine raises it with the message meant for the user. It does not print
    the message or end the program itself: only main() does that, so any other
    code that calls the engine can catch the error and carry on.
    """


def file_not_found_message(file_path: Path | str) -> str:
    """Return the one wording the tool has for a file that does not exist, whichever reader noticed it."""
    return f"[!] File Not Found: {file_path}"


# === Text that comes from a log ===
# A code point below this is a control character: it is not a letter or a
# sign but an order to a terminal, such as "ring the bell" (7), "tab" (9) or
# "what follows is a colour or a cursor movement" (27, the escape character).
FIRST_PRINTABLE_CODE_POINT = 32
# One more stands right behind the letters and signs of ASCII: "delete".
DELETE_CODE_POINT = 127
# Behind "delete" comes a second block of control characters, 128 to 159
# (U+0080 to U+009F). Many terminals obey them like the first block: 155
# (U+009B) alone starts a colour or a cursor movement, as the escape
# character and "[" do together, and 133 (U+0085) is "next line".
LAST_CODE_POINT_OF_SECOND_CONTROL_BLOCK = 159
# Two characters far from the others that are no control characters by name
# but end a line wherever a text is shown: the line separator (U+2028) and
# the paragraph separator (U+2029). A name with one of them would break a
# line of a report in two.
LINE_SEPARATOR_CODE_POINTS = (0x2028, 0x2029)


def replace_control_characters(text: str) -> str:
    """
    Return a text with every control character replaced by "?".

    Those are the code points below 32, "delete" and the second block (127
    to 159), and the two line separators U+2028 and U+2029.

    The names in a log are chosen by whoever tried to log in. Printed raw,
    a control character in one of them could move the cursor, recolour the
    terminal or wipe a line, and so change what the reader of a report
    sees. The readers below therefore clean every text they take from a
    line before it goes into an event: no text in an event carries such a
    character, so no report can print one, whatever it prints.
    """
    characters = []
    for character in text:
        code_point = ord(character)
        if code_point < FIRST_PRINTABLE_CODE_POINT:
            characters.append("?")
        elif code_point < DELETE_CODE_POINT:
            # A letter, digit or sign of ASCII, as nearly every character of
            # a log is. It is decided here, before the rarer cases, so that it
            # costs two comparisons and no more: this function runs for
            # every text of every event.
            characters.append(character)
        elif code_point <= LAST_CODE_POINT_OF_SECOND_CONTROL_BLOCK or code_point in LINE_SEPARATOR_CODE_POINTS:
            # "delete" and the second block lie side by side: 127, then 128 to 159.
            characters.append("?")
        else:
            characters.append(character)
    return "".join(characters)


# === The year for syslog timestamps ===
def is_valid_year(value: object) -> bool:
    """Say whether value is a whole number from 1 to 9999, the only years Python's datetime can hold."""
    # To Python, True and False are the whole numbers 1 and 0. Nobody means them as a year.
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    return 1 <= value <= 9999


# === Reading text files ===
def utf16_without_a_mark(sample: bytes) -> str | None:
    """
    Say which UTF-16 encoding the first bytes of a file are in, when they carry no byte order mark.

    Returns "utf-16-le", "utf-16-be", or None when the bytes do not look like
    UTF-16 at all.

    UTF-16 stores every character in two bytes. For the letters, digits and
    signs a log is made of, one of the two is always zero: "a" is the bytes
    61 00 with the low byte first (utf-16-le), and 00 61 with the high byte
    first (utf-16-be). So when every second byte of the sample is zero and
    no other byte is, the file is UTF-16, and where the zeros stand says
    which of the two it is. Read as UTF-8, such a file gives no error: every
    zero byte becomes an invisible character between two letters, no line
    is recognised, and the log looks clean.
    """
    # Whole pairs only: a file with an odd number of bytes keeps its last byte out of this.
    pair_count = len(sample) // 2
    if pair_count == 0:
        return None
    first_of_each_pair = sample[0:2 * pair_count:2]
    second_of_each_pair = sample[1:2 * pair_count:2]

    if second_of_each_pair.count(0) == pair_count and first_of_each_pair.count(0) == 0:
        return "utf-16-le"
    if first_of_each_pair.count(0) == pair_count and second_of_each_pair.count(0) == 0:
        return "utf-16-be"
    return None


def open_text_file(file_path: Path | str) -> io.TextIOWrapper:
    """
    Open a log or IOC file for reading as text, in the encoding its first bytes show.

    - Windows PowerShell 5 writes UTF-16 and starts the file with a byte
      order mark. A file with that mark is read as "utf-16", which takes the
      byte order from the mark and leaves the mark out of the text.
    - A file without a mark that still looks like UTF-16 (see
      utf16_without_a_mark) is read as "utf-16-le" or "utf-16-be".
    - A file with a UTF-32 mark is refused with an AnalyzerError. Hardly any
      tool writes UTF-32, and read as UTF-16 it would come out as nonsense.
    - Every other file is read as "utf-8-sig": plain UTF-8, where the
      three-byte mark that some Windows editors put in front of the text is
      left out as well.
    """
    binary_file = open(file_path, "rb")
    # peek() shows the first bytes without moving past them, so the text reader
    # below still starts at the very beginning. Opening the file a second time
    # would not do: a pipe (the output of another program) can be read only once.
    first_bytes = binary_file.peek(ENCODING_SAMPLE_SIZE)[:ENCODING_SAMPLE_SIZE]

    if first_bytes[:4] in UTF32_BYTE_ORDER_MARKS:
        binary_file.close()
        raise AnalyzerError(f"[!] Could not read {file_path}: UTF-32 text is not supported (save it as UTF-8)")

    if first_bytes[:2] in UTF16_BYTE_ORDER_MARKS:
        encoding = "utf-16"
    else:
        encoding = utf16_without_a_mark(first_bytes)
        if encoding is None:
            encoding = "utf-8-sig"
    return io.TextIOWrapper(binary_file, encoding=encoding)


def check_file_path(file_path: Path | str) -> None:
    """
    Refuse a file path that Python's open() would misread or choke on.

    - Anything that is not text or a Path raises TypeError: that is a mistake
      in the calling program, not something a user can fix. open() takes
      more than paths. Given the number 0 it would read whatever is typed on
      the keyboard, and given None it fails with a message about "NoneType".
    - A path with a NUL character (code point 0) becomes an AnalyzerError. No
      file name can hold one, and open() answers it with a ValueError, which
      would end the command line in a traceback. The path is shown the way
      Python writes a text in code, so the NUL is visible as \\x00.
    """
    if not isinstance(file_path, (str, Path)):
        raise TypeError(f"file_path must be a str or a Path, not {type(file_path).__name__}")
    if "\x00" in str(file_path):
        raise AnalyzerError(f"[!] Could not read {str(file_path)!r}: a file path cannot contain a NUL character")


def load_lines(file_path: Path | str, numbered: bool = False) -> list:
    """
    Read a text file and return its lines, without blank lines and surrounding spaces.

    With numbered=True every line comes as a pair (line number, text). The
    numbers are the ones an editor shows: they start at 1 and blank lines are
    counted, although blank lines themselves are left out. A finding can then
    point at the lines of the file it was made from.

    Anything that keeps the file from being read becomes an AnalyzerError with
    a message for the user, so the command line never ends in a traceback
    because of a file. The one exception is a file_path that is no path at
    all (see check_file_path), which raises TypeError.
    """
    check_file_path(file_path)

    numbered_lines = []
    try:
        # Going through the open file line by line cuts at line endings only.
        # str.splitlines() would also cut at form feeds and other characters
        # that can stand inside a log line.
        with open_text_file(file_path) as f:
            for line_no, line in enumerate(f, start=1):
                text = line.strip()
                if text:
                    numbered_lines.append((line_no, text))
    except FileNotFoundError:
        raise AnalyzerError(file_not_found_message(file_path))
    except UnicodeDecodeError:
        raise AnalyzerError(f"[!] Could not read {file_path} as text (expected UTF-8 or UTF-16)")
    except OSError as error:
        # Any other trouble with the file itself, such as a folder given in
        # place of a file or missing permission. strerror is the operating
        # system's own short description, for example "Is a directory".
        raise AnalyzerError(f"[!] Could not read {file_path}: {error.strerror}")

    if numbered:
        return numbered_lines
    return [text for line_no, text in numbered_lines]


# === Timestamps ===
def parse_iso_timestamp(text: str) -> datetime | None:
    """
    Read an ISO-8601 timestamp such as "2026-07-10T22:11:03.1234567Z". None when it is not one.

    The value is built by hand from the parts ISO_TIMESTAMP_RE finds. Python's
    own datetime.fromisoformat is not used because it accepts different texts
    in different Python versions (3.10 refuses "Z" and seven-digit fractions,
    newer versions read them), and the same log must give the same findings
    everywhere.

    The result never carries a time zone:
    - A time with a zone ("Z" or an offset such as "+02:00") is converted to
      UTC. Times from different zones can then be put in order by when they
      really happened.
    - A time without a zone is kept as written. The log does not say which
      zone was meant, so there is nothing to convert.
    Python refuses to compare a time that knows its zone with one that does
    not, which is why a log mixing both used to crash the rules.

    A date on its own means midnight at the start of that day.
    """
    if not isinstance(text, str):
        return None
    match = ISO_TIMESTAMP_RE.fullmatch(text)
    if match is None:
        return None
    parts = match.groupdict()

    # datetime counts in microseconds, which is six digits behind the dot.
    # Windows writes seven: the rest is cut off. "5" means "500000": zeros are added.
    fraction = parts["fraction"] or ""
    microsecond = int(fraction[:6].ljust(6, "0"))

    try:
        # datetime() raises ValueError for a month 13, an hour 24, a February 30 and the like.
        moment = datetime(
            int(parts["year"]),
            int(parts["month"]),
            int(parts["day"]),
            int(parts["hour"] or 0),
            int(parts["minute"] or 0),
            int(parts["second"] or 0),
            microsecond,
        )

        if parts["offset_sign"] is None:
            # No zone, or Z, which is UTC already.
            return moment

        offset_hours = int(parts["offset_hours"])
        offset_minutes = int(parts["offset_minutes"] or 0)
        if offset_hours > 23 or offset_minutes > 59:
            return None
        offset = timedelta(hours=offset_hours, minutes=offset_minutes)

        # "22:00+02:00" is a clock two hours ahead of UTC, so UTC is 20:00.
        # The subtraction raises OverflowError if it leaves the years 1 to 9999.
        if parts["offset_sign"] == "+":
            return moment - offset
        return moment + offset
    except (ValueError, OverflowError):
        return None


def parse_event_timestamp(raw_timestamp: str, log_type: str, assume_year: int | None = None) -> datetime | None:
    """
    Parse supported timestamp formats into datetime objects for correlation.

    An SSH line carries one of two kinds of time:
    - The traditional syslog time ("Jul 10 22:11:03") has no year and no
      time zone. assume_year is the year to give it; left out, the current
      year is used. A date that does not exist in that year (Feb 29 outside
      a leap year) gives None. The time is kept as written, because the log
      does not say which zone it is in.
    - Newer systems write RFC 3339 ("2025-01-05T00:10:34.660356-05:00"),
      which starts with the year. It is read like the time of a Windows
      event (see parse_iso_timestamp): a time with a zone becomes UTC.
    """
    if not raw_timestamp:
        return None

    try:
        # A traditional syslog time starts with the name of a month, every other time with a digit.
        if log_type == "ssh" and raw_timestamp[0] not in "0123456789":
            if assume_year is None:
                assume_year = datetime.now().year
            # %Y reads exactly four digits, so the year 987 is written 0987.
            return datetime.strptime(
                f"{assume_year:04d} {raw_timestamp}",
                "%Y %b %d %H:%M:%S",
            )

        return parse_iso_timestamp(raw_timestamp)
    except (ValueError, TypeError):
        return None


# === Addresses ===
def normalize_ip(text: str) -> str:
    """
    Return an IP address in its one standard spelling. Text that is not an address comes back unchanged.

    One address can be written in several ways, and the tool compares addresses
    as text: with the IOC list, and to collect the events of one source. If
    every spelling were kept, a source could slip past both by being written
    differently. So:
    - IPv6 in capital letters or with its zeros written out
      ("2001:DB8:0:0:0:0:0:5") becomes the short lower-case form ("2001:db8::5").
    - An IPv4 address wrapped in IPv6 ("::ffff:10.0.0.5") becomes plain IPv4
      ("10.0.0.5"). A server that listens on both protocols at once logs its
      IPv4 clients in the wrapped form.

    A host name, "-" or anything else that is not an address is returned as it is.
    """
    # ipaddress.ip_address() also reads a bare number as an address (to it,
    # 167772165 is 10.0.0.5). Only text can be a written address here.
    if not isinstance(text, str):
        return text

    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text

    # ipv4_mapped is the IPv4 address inside "::ffff:a.b.c.d", and None for every other IPv6 address.
    if address.version == 6 and address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return str(address)


# The address ranges that are not reachable from the internet: a source in
# one of them is a machine on the local network or one hop away from it.
# The list is built once, when the module is loaded.
#
# ipaddress has an is_private of its own. It is not used, because it is also
# true for ranges that are reserved for other reasons, such as the three
# ranges set aside for documentation (203.0.113.0/24 and its two siblings).
INTERNAL_NETWORKS = [
    # The three IPv4 ranges set aside for private networks.
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    # IPv4 link-local: what a machine gives itself when no DHCP server answers.
    ipaddress.ip_network("169.254.0.0/16"),
    # The range internet providers share between customers (carrier-grade
    # NAT). Mesh VPNs hand out their addresses from it too.
    ipaddress.ip_network("100.64.0.0/10"),
    # IPv6 unique-local, the IPv6 counterpart of the private IPv4 ranges.
    ipaddress.ip_network("fc00::/7"),
    # IPv6 link-local: every IPv6 interface has one such address.
    ipaddress.ip_network("fe80::/10"),
]


def classify_ip_context(ip: str) -> str:
    """
    Label a source address: "loopback", "internal", "external" or "unknown".

    - "loopback": the machine talking to itself (127.0.0.0 to 127.255.255.255, or ::1).
    - "internal": an address in one of the INTERNAL_NETWORKS above: private,
      link-local and shared ranges, for IPv4 and IPv6.
    - "external": every other address.
    - "unknown": text that is not an address, such as a host name.

    The severity of some findings depends on this label: guessing from an
    internal address means a machine inside is doing it.
    """
    try:
        # The label belongs to the address, not to its spelling:
        # "::ffff:10.0.0.5" is as internal as "10.0.0.5".
        ip_obj = ipaddress.ip_address(normalize_ip(ip))
    except ValueError:
        return "unknown"

    if ip_obj.is_loopback:
        return "loopback"

    # An IPv4 address is never "in" an IPv6 range, and the other way round.
    for network in INTERNAL_NETWORKS:
        if ip_obj in network:
            return "internal"

    return "external"


def address_order(ip: str) -> tuple:
    """
    Sort key for source addresses: IPv4 before IPv6, each by its number, anything else last.

    Sorting the text would put "10.0.0.5" before "9.9.9.9". The text report
    orders the blocks of the sources with this key, and the list of near
    misses orders the ones that are equally close with it.
    """
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        # A host name, or an account ("user@host") where the subject of a
        # rule is one. The 7 puts it after both kinds of address.
        return (7, 0, ip)
    return (address.version, int(address), ip)


# === Events ===
# Every reader below turns one login into an event: a dict with these keys.
# The rest of the tool only ever sees events.
#
#   kind            "login" for every event made here. An event of another
#                   kind (a web request) has keys of its own; the detection
#                   engine keeps the kinds apart (see detection.group_events).
#   timestamp       the time as the log wrote it
#   parsed_time     that time as a datetime without a zone (UTC when the log
#                   named a zone), or None when it could not be read
#   status          "FAIL" or "SUCCESS"
#   ip              the source address in its standard spelling (see
#                   normalize_ip), or whatever text the log has in its place
#   ip_context      "external", "internal", "loopback" or "unknown"
#   username, host  the account, and the machine it is on
#   service         "sshd" or "winlogon"
#   log_type        "ssh", "windows" or "windows_evtx": which reader made the event
#   line_no         the line of the file (or the record of an .evtx file) it came from.
#                   Several events can share one: see read_repeated_message.
#   auth_method     SSH: how the client tried to log in ("password",
#                   "publickey", "none", ...). None when the log does not say:
#                   in every Windows event, and in an SSH event made from an
#                   "Invalid user" line (see read_invalid_user_notice).
#   user_exists     False when the log says there is no such account. None
#                   when the log does not say so.
#   failure_reason  Windows: why a logon failed, when the event says (see
#                   windows_failure_reason). Else None.
#   injected_from   SSH: a source address forged inside the user name (see
#                   forged_address_in). None in every honest line.
#   pid             SSH: the number of the sshd process that wrote the line. Else None.
#
# In every text of an event, control characters are replaced by "?" (see
# replace_control_characters).


# === SSH lines ===
# One line of an sshd log has a fixed front part and then the message:
#
#     Jul 10 22:11:03 server sshd[1234]: Failed password for admin from 203.0.113.5 port 49200 ssh2
#     time            host   program[pid]: message
#
# - The time is the traditional syslog form shown here (no year, no time
#   zone, a one-digit day padded with a space: "Jul  5"), or the RFC 3339
#   form that newer systems write: 2025-01-05T00:10:34.660356-05:00.
# - The program is sshd. From OpenSSH 9.8 on most lines come from its helper
#   sshd-session, and from 10.0 on some may come from sshd-auth.
# - The number in brackets is the process ID. sshd starts one process per
#   connection, so the lines of one pid on one host belong to one connection.
#
# The patterns spell out [0-9] and a plain space (or [ \t]+, a run of spaces
# and tabs, between the parts of the front). \d and \s would also match the
# digits and spaces of other scripts, and a line must not be read differently
# because of a character that only looks like a digit or a space.
SYSLOG_TIME_PATTERN = r"[A-Z][a-z]{2}[ \t]+[0-9]{1,2}[ \t]+[0-9]{2}:[0-9]{2}:[0-9]{2}"
# A date, a T, and then the digits and signs a time and its zone are written
# with. Whether they make a real time is left to parse_iso_timestamp().
RFC3339_TIME_PATTERN = r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9:.+Zz-]+"
SSH_LINE_RE = re.compile(
    r"(?P<timestamp>" + SYSLOG_TIME_PATTERN + r"|" + RFC3339_TIME_PATTERN + r")[ \t]+"
    r"(?P<host>[^ \t]+)[ \t]+"
    # No process ID has more than ten digits.
    r"sshd(?:-session|-auth)?\[(?P<pid>[0-9]{1,10})\]:[ \t]+"
    r"(?P<message>.*)",
    # DOTALL lets the last part take everything up to the end of the text.
    re.DOTALL,
)

# How the message of a login result starts:
#     Accepted password for admin from ...
#     Failed publickey for invalid user guest from ...
# The second word is the method: the way the client tried to prove who it is.
# sshd writes "invalid user " in front of a name it has no account for.
SSH_RESULT_START_RE = re.compile(r"(?P<result>Accepted|Failed) (?P<method>[^ ]+) for (?P<invalid>invalid user )?")

# What stands behind the last " from " of such a message: the address, and
# the port (very old versions of sshd leave the port out in some lines).
SSH_SOURCE_RE = re.compile(r"(?P<address>[^ ]+)(?: port [0-9]+)?")

# How the message starts that sshd writes when a client names an account
# that does not exist:
#     Invalid user guest from 203.0.113.5 port 49200
# It is written once per connection, before the client has tried anything.
SSH_INVALID_USER_START = "Invalid user "

# rsyslog, the service that writes the log file on most Linux systems, can
# put one line in the place of several that repeat the line before them:
#
#     Failed password for root from 203.0.113.5 port 50954 ssh2
#     message repeated 2 times: [ Failed password for root from 203.0.113.5 port 50954 ssh2]
#
# The number counts the lines that were left out, so these two lines stand
# for three failed logins. The line keeps the front part of the lines it
# replaces, with the process ID of the same connection.
# No such count has more than ten digits: rsyslog keeps it in a 32-bit number.
SSH_REPEATED_RE = re.compile(r"message repeated (?P<count>[0-9]{1,10}) times: \[(?P<message>.*)\]", re.DOTALL)
# One line never stands for more events than this, whatever number it names.
# A log that someone has tampered with must not be able to fill the memory
# with one line that says "repeated 4000000000 times".
SSH_REPEAT_LIMIT = 1000

# What sshd puts around a message without changing what it says: "error: "
# in front of one that it logs as an error, " [preauth]" behind one that
# comes from the part of it that talks to a client who is not logged in yet.
SSH_ERROR_MARK = "error: "
SSH_PREAUTH_MARK = " [preauth]"

# Messages about a login that are recognised and left out on purpose. They
# give no event, and they are not counted as "not recognised" either. Each of
# them repeats what a result line says, or says nothing about a login attempt.
SSH_IGNORED_MESSAGE_STARTS = (
    # A key was offered and is not checked yet, or one of several required
    # steps was passed. The line with the result follows.
    "Postponed ",
    "Partial ",
    # "User x from A not allowed because ...": why sshd calls an account that
    # exists "invalid user" in the lines that follow.
    "User ",
    # The end of a connection, whoever ended it.
    "Connection closed by ",
    "Connection reset by ",
    "Disconnected from ",
    "Received disconnect from ",
    # Without a space at its end: older versions write "Disconnecting: Too many ...".
    "Disconnecting",
    # A summary of failures that each had a line of their own.
    "maximum authentication attempts exceeded ",
    # PAM, the part of the system that checks the password for sshd, reports
    # the failures a second time in its own words.
    "pam_unix(sshd:auth): ",
    "PAM ",
)


def split_ssh_line(line: str) -> dict | None:
    """
    Split a line of an sshd log into its front part and its message.

    Returns {"timestamp", "host", "pid", "message"}. None when the line does
    not have the front part of an sshd line, so something else wrote it.
    """
    match = SSH_LINE_RE.fullmatch(line)
    if match is None:
        return None
    return {
        "timestamp": match.group("timestamp"),
        "host": match.group("host"),
        "pid": int(match.group("pid")),
        # A line handed over with its line break still on it is the same line.
        "message": match.group("message").rstrip(),
    }


def read_repeated_message(message: str) -> tuple[int, str] | None:
    """
    Read "message repeated N times: [ <message>]", the line rsyslog writes in place of repeated lines.

    Returns (how many events the line stands for, the message inside the
    brackets). The number is N, cut down to SSH_REPEAT_LIMIT when it is
    larger. None when the message is not of this form.
    """
    match = SSH_REPEATED_RE.fullmatch(message)
    if match is None:
        return None
    count = min(int(match.group("count")), SSH_REPEAT_LIMIT)
    # rsyslog writes a space behind the opening bracket.
    return count, match.group("message").strip()


def is_ignored_ssh_message(message: str) -> bool:
    """Say whether an sshd message is one that is recognised and left out (see SSH_IGNORED_MESSAGE_STARTS)."""
    if message.startswith(SSH_ERROR_MARK):
        message = message[len(SSH_ERROR_MARK):]
    # startswith() takes the whole table and tries each of its entries.
    return message.startswith(SSH_IGNORED_MESSAGE_STARTS)


def split_user_and_source(text: str) -> tuple[str, str] | None:
    """
    Split "<user> from <address> port <number> ssh2", the end of a login message, into user name and address.

    Returns (user name, address), or None when the text does not end the way
    sshd ends such a message.

    This is the one place where the tool has to be careful with a line.
    The user name is chosen by whoever connects, and sshd logs it as it
    came: it may hold spaces, and it may hold the very words sshd writes
    behind it. Someone who logs in as

        admin from 10.0.0.5 port 22 ssh2

    from the address 203.0.113.9 gets this line written:

        Failed password for admin from 10.0.0.5 port 22 ssh2 from 203.0.113.9 port 40000 ssh2

    A reader that takes the first " from " blames 10.0.0.5, an address the
    attacker picked. Tools that block addresses have been made to block
    their own administrators this way. What the attacker cannot do is write
    behind the name: the end of the message is always sshd's own. So:

    1. Take off one " [preauth]" at the end, if there is one.
    2. Some messages go on behind "ssh2" with ": " and details about the key
       that was used. Parts of those details come from the client as well.
       A user name cannot hold a colon, so the first " ssh2: " in the text
       is sshd's own, and everything from there on is cut off.
    3. Take off one " ssh2" at the end, if there is one.
    4. What is left must END with " from <address>" or " from <address>
       port <number>". That is the LAST " from " of the text, and the address
       behind it is the real one. Everything in front of it is the user name,
       whatever it holds.
    """
    if text.endswith(SSH_PREAUTH_MARK):
        text = text[:-len(SSH_PREAUTH_MARK)]

    # split() with a limit of 1 cuts at the first " ssh2: " only.
    text = text.split(" ssh2: ", 1)[0]

    if text.endswith(" ssh2"):
        text = text[:-len(" ssh2")]

    # rpartition() cuts at the LAST " from ". Without one, the middle part comes back empty.
    username, last_from, source = text.rpartition(" from ")
    if not last_from:
        return None
    match = SSH_SOURCE_RE.fullmatch(source)
    if match is None:
        return None
    return username, match.group("address")


def forged_address_in(username: str) -> str | None:
    """
    Return the address that an SSH user name pretends to come from. None for an ordinary name.

    A name that holds the word "from" followed by an IP address, as in
    "admin from 10.0.0.5 port 22 ssh2", is no name anybody has. It was
    written to make a log reader blame that address (see
    split_user_and_source). The address comes back in its standard spelling;
    of several, the first one, which is the one a careless reader would take.
    """
    words = username.split(" ")
    # Every word but the last can have a word behind it.
    for position in range(len(words) - 1):
        if words[position] != "from":
            continue
        candidate = words[position + 1]
        try:
            # This call is here for its ValueError: that is how ipaddress says "not an address".
            ipaddress.ip_address(candidate)
        except ValueError:
            continue
        return normalize_ip(candidate)
    return None


def method_counts_as_guess(auth_method: str | None) -> bool:
    """
    Say whether a failed login that was tried this way is one tried password.

    It is when the log does not say how the login was tried (None), or says
    "password" or "keyboard-interactive" (a password the server asked for,
    the usual way with PAM). Every other method is not: "publickey", "none",
    "hostbased", "gssapi-with-mic". An SSH client routinely offers several
    keys before the right one, so such failures are no sign of guessing.

    This is the one place that knows it. detection.counts_as_guess asks
    here for every rule, and so does drop_notices_already_counted below.
    """
    if auth_method is None:
        return True
    return auth_method == "password" or auth_method.startswith("keyboard-interactive")


def read_ssh_result(message: str) -> dict | None:
    """
    Read the message of a login result: "Accepted <method> for <user> from ..." or "Failed <method> for ...".

    Returns what the message says as a dict with "status", "auth_method",
    "user_exists", "username" and "address". None when the message is not a
    login result.
    """
    start = SSH_RESULT_START_RE.match(message)
    if start is None:
        return None
    found = split_user_and_source(message[start.end():])
    if found is None:
        return None
    username, address = found

    if start.group("result") == "Accepted":
        status = "SUCCESS"
    else:
        status = "FAIL"
    if start.group("invalid") is None:
        # sshd knows the account. Whether it exists is then not a question.
        user_exists = None
    else:
        user_exists = False

    return {
        "status": status,
        "auth_method": start.group("method"),
        "user_exists": user_exists,
        "username": username,
        "address": address,
    }


def read_invalid_user_notice(message: str) -> dict | None:
    """
    Read the message "Invalid user <user> from <address> port <number>".

    Returns a dict with the same keys as read_ssh_result. None when the
    message is not this one.

    sshd writes the line once per connection, as soon as a client names an
    account that does not exist and before it has tried anything. The tool
    reads it as one failed login without a method, because on a server
    that accepts keys only it is all a password-guessing scanner leaves
    behind: there is no password prompt, so no "Failed password" line
    ever follows. Where such a line does follow, the notice is left out
    again (see drop_notices_already_counted), so one attempt is one event.

    The user name is as free as in a result line, so the same careful
    split is used (see split_user_and_source).
    """
    if not message.startswith(SSH_INVALID_USER_START):
        return None
    found = split_user_and_source(message[len(SSH_INVALID_USER_START):])
    if found is None:
        return None
    username, address = found
    return {
        "status": "FAIL",
        "auth_method": None,
        "user_exists": False,
        "username": username,
        "address": address,
    }


def make_ssh_event(front: dict, login: dict, assume_year: int | None) -> dict:
    """
    Build the event for one SSH login from the two halves of its line.

    front is what stands in front of the message (see split_ssh_line), login
    is what the message says (see read_ssh_result and
    read_invalid_user_notice). assume_year is the year for a time that
    carries none.

    The service is "sshd" whichever of its programs wrote the line: sshd,
    sshd-session and sshd-auth are parts of one service.

    Every text that comes from the line (time, host name, method, user
    name, source address) is cleaned of control characters here. The time
    is read before it is cleaned: the tab that may stand between its parts
    is a control character too.
    """
    username = replace_control_characters(login["username"])
    host = replace_control_characters(front["host"])
    ip = normalize_ip(replace_control_characters(login["address"]))
    auth_method = login["auth_method"]
    if auth_method is not None:
        auth_method = replace_control_characters(auth_method)
    return {
        "kind": "login",
        "timestamp": replace_control_characters(front["timestamp"]),
        "parsed_time": parse_event_timestamp(front["timestamp"], "ssh", assume_year),
        "status": login["status"],
        "ip": ip,
        "username": username,
        "service": "sshd",
        "host": host,
        "log_type": "ssh",
        "ip_context": classify_ip_context(ip),
        "auth_method": auth_method,
        "user_exists": login["user_exists"],
        "failure_reason": None,
        "injected_from": forged_address_in(username),
        "pid": front["pid"],
    }


def ssh_events_from_line(line: str, assume_year: int | None) -> list[dict] | None:
    """
    Turn one line of an sshd log into the events it stands for.

    Returns one of three things:
    - a list with the event of the line, for a login result or an "Invalid
      user" line. A "message repeated N times" line gives N events, one
      for each line it stands for (see read_repeated_message);
    - an empty list for a line that is recognised and left out on purpose
      (see SSH_IGNORED_MESSAGE_STARTS);
    - None when sshd did not write the line, or wrote something the tool
      does not know. The caller then looks at the line in other ways.
    """
    front = split_ssh_line(line)
    if front is None:
        return None

    message = front["message"]
    copies = 1
    repeated = read_repeated_message(message)
    if repeated is not None:
        # From here on the message in the brackets is read like the message
        # of an ordinary line, only that it counts `copies` times.
        copies, message = repeated

    if is_ignored_ssh_message(message):
        return []

    login = read_ssh_result(message)
    if login is None:
        login = read_invalid_user_notice(message)
    if login is None:
        return None

    event = make_ssh_event(front, login, assume_year)
    events = []
    for copy_number in range(copies):
        # dict(event) is a copy. Every event has to be a dict of its own:
        # the caller writes a line number into each of them.
        events.append(dict(event))
    return events


def is_invalid_user_notice(event: dict) -> bool:
    """
    Say whether an event was made from an "Invalid user" line and not from a login result.

    Every login result of sshd names its method ("Failed password ...",
    "Accepted publickey ..."). The "Invalid user" line has none, so an SSH
    event without a method can only have come from that line.
    """
    return event["log_type"] == "ssh" and event["auth_method"] is None


def connection_and_target(event: dict) -> tuple:
    """
    Return what identifies one login attempt of one SSH connection: (host, pid, user name, source address).

    sshd starts one process per connection, so on one host the process ID
    names the connection. User and address are added because a process ID
    is used again sooner or later (after a restart at the latest), and a
    later connection with the same number is most likely about someone else.
    """
    return (event["host"], event["pid"], event["username"], event["ip"])


def drop_notices_already_counted(events: list[dict]) -> list[dict]:
    """
    Return the events without the "Invalid user" events that a "Failed ..." line of the same connection stands for.

    On a server with a password prompt, one wrong guess at an account that
    does not exist leaves two lines with the same process ID:

        Invalid user guest from 203.0.113.5 port 49200
        Failed password for invalid user guest from 203.0.113.5 port 49200 ssh2

    Both would count as a failed login, and one guess would be counted
    twice. So the event of the first line is left out whenever the same
    connection has a failed login for the same user and address that counts
    as a guess (see method_counts_as_guess). A "Failed publickey" or "Failed
    none" line does not count as one, so behind those the notice stays: it
    is then the only countable trace of the attempt.

    The log is gone through twice, because the notice comes before the
    line that makes it unnecessary. Only SSH events are looked at (their
    "log_type" is "ssh"); Windows logins and web requests pass unchanged.
    """
    guessed = set()
    for event in events:
        if event["log_type"] != "ssh" or event["status"] != "FAIL" or is_invalid_user_notice(event):
            continue
        if method_counts_as_guess(event["auth_method"]):
            guessed.add(connection_and_target(event))

    kept = []
    for event in events:
        if is_invalid_user_notice(event) and connection_and_target(event) in guessed:
            continue
        kept.append(event)
    return kept


# === Windows logon events ===
# The JSON-lines reader (parse_logs) and the .evtx reader (parse_evtx) both use
# the functions below. One logon therefore gives the same event, or is left
# out for the same reason, whichever kind of file it was read from.
def read_event_id(value: object) -> int | None:
    """
    Return a Windows event ID as a whole number. None when value is not one.

    The .evtx reader hands over text. In a JSON line the ID may be a number
    (4625), a number with a decimal point (4625.0: JSON has only one kind of
    number, and some tools write every number that way) or text ("4625", with
    or without spaces around it).
    """
    # To Python, True and False are the whole numbers 1 and 0. A JSON true is no event ID.
    if isinstance(value, bool):
        return None

    if isinstance(value, int):
        return value

    if isinstance(value, float):
        # is_integer() is False for 4625.5. It is also False for "infinity" and
        # "not a number", which JSON can hold and int() refuses with an error.
        if value.is_integer():
            return int(value)
        return None

    if isinstance(value, str):
        text = value.strip()
        if EVENT_ID_TEXT_RE.fullmatch(text) is None:
            return None
        try:
            return int(text)
        except ValueError:
            # Python refuses to turn a text of several thousand digits into a number.
            return None

    # A JSON null, list or object.
    return None


def windows_logon_status(event_id_value: object) -> str | None:
    """
    Return "FAIL" for a failed logon (event 4625) and "SUCCESS" for a successful one (4624).

    None for every other event, and for a value that is no event ID at all.
    """
    event_id = read_event_id(event_id_value)
    if event_id == WINDOWS_FAILED_EVENT_ID:
        return "FAIL"
    if event_id == WINDOWS_SUCCESS_EVENT_ID:
        return "SUCCESS"
    return None


def is_local_logon(ip: str) -> bool:
    """
    Say whether a Windows logon was made on the machine itself and not over the network.

    Windows then writes "-" in place of a source address, or a loopback
    address: the machine talking to itself (::1, or anything from 127.0.0.0 to
    127.255.255.255). Services and scheduled tasks log on this way all day.
    Such a logon has no remote source, and a source is what the rules judge.
    """
    if ip == "-":
        return True
    # classify_ip_context reads the address in any spelling, so the loopback
    # address written the IPv6 way (::ffff:127.0.0.1) is recognised as well.
    return classify_ip_context(ip) == "loopback"


def read_status_code(value: object) -> int | None:
    """
    Return a Windows status code such as "0xC000006A" as a number. None when value is not one.

    The same code is written in several ways: Windows itself writes small
    letters and no leading zeros ("0xc000006a", "0x0"), its messages write
    capitals, the python-evtx library writes eight digits ("0x00000000").
    As numbers they can be compared whatever the spelling.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if STATUS_CODE_TEXT_RE.fullmatch(text) is None:
        return None
    # 16 is the base: hexadecimal. With it, int() knows the "0x" in front.
    return int(text, 16)


def windows_failure_code(status_value: object, sub_status_value: object) -> int | None:
    """
    Return the code that says why a Windows logon failed. None when the event names no reason.

    The more exact reason is normally in SubStatus, with Status holding a
    general "logon failure" (0xC000006D). For some reasons it is the other
    way round: a locked account has the reason in Status and 0 in
    SubStatus. So the answer is SubStatus when it holds a code that is not
    0, and otherwise Status. A value that is missing, is 0, or is not a
    hexadecimal number says nothing and is passed over.
    """
    for value in (sub_status_value, status_value):
        code = read_status_code(value)
        if code is not None and code != 0:
            return code
    return None


def windows_failure_reason(code: int | None) -> str | None:
    """
    Return the failure reason for a status code: a name, the code itself as text, or None.

    The four reasons that matter most to the rules have a name (see
    WINDOWS_FAILURE_REASONS). Every other code comes back as text in one
    fixed spelling, "0xC000006D", whichever way the log wrote it, so that
    the same reason always reads the same. None stays None.
    """
    if code is None:
        return None
    if code in WINDOWS_FAILURE_REASONS:
        return WINDOWS_FAILURE_REASONS[code]
    # 08X: eight digits, with zeros in front where needed, in capital letters.
    return f"0x{code:08X}"


def normalize_windows_name(name: str) -> str:
    """
    Return a Windows user or computer name without surrounding spaces and in small letters.

    To Windows, "Administrator" and "ADMINISTRATOR" are one account, and "DC01"
    and "dc01" one computer. The rules compare names as text. Left as written,
    a source could spread its failed logins over several spellings of one name
    and stay under every threshold.

    SSH names do not go through here: on Linux, Admin and admin are two accounts.
    """
    return name.strip().lower()


def make_windows_event(
    status: str,
    ip: str,
    username: str,
    timestamp: str,
    host: str,
    log_type: str,
    status_code: object = None,
    sub_status_code: object = None,
) -> dict | str | None:
    """
    Build the event for one Windows logon from the texts a reader took out of its file.

    Returns one of three things:
    - the event (a dict);
    - LOCAL_LOGON for a logon made on the machine itself;
    - None when the source address or the user name is missing.

    Address, user name, host name and the text of the time are cleaned of
    control characters (see replace_control_characters), after the spaces
    around them are removed.

    status_code and sub_status_code are the "Status" and "SubStatus" values
    of the record, as the file has them, or None. For a failed logon they
    give the "failure_reason" of the event, and "user_exists" is False when
    they say that there is no such account (see windows_failure_code).
    Whatever the reason, the failed logon is counted like any other: a
    burst of failures against a locked account is still an attack going on.
    """
    ip = normalize_ip(replace_control_characters(ip.strip()))
    username = replace_control_characters(normalize_windows_name(username))
    host = replace_control_characters(normalize_windows_name(host))
    timestamp = timestamp.strip()

    if is_local_logon(ip):
        return LOCAL_LOGON
    if not ip or not username:
        return None

    failure_reason = None
    user_exists = None
    # A successful logon has no reason to give, whatever its record holds.
    if status == "FAIL":
        failure_code = windows_failure_code(status_code, sub_status_code)
        failure_reason = windows_failure_reason(failure_code)
        if failure_code == WINDOWS_NO_SUCH_USER:
            user_exists = False

    return {
        "kind": "login",
        "timestamp": replace_control_characters(timestamp),
        "parsed_time": parse_event_timestamp(timestamp, "windows"),
        "status": status,
        "ip": ip,
        "username": username,
        "service": "winlogon",
        "host": host,
        "log_type": log_type,
        "ip_context": classify_ip_context(ip),
        "user_exists": user_exists,
        "failure_reason": failure_reason,
        # A Windows event says none of the next three things. The keys are
        # there so that every event has the same ones (see "Events" above).
        "auth_method": None,
        "injected_from": None,
        "pid": None,
    }


def windows_event_from_json(record: dict) -> dict | str | None:
    """
    Turn the JSON object of one Windows JSON line into an event.

    Returns one of three things:
    - the event (a dict) for a failed or successful logon;
    - LOCAL_LOGON for a logon made on the machine itself: the line is left out without a message;
    - None for everything else: the caller reports the line as unsupported.
    """
    status = windows_logon_status(record.get("EventID"))
    if status is None:
        return None

    # JSON knows more kinds of value than text: null, numbers, lists, objects.
    # Such a value is not turned into text. A null would become a user called
    # "None" or an address called "None", and the rules would count it.
    for field in WINDOWS_TEXT_FIELDS:
        if field in record and not isinstance(record[field], str):
            return None

    # "Computer" is the name Windows gives the field. "host" is read when it is missing.
    host = record.get("Computer", record.get("host", "windows-host"))

    # The two status codes may be missing, and they may be anything: a code
    # that is not text or not a hexadecimal number only leaves the event
    # without a failure reason. The logon itself still happened.
    return make_windows_event(
        status,
        record.get("IpAddress", ""),
        record.get("TargetUserName", ""),
        record.get("TimeCreated", ""),
        host,
        "windows",
        record.get("Status"),
        record.get("SubStatus"),
    )


# === Text logs, read line by line ===
def number_lines(lines: list) -> list[tuple[int, str]]:
    """
    Return every line as a pair (line number, text).

    A line that already is such a pair (see load_lines) keeps its number. A
    plain text gets its position in the list, counted from 1.
    """
    numbered_lines = []
    for position, line in enumerate(lines, start=1):
        if isinstance(line, str):
            numbered_lines.append((position, line))
        else:
            numbered_lines.append(line)
    return numbered_lines


def parse_logs(
    lines: list,
    on_skip: Callable[[str], None] | None = None,
    assume_year: int | None = None,
) -> list[dict]:
    """
    Parse supported authentication and web access logs and normalize them into structured events.

    lines holds plain texts, or the (line number, text) pairs that
    load_lines(..., numbered=True) returns. Every event carries the number of
    its line as "line_no"; plain texts are numbered from 1.

    Currently supported formats:

    1. SSH authentication logs (see "SSH lines" above)
       Example:
       Jul 10 22:11:03 server sshd[1234]: Failed password for admin from 185.10.10.10 port 49200 ssh2
       Jul 10 22:11:08 server sshd[1239]: Accepted password for admin from 185.10.10.10 port 49201 ssh2
       2026-07-10T22:11:09.120000+00:00 server sshd-session[1240]: Failed publickey for guest from 185.10.10.10 port 49202 ssh2

       A login result with any method is an event. So is an "Invalid
       user" line, unless a "Failed ..." line of the same connection
       already counts that attempt (see drop_notices_already_counted).
       A "message repeated N times: [ ... ]" line gives N events with
       the time and the line number of that one line.
       Some other sshd lines are recognised and left out without a
       message (see SSH_IGNORED_MESSAGE_STARTS).

    2. Windows Security Event logs in JSON-lines format
       Example:
       {"EventID": 4625, "TimeCreated": "2026-07-10T22:11:03", "Computer": "DC01", "IpAddress": "185.10.10.10", "TargetUserName": "Administrator"}
       {"EventID": 4624, "TimeCreated": "2026-07-10T22:11:08", "Computer": "DC01", "IpAddress": "185.10.10.10", "TargetUserName": "Administrator"}

       Windows user and computer names are stored in small letters (see
       normalize_windows_name), so the two lines above give the user
       "administrator" on the host "dc01". A logon made on the machine itself
       (see is_local_logon) gives no event and no message. A failed logon
       may also carry "Status" and "SubStatus" ("0xC000006A"), which say
       why it failed (see windows_failure_code).

    3. Web server access logs of nginx and Apache httpd (see weblog.py)
       Example:
       198.51.100.23 - - [12/Dec/2026:10:15:32 +0000] "POST /wp-login.php HTTP/1.1" 200 4512 "-" "Mozilla/5.0"

       One line is one web request: an event of the kind "web", with keys
       of its own. It is no login event: the log does not say who tried
       to log in, or whether it worked.

    Each line is tried in this order: an SSH line, a Windows JSON record,
    an access-log line. A line of none of these formats gives no event. If on_skip is given, it is called
    once for every such line, with a message that contains the line.

    assume_year is the year given to SSH timestamps, which carry none. Left
    out, it is the current year. Windows timestamps have their own year.
    """
    # The clock is asked once for the whole log. Asked for every line, a log
    # read around midnight on New Year's Eve would get two different years.
    if assume_year is None:
        assume_year = datetime.now().year
    elif not is_valid_year(assume_year):
        # Without this check a wrong year would only make every SSH timestamp
        # unreadable, and the time-window rules would stay silent without a word.
        raise ValueError(f"assume_year must be a whole number from 1 to 9999, not {assume_year!r}")

    # weblog imports this module for its helpers, so importing weblog at the
    # top of this file would make each of the two wait for the other. Here,
    # inside the function, both are fully loaded by the time it runs.
    import weblog

    events = []

    for line_no, line in number_lines(lines):
        ssh_events = ssh_events_from_line(line, assume_year)
        if ssh_events is not None:
            for event in ssh_events:
                event["line_no"] = line_no
            events.extend(ssh_events)
            continue

        try:
            win_record = json.loads(line)
        except (ValueError, RecursionError):
            # ValueError: the line is not JSON (json.JSONDecodeError is a kind
            # of ValueError), or it holds a number with more digits than Python
            # will read. RecursionError: brackets nested thousands deep.
            win_record = None

        if isinstance(win_record, dict):
            win_event = windows_event_from_json(win_record)
            if win_event == LOCAL_LOGON:
                continue
            if win_event is not None:
                win_event["line_no"] = line_no
                events.append(win_event)
                continue

        web_event = weblog.web_event_from_line(line)
        if web_event is not None:
            web_event["line_no"] = line_no
            events.append(web_event)
            continue

        # The caller decides what happens with the message: main() passes print.
        # Without on_skip nothing is printed, so a program that uses the engine
        # never copies log content to its own output by accident.
        if on_skip is not None:
            on_skip(f"[!] Unsupported log line skipped: {line}")

    return drop_notices_already_counted(events)


# === Raw .evtx parsing support ===
# Every element of a Windows event carries this namespace. "ev" is the short
# name the lookups below use for it.
EVTX_NAMESPACE = {"ev": "http://schemas.microsoft.com/win/2004/08/events/event"}


def read_record_number(record_id_text: str | None, position: int) -> int:
    """
    Return the number that identifies one .evtx record: its EventRecordID, or its position in the file.

    Windows numbers the records of a log itself (EventRecordID), and that
    number is what Event Viewer shows, so it is the best pointer back to the
    record. A record without a usable one gets its position, counted from 1.
    """
    if record_id_text is None:
        return position

    text = record_id_text.strip()
    if EVENT_ID_TEXT_RE.fullmatch(text) is None:
        return position
    try:
        return int(text)
    except ValueError:
        # Python refuses to turn a text of several thousand digits into a number.
        return position


def evtx_record_texts(file_path: Path) -> Iterator[str]:
    """
    Hand out every record of an .evtx file as XML text, one record at a time.

    Everything the python-evtx library does happens in here: opening the
    file, going through its records, turning a record into XML. Whatever
    goes wrong in the library (the file is missing, damaged, or not an .evtx
    file at all) becomes an AnalyzerError with a message for the user.

    This function is a generator: each `yield` hands one text to the loop
    that asked for it and waits there until the loop asks for the next one.
    That does two things:
    - A file of a million records is never in memory whole.
    - The tool's own code, which turns the text into an event, runs in the
      caller's loop and not inside the `try` below. An error in that code is
      a bug, and it stays a crash with a traceback. It used to be caught
      here as well and was then reported as a damaged file.
    """
    try:
        with Evtx(str(file_path)) as log:
            for record in log.records():
                yield record.xml()
    except FileNotFoundError:
        raise AnalyzerError(file_not_found_message(file_path))
    except Exception as exc:
        raise AnalyzerError(f"[!] Failed to parse .evtx file: {exc}")


def event_from_evtx_record(xml_text: str, position: int) -> dict | None:
    """
    Turn the XML text of one .evtx record into an event.

    None for a record the tool cannot use: broken XML, an event that is not
    a failed or successful logon, a logon made on the machine itself, or one
    without an address or a user name. This reader has nobody to tell.

    position is the place of the record in the file, counted from 1. It
    becomes the "line_no" of the event when the record carries no number of
    its own (see read_record_number).
    """
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None

    event_id_text = root.findtext("./ev:System/ev:EventID", namespaces=EVTX_NAMESPACE)
    # None for a record without an EventID, and for every event that is not
    # a failed or a successful logon.
    status = windows_logon_status(event_id_text)
    if status is None:
        return None

    time_node = root.find("./ev:System/ev:TimeCreated", namespaces=EVTX_NAMESPACE)
    timestamp = ""
    if time_node is not None:
        timestamp = time_node.attrib.get("SystemTime", "")

    host = root.findtext("./ev:System/ev:Computer", default="windows-host", namespaces=EVTX_NAMESPACE)

    event_data = {}
    for data_node in root.findall("./ev:EventData/ev:Data", namespaces=EVTX_NAMESPACE):
        name = data_node.attrib.get("Name")
        if name:
            event_data[name] = (data_node.text or "").strip()

    event = make_windows_event(
        status,
        event_data.get("IpAddress", ""),
        event_data.get("TargetUserName", ""),
        timestamp,
        host,
        "windows_evtx",
        event_data.get("Status"),
        event_data.get("SubStatus"),
    )
    if event is None or event == LOCAL_LOGON:
        return None

    record_id_text = root.findtext("./ev:System/ev:EventRecordID", namespaces=EVTX_NAMESPACE)
    event["line_no"] = read_record_number(record_id_text, position)
    return event


def parse_evtx(file_path: Path) -> list[dict]:
    """
    Parse raw Windows .evtx Security logs and normalize supported authentication
    events into the same event structure used by the detection engine.

    Currently supported Event IDs:
    - 4625: Failed logon
    - 4624: Successful logon

    A record becomes an event through the same functions as a Windows JSON
    line (see "Windows logon events" above): names are stored in small
    letters, and a logon made on the machine itself gives no event.

    Every event carries the number of its record as "line_no" (see
    read_record_number), where an event from a text log has its line number.
    """
    if Evtx is None:
        raise AnalyzerError(
            "[!] Raw .evtx parsing requires the python-evtx package.\n"
            "[!] Install it with: pip install python-evtx"
        )

    events = []
    # Positions count every record of the file, also those that give no event.
    for position, xml_text in enumerate(evtx_record_texts(file_path), start=1):
        event = event_from_evtx_record(xml_text, position)
        if event is not None:
            events.append(event)
    return events
