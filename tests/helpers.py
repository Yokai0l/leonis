"""
Shared pieces for the test suite. Every test file starts with `import helpers`.

What is in here:
- The tool's modules, imported by their own names: `parsing` (src/parsing.py),
  `weblog` (src/weblog.py), `detection` (src/detection.py), `webrules` (src/webrules.py), `reporting` (src/reporting.py), `selftest`
  (src/selftest.py), `banner` (src/banner.py) and `cli` (src/main.py, the command line). A test reaches each
  function through the module that owns it.
- Paths to the samples, the fixtures and the golden files.
- Line builders (`ssh_fail`, `ssh_ok`, `ssh_invalid_user`, `ssh_line`, `win_event`, `win_fail`, `win_ok`,
  `web_line`, `web_post`) that write one log line.
- `LEAP_DAY_BRUTE_FORCE_LINES`, five failures dated Feb 29, for tests that fix the year.
- `SPELLING_LOG_LINES` and `SPELLING_IOC_ENTRIES`, a log and an IOC list that write the
  same addresses in different ways.
- `run_cli`, which runs the real script in a new Python process,
  `run_cli_for_a_reader_that_left`, which does so with nobody reading its output,
  `run_cli_in_a_terminal`, which does so with one of its outputs going to a terminal,
  `run_cli_with_stdout_closed`, which does so with stdout closed by a shell, and
  `run_launcher`, which starts the tool through the file `leonis`.
- `why_opening_fails`, which asks the operating system for its own words for a failure.
- `write_temp_file`, which writes bytes to a file that is removed when the test ends.
- `SkipCounter`, an on_skip that only counts.
- `parse`, `detect`, `analyze_lines` and `flat_findings`, the one place where the tests
  call the engine, so a later change to the engine's functions is a change in one place here.

Run the tests from the leonis/ folder:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v

Before every commit, run them a second time with a Python 3.10 interpreter. If
python3.10 is not a command on your machine, write the full path of the
interpreter in its place (for example the one inside a conda environment):
    PYTHONDONTWRITEBYTECODE=1 python3.10 -B -m unittest discover -s tests -v
The tool promises to work on Python 3.10, and newer versions are more forgiving
in places. One known example: from 3.11 on, datetime.fromisoformat reads a time
that ends in "Z" by itself. Code that leans on that passes every test on a new
Python and fails only on 3.10, so a run on the newest Python alone proves nothing
about 3.10.
"""

import json
import os
import re
import select
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path

# Importing the engine must not leave a __pycache__ folder inside src/.
sys.dont_write_bytecode = True

# === Paths ===
TESTS_DIR = Path(__file__).resolve().parent
PROJECT_DIR = TESTS_DIR.parent
SRC_DIR = PROJECT_DIR / "src"
MAIN_SCRIPT = SRC_DIR / "main.py"
# The file that starts the tool under its own name (./leonis).
LAUNCHER = PROJECT_DIR / "leonis"
GOLDEN_DIR = TESTS_DIR / "golden"
FIXTURES_DIR = TESTS_DIR / "fixtures"

# === The tool's modules ===
sys.path.insert(0, str(SRC_DIR))

# The imports have to come after the sys.path lines. src/main.py is imported
# as `cli`, because "main" says little about what it holds: the command line.
import parsing  # noqa: E402
import weblog  # noqa: E402
import detection  # noqa: E402
import webrules  # noqa: E402
import reporting  # noqa: E402
import selftest  # noqa: E402
import banner  # noqa: E402
import main as cli  # noqa: E402

# parsing sets Evtx to None when python-evtx is missing. The tests that need
# "the library is not installed" are skipped when it is installed.
EVTX_LIBRARY_INSTALLED = parsing.Evtx is not None


# === Line builders ===
# Every test line is placed a number of seconds after BASE_TIME, so a test can
# say "five failures spanning exactly 300 seconds" without doing clock arithmetic.
BASE_TIME = datetime(2026, 7, 10, 8, 0, 0)
SECONDS_PER_DAY = 24 * 60 * 60


def at(seconds: float) -> datetime:
    """Return the moment `seconds` after BASE_TIME. A fraction such as 300.4 is allowed."""
    return BASE_TIME + timedelta(seconds=seconds)


def ssh_time(seconds: int) -> str:
    """
    Return a syslog timestamp such as 'Jul 10 08:00:05'.

    As in a real auth.log it has no year, and a one-digit day is padded with a
    space, not a zero: 'Jul  5 08:00:05'.
    """
    moment = at(seconds)
    return f"{moment.strftime('%b')} {moment.day:2d} {moment.strftime('%H:%M:%S')}"


def ssh_line(seconds: int, message: str, host: str = "server", pid: int = 1234, program: str = "sshd") -> str:
    """
    Build one line of an sshd log with any message.

    pid is the process ID: sshd has one process per connection, so two lines
    with the same host and pid belong to the same connection.
    """
    return f"{ssh_time(seconds)} {host} {program}[{pid}]: {message}"


def ssh_fail(seconds: int, ip: str, user: str, host: str = "server", invalid_user: bool = False) -> str:
    """Build one sshd 'Failed password' line."""
    prefix = "invalid user " if invalid_user else ""
    return (
        f"{ssh_time(seconds)} {host} sshd[1234]: "
        f"Failed password for {prefix}{user} from {ip} port 50000 ssh2"
    )


def ssh_invalid_user(seconds: int, ip: str, user: str, host: str = "server", pid: int = 1234) -> str:
    """
    Build the line sshd writes once per connection for an account that does not exist: 'Invalid user ...'.

    It becomes an event only when no 'Failed password' line of the same
    connection (same host and pid) counts the same attempt. ssh_fail writes
    pid 1234 too, so give this line another pid, or another user or
    address, when a test needs both kinds of line to be counted.
    """
    return ssh_line(seconds, f"Invalid user {user} from {ip} port 50000", host, pid)


def ssh_ok(seconds: int, ip: str, user: str, host: str = "server") -> str:
    """Build one sshd 'Accepted password' line."""
    return (
        f"{ssh_time(seconds)} {host} sshd[1234]: "
        f"Accepted password for {user} from {ip} port 50000 ssh2"
    )


def win_event(
    event_id: int,
    seconds: float,
    ip: str,
    user: str,
    host: str = "win01",
    status: str | None = None,
    sub_status: str | None = None,
) -> str:
    """
    Build one Windows Security event as a JSON line, with the keys the sample file uses.

    Windows times can carry a fraction of a second, which syslog times cannot:
    300.4 seconds gives "2026-07-10T08:05:00.400000".

    status and sub_status are the two codes that say why a logon failed
    ("0xC000006A"). Each is written into the line only when it is given.
    """
    record = {
        "EventID": event_id,
        "IpAddress": ip,
        "TargetUserName": user,
        "TimeCreated": at(seconds).isoformat(),
        "Computer": host,
    }
    if status is not None:
        record["Status"] = status
    if sub_status is not None:
        record["SubStatus"] = sub_status
    return json.dumps(record)


def win_fail(
    seconds: float,
    ip: str,
    user: str,
    host: str = "win01",
    status: str | None = None,
    sub_status: str | None = None,
) -> str:
    """Build one Windows failed logon (event 4625) as a JSON line, with its status codes when they are given."""
    return win_event(4625, seconds, ip, user, host, status, sub_status)


def win_ok(seconds: float, ip: str, user: str, host: str = "win01") -> str:
    """Build one Windows successful logon (event 4624) as a JSON line."""
    return win_event(4624, seconds, ip, user, host)


# The user agent of an ordinary browser, for web lines that are not about the user agent.
BROWSER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"

# Written out, so that the test lines never depend on the language setting of the machine.
MONTH_NAMES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def web_time(seconds: int) -> str:
    """Return the time of an access log, in UTC: '10/Jul/2026:08:00:05 +0000'."""
    moment = at(seconds)
    return moment.strftime("%d/") + MONTH_NAMES[moment.month - 1] + moment.strftime("/%Y:%H:%M:%S +0000")


def web_line(
    seconds: int,
    ip: str,
    target: str = "/",
    status: int = 200,
    method: str = "GET",
    size: str = "512",
    agent: str = BROWSER_AGENT,
    referer: str = "-",
) -> str:
    """
    Build one line of a web server access log in the combined format of nginx and Apache httpd.

    target is the path, with a query behind "?" if the test wants one. size
    is text, so that a test can write "-" (nothing was sent).
    """
    return (
        f'{ip} - - [{web_time(seconds)}] "{method} {target} HTTP/1.1" {status} {size} '
        f'"{referer}" "{agent}"'
    )


def web_post(seconds: int, ip: str, target: str = "/wp-login.php", status: int = 200, agent: str = BROWSER_AGENT) -> str:
    """Build one POST to a login page: answered 200 it looks like a failed login, answered 302 like a success."""
    return web_line(seconds, ip, target, status, method="POST", size="4512", agent=agent)


# Five failed logins for one user from one address within 40 seconds, dated
# Feb 29. That day exists in leap years only (2024 has it, 2025 has not), so
# whether these lines have a readable time depends on the year the tool assumes.
# Use them only in tests that fix that year (assume_year, or --year on the
# command line): with the current year they would pass or fail by the calendar.
LEAP_DAY_BRUTE_FORCE_LINES = [
    f"Feb 29 10:00:{second:02d} server sshd[1234]: Failed password for admin from 203.0.113.5 port 50000 ssh2"
    for second in (0, 10, 20, 30, 40)
]
LEAP_DAY_BRUTE_FORCE_FINDINGS = [
    ("203.0.113.5", "Brute Force", "HIGH",
     "5 failed logins against user 'admin' on host 'server' within 5 minutes"),
]


# A log and an IOC list that write the same three addresses in different ways,
# and a fourth source that is not on the list. The tool has to find all three:
# it compares addresses in one standard spelling, whatever the files use.
SPELLING_LOG_LINES = [
    ssh_ok(0, "::ffff:10.0.0.5", "admin"),      # 10.0.0.5 written the IPv6 way
    ssh_ok(10, "2001:DB8::5", "admin"),         # capital letters
    ssh_ok(20, "203.0.113.5", "admin"),
    ssh_ok(30, "198.51.100.23", "admin"),       # not on the list
]
SPELLING_IOC_ENTRIES = [
    "10.0.0.5",
    "2001:db8:0:0:0:0:0:5",                     # the zeros written out
    "::ffff:203.0.113.5",                       # 203.0.113.5 written the IPv6 way
]
# The details sentence names the entry as the list wrote it.
SPELLING_FINDINGS = [
    ("10.0.0.5", "IOC Match", "CRITICAL",
     "Address is on the IOC list (entry 10.0.0.5): 1 login event, 1 successful; hosts: server"),
    ("2001:db8::5", "IOC Match", "CRITICAL",
     "Address is on the IOC list (entry 2001:db8:0:0:0:0:0:5): 1 login event, 1 successful; hosts: server"),
    ("203.0.113.5", "IOC Match", "CRITICAL",
     "Address is on the IOC list (entry ::ffff:203.0.113.5): 1 login event, 1 successful; hosts: server"),
]


# === Calling the engine ===
def parse_quietly(lines: list) -> list:
    """
    Parse log lines with the engine; lines it cannot read are dropped without a word.

    No on_skip is passed, so the engine has nobody to tell about a skipped line
    and prints nothing. Use `parse` when every line is meant to become an event.

    SSH lines carry no year. They get the year of BASE_TIME, so that the times
    in a finding never depend on the day the tests are run.
    """
    return parsing.parse_logs(lines, assume_year=BASE_TIME.year)


def parse(lines: list) -> list:
    """
    Parse log lines with the engine and insist that every line became an event.

    Without this check a typo in a test line would be skipped by the parser,
    and a "this must not fire" test would pass for the wrong reason.
    """
    events = parse_quietly(lines)
    if len(events) != len(lines):
        raise AssertionError(
            f"the parser read {len(events)} of {len(lines)} test lines; "
            "every line of this test was meant to be a supported one"
        )
    return events


def analyze_lines(lines: list, ioc=None, **thresholds) -> dict:
    """
    Parse log lines and run the engine's rules on them. Returns the whole analysis.

    ioc holds the entries of an IOC list. Thresholds are given by name
    (bf_threshold=4); the ones left out keep their defaults.
    """
    return detection.analyze_events(parse(lines), ioc, detection.Thresholds(**thresholds))


def detect_events(events: list, ioc=None, **thresholds) -> dict:
    """Run the engine's rules on already parsed events. Returns the "ip_results" part of the analysis."""
    analysis = detection.analyze_events(events, ioc, detection.Thresholds(**thresholds))
    return analysis["ip_results"]


def detect(lines: list, ioc=None, **thresholds) -> dict:
    """
    Parse log lines and run the engine's rules on them.

    Returns the "ip_results" part of the analysis: {ip: {"ip_context", "max_severity", "findings"}}.
    """
    return detect_events(parse(lines), ioc, **thresholds)


def flat_findings(findings_by_ip: dict) -> list:
    """
    Turn a result into a list of (ip, type, severity, details) rows, in report order.

    The tests compare these four values and nothing else, so a finding may gain
    new fields later without every expected value having to change. The
    "account_results" of an analysis can be given as well; the first value of
    a row is then the account.
    """
    rows = []
    for ip, data in findings_by_ip.items():
        for finding in data["findings"]:
            rows.append((ip, finding["type"], finding["severity"], finding["details"]))
    return rows


# === What the operating system says ===
def why_opening_fails(path, mode: str) -> str:
    """
    Try to open `path` ("rb" to read it, "w" to write it) and return the system's reason for refusing.

    When a file cannot be read or written, the tool repeats the operating
    system's own short text in its message, for example "Is a directory" on
    macOS and Linux. The words differ from system to system, so the tests ask
    the system for them instead of writing them down.
    """
    try:
        with open(path, mode):
            pass
    except OSError as error:
        return error.strerror
    raise AssertionError(f"opening {path} was expected to fail, and it worked")


# === Temporary files ===
def write_temp_file(test, content: bytes) -> Path:
    """Write bytes to a file in a temporary folder that is removed when the test ends."""
    folder = tempfile.TemporaryDirectory()
    test.addCleanup(folder.cleanup)
    path = Path(folder.name) / "input.txt"
    path.write_bytes(content)
    return path


# === A caller's on_skip ===
class SkipCounter:
    """
    A caller's on_skip that keeps no text and only counts, as a web API would.

    len() of it is the count, so Python treats it as "false" while the count is
    0. The engine must test `on_skip is not None`, not `if on_skip`, or this
    counter would never be called at all.
    """

    def __init__(self):
        """Start at zero."""
        self.count = 0

    def __call__(self, message: str) -> None:
        """Count one skipped line; the message itself is thrown away."""
        self.count += 1

    def __len__(self) -> int:
        """Return how many lines were skipped so far."""
        return self.count


# === Running the real command line ===
def cli_environment(output_encoding: str = "utf-8") -> dict:
    """Return the environment variables the command line is run with in the tests."""
    environment = dict(os.environ)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    # A fixed output encoding, so the captured text does not depend on the terminal's locale.
    environment["PYTHONIOENCODING"] = output_encoding
    # No colours. From Python 3.14 on the help page is coloured when the shell
    # asks for it (FORCE_COLOR), and the colour codes would be in the captured text.
    environment["PYTHON_COLORS"] = "0"
    return environment


def run_cli(args: list, cwd=None, output_encoding: str = "utf-8") -> tuple:
    """
    Run `python src/main.py <args>` in a new process and return (exit code, stdout, stderr).

    The working folder is leonis/ unless `cwd` is given, so relative paths
    such as sample_logs/auth.log work exactly as they do for a person at a shell.
    The interpreter is the one running the tests, so the suite checks whichever
    Python version it is started with.

    output_encoding is the encoding the process writes its output in. A test
    passes "ascii" to see what happens where the output cannot hold every character.
    """
    completed = subprocess.run(
        [sys.executable, "-B", str(MAIN_SCRIPT)] + list(args),
        cwd=str(cwd) if cwd is not None else str(PROJECT_DIR),
        env=cli_environment(output_encoding),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=120,
    )
    # Decoded by hand (not text=True) so line endings arrive exactly as the script wrote them.
    return (
        completed.returncode,
        completed.stdout.decode("utf-8"),
        completed.stderr.decode("utf-8"),
    )


def run_cli_for_a_reader_that_left(args: list, script=None) -> tuple:
    """
    Run `python src/main.py <args>` with its output going into a pipe nobody reads. Returns (exit code, stderr).

    This is what the tool meets in `python3 src/main.py ... | head -1` once
    head has seen its line and ended. Here the reading end of the pipe is
    closed before the tool starts, so its first write already fails,
    whatever the size of the report.

    script is the file that is started; main.py unless a test passes the launcher.
    """
    read_end, write_end = os.pipe()
    os.close(read_end)
    try:
        completed = subprocess.run(
            [sys.executable, "-B", str(script if script is not None else MAIN_SCRIPT)] + list(args),
            cwd=str(PROJECT_DIR),
            env=cli_environment(),
            stdin=subprocess.DEVNULL,
            stdout=write_end,
            stderr=subprocess.PIPE,
            timeout=120,
        )
    finally:
        os.close(write_end)
    return completed.returncode, completed.stderr.decode("utf-8")


# A pseudo-terminal is something Unix offers (Linux, macOS). Windows has none
# that Python's standard library can open, so the tests that need one are
# skipped there.
TERMINAL_AVAILABLE = hasattr(os, "openpty")

# How long a run in a pseudo-terminal may take before the test gives up, as in run_cli.
TERMINAL_RUN_SECONDS = 120


def read_terminal_until_the_script_ends(test_end: int, process: subprocess.Popen) -> bytes:
    """
    Collect what a script writes into a pseudo-terminal, until the script has ended and nothing is left.

    test_end is the end of the terminal that the test reads. The loop looks
    every tenth of a second whether something has arrived. When nothing has,
    it asks whether the script has ended, and then looks one more time: the
    last lines may have arrived between the look and the question.
    """
    deadline = time.monotonic() + TERMINAL_RUN_SECONDS
    chunks = []
    ended = False
    while True:
        if time.monotonic() > deadline:
            process.kill()
            process.wait()
            raise AssertionError(f"the script was still running after {TERMINAL_RUN_SECONDS} seconds")
        readable, _, _ = select.select([test_end], [], [], 0.1)
        if readable:
            chunks.append(os.read(test_end, 65536))
        elif ended:
            break
        elif process.poll() is not None:
            ended = True
    return b"".join(chunks)


def run_cli_in_a_terminal(
    args: list, columns: int = 100, output_encoding: str = "utf-8", terminal_for: str = "stdout",
    colours: bool = False,
) -> tuple:
    """
    Run `python src/main.py <args>` with one of its outputs going to a terminal. Returns (exit code, stdout, stderr).

    The terminal is a pseudo-terminal: the operating system hands out two
    ends. The script writes into one exactly as into a terminal window, so
    isatty() is true there, and the test reads at the other end what a
    person would see. The banner is only shown in a terminal, so this is
    the one way to see it come out of the real script.

    terminal_for names the output that goes to the terminal: "stdout" (as
    when a person simply runs the tool) or "stderr" (as in
    `main.py ... > report.txt`, where the report goes into a file and only
    the messages stay on the screen). The other output goes into a temporary
    file, which takes any amount without the script having to wait.

    columns is the width the script is told the terminal has (the COLUMNS
    variable, which Python asks first). A terminal writes every line break
    as "\r\n", and now and then with a second "\r" in front (seen on
    macOS, where a long write is cut into pieces). Every "\r" in front of
    a line break is taken out again, so the text can be compared with what
    run_cli returns.

    colours says whether the terminal takes colour codes. Without it the
    script is told to leave them out (NO_COLOR), so a test can compare the
    output with plain text. With it, NO_COLOR is taken away and TERM names
    an ordinary terminal, whatever the shell that runs the tests has set.
    """
    environment = cli_environment(output_encoding)
    environment["COLUMNS"] = str(columns)
    environment["LINES"] = "50"
    if colours:
        environment.pop("NO_COLOR", None)
        environment["TERM"] = "xterm-256color"
    else:
        environment["NO_COLOR"] = "1"
    test_end, script_end = os.openpty()
    try:
        with tempfile.TemporaryFile() as other_output:
            if terminal_for == "stdout":
                stdout, stderr = script_end, other_output
            else:
                stdout, stderr = other_output, script_end
            process = subprocess.Popen(
                [sys.executable, "-B", str(MAIN_SCRIPT)] + list(args),
                cwd=str(PROJECT_DIR),
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
            )
            # The script's end of the terminal stays open here until everything
            # is read: some systems throw away what was not read yet once it is closed.
            in_terminal = read_terminal_until_the_script_ends(test_end, process)
            other_output.seek(0)
            in_file = other_output.read()
    finally:
        os.close(script_end)
        os.close(test_end)
    in_terminal = re.sub("\r+\n", "\n", in_terminal.decode("utf-8"))
    in_file = in_file.decode("utf-8")
    if terminal_for == "stdout":
        return process.returncode, in_terminal, in_file
    return process.returncode, in_file, in_terminal


def run_cli_with_stdout_closed(args: list) -> tuple:
    """
    Run `python src/main.py <args>` with stdout closed, as a shell does for `main.py ... >&-`. Returns (exit code, stderr).

    A shell does the closing here too: `exec "$@" >&-` replaces the shell by
    the command it is given, with output number 1 closed. Python then starts
    with None in the place of sys.stdout. Only on Unix (see TERMINAL_AVAILABLE).
    """
    completed = subprocess.run(
        ["/bin/sh", "-c", 'exec "$@" >&-', "sh", sys.executable, "-B", str(MAIN_SCRIPT)] + list(args),
        cwd=str(PROJECT_DIR),
        env=cli_environment(),
        stdin=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=120,
    )
    return completed.returncode, completed.stderr.decode("utf-8")


def run_launcher(args: list, cwd=None, path=None, started_as=None) -> tuple:
    """
    Start the tool through its launcher, the file `leonis`, and return (exit code, stdout, stderr).

    The launcher is given to the interpreter that runs the tests, as run_cli
    does with main.py, so the suite checks whichever Python it is started with.
    - cwd is the working folder (leonis/ unless given).
    - path is the one folder the launcher's PATH holds, for the tests that
      ask whether the shell would find the launcher by its bare name. It is
      the whole PATH and not an addition: the person who runs the tests may
      already have a link called leonis in a folder of their own PATH, and
      the result must not depend on that. Without it, PATH is left alone.
    - started_as is the path the launcher is started by (a link to it, for
      example). Without it, the launcher's own full path.
    """
    environment = cli_environment()
    if path is not None:
        environment["PATH"] = str(path)
    completed = subprocess.run(
        [sys.executable, "-B", str(started_as if started_as is not None else LAUNCHER)] + list(args),
        cwd=str(cwd) if cwd is not None else str(PROJECT_DIR),
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=120,
    )
    return (
        completed.returncode,
        completed.stdout.decode("utf-8"),
        completed.stderr.decode("utf-8"),
    )
