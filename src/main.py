"""
The command line: reading the arguments, calling the analysis, printing or saving the report.

Run it from the leonis/ folder:
    python3 src/main.py -l sample_logs/auth.log -i iocs/bad_ips.txt
    python3 src/main.py --self-test
    python3 src/main.py                 (no argument: says what the tool is)

The file `leonis` next to src/ starts the same program under the tool's
name: ./leonis -l sample_logs/auth.log

The work itself happens in parsing.py, weblog.py, detection.py, webrules.py
and reporting.py (and selftest.py for --self-test). banner.py holds the
artwork and the name that a terminal shows in front of the report. The
modules are imported whole (import detection) and called as detection.name(...),
so a test can put a stand-in in the place of any of their functions.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import sys
from pathlib import Path

import banner
import detection
import parsing
import reporting
import webrules


# === Command-line arguments ===
# The number flags are checked by small functions that argparse calls (type=).
# When a text is not acceptable, the ArgumentTypeError makes argparse print
# the message together with the usage line and end the program with exit
# code 2, as it does for every other wrong argument.

# What a number may look like on the command line: plain digits. A minus sign
# in front is let through, so that "-1" is read as a number and then refused
# as too small, like "0". [0-9] is written out because Python's int() takes
# far more than that: the digits of other scripts, "1_0", "+5" and " 5 ".
NUMBER_TEXT_RE = re.compile(r"-?[0-9]+")
# An error message repeats at most this many characters of what was typed.
SHOWN_ARGUMENT_LENGTH = 40


def read_whole_number(text: str) -> int | None:
    """Return the whole number that a text from the command line stands for. None when it is not one."""
    if NUMBER_TEXT_RE.fullmatch(text) is None:
        return None
    try:
        return int(text)
    except ValueError:
        # From Python 3.11 on, int() refuses a text of several thousand digits.
        return None


def shortened(text: str) -> str:
    """
    Return a text as an error message repeats it: whole when short, else its start followed by "...".

    Without the cut, a value of ten thousand characters pasted by mistake
    would fill the screen and push the usage line out of sight.
    """
    if len(text) <= SHOWN_ARGUMENT_LENGTH:
        return text
    return text[:SHOWN_ARGUMENT_LENGTH] + "..."


def whole_number_argument(text: str, smallest: int) -> int:
    """Turn the text given to a number flag into a whole number of `smallest` or more, or refuse it."""
    number = read_whole_number(text)
    if not detection.is_whole_number_from(number, smallest):
        raise argparse.ArgumentTypeError(f"{shortened(text)!r} is not a whole number of {smallest} or more")
    return number


def threshold_argument(text: str) -> int:
    """Read a threshold or a time window: a whole number of 1 or more."""
    return whole_number_argument(text, 1)


def distributed_threshold_argument(text: str) -> int:
    """Read --distributed-threshold: a whole number of 2 or more, since one source is not "distributed"."""
    return whole_number_argument(text, detection.SMALLEST_ALLOWED["distributed_threshold"])


def near_miss_margin_argument(text: str) -> int:
    """Read --near-miss-margin: a whole number of 0 or more, where 0 switches near misses off."""
    return whole_number_argument(text, detection.SMALLEST_ALLOWED["near_miss_margin"])


def web_login_path_argument(text: str) -> str:
    """
    Read one --web-login-path: a path that starts with "/". Returns it as the login table holds it.

    It is written in small letters and without any "/" at its end (see
    webrules.normalized_login_path). "/" and "//" are refused: with nothing
    left of them, every post to any page would count as a login.
    """
    if not text.startswith("/"):
        raise argparse.ArgumentTypeError(f"{shortened(text)!r} is not a path that starts with /")
    path = webrules.normalized_login_path(text)
    if path == "":
        raise argparse.ArgumentTypeError(f"{shortened(text)!r} names no page; give the path of the login form")
    return path


def year_argument(text: str) -> int:
    """
    Turn the text given to --year into a number. argparse calls this (type=).

    When the text is not a year from 1 to 9999, the ArgumentTypeError makes
    argparse print the message together with the usage line and end the
    program with exit code 2, as it does for every other wrong argument.
    """
    year = read_whole_number(text)
    if not parsing.is_valid_year(year):
        raise argparse.ArgumentTypeError(f"{shortened(text)!r} is not a year from 1 to 9999")
    return year


def parse_args() -> argparse.Namespace:
    """
    Read the command-line arguments.

    The defaults of the number flags are the defaults of detection.Thresholds;
    a test checks that the two agree.
    """
    parser = argparse.ArgumentParser(
        description=f"{banner.NAME}: reads login and web server logs and reports what looks like an attack"
    )
    # -l is needed unless --self-test is given. argparse cannot say "required
    # unless another flag is there", so that is checked after parsing, below.
    parser.add_argument(
        "-l", "--log",
        help="Path to the log file: SSH, Windows logons (JSON lines or .evtx), web access log, or a mix"
    )
    parser.add_argument(
        "-i", "--ioc",
        help="Path to IOC IP list file"
    )
    parser.add_argument(
        "--bf-threshold",
        type=threshold_argument,
        default=5,
        help="Failed login threshold for brute force detection within the time window (default: 5)",
    )
    parser.add_argument(
        "--spray-threshold",
        type=threshold_argument,
        default=3,
        help="Unique username threshold for password spraying detection (default: 3)",
    )
    parser.add_argument(
        "--success-after-fail-threshold",
        type=threshold_argument,
        default=3,
        help="Failed login threshold before a success is considered suspicious (default: 3)",
    )
    parser.add_argument(
        "--time-window-minutes",
        type=threshold_argument,
        default=5,
        help="Time window in minutes for bursty brute force, spraying and success-after-fail correlation (default: 5)",
    )
    parser.add_argument(
        "--multi-host-threshold",
        type=threshold_argument,
        default=3,
        help="Hosts with failed logins from one source within the time window for multi-host targeting (default: 3)",
    )
    parser.add_argument(
        "--distributed-threshold",
        type=distributed_threshold_argument,
        default=5,
        help="Source IPs guessing at one account within the time window for distributed brute force (default: 5, at least 2)",
    )
    parser.add_argument(
        "--slow-threshold",
        type=threshold_argument,
        default=20,
        help="Failed logins against one account within the slow window for slow brute force (default: 20)",
    )
    parser.add_argument(
        "--slow-window-hours",
        type=threshold_argument,
        default=24,
        help="Length of the slow window in hours (default: 24)",
    )
    parser.add_argument(
        "--near-miss-margin",
        type=near_miss_margin_argument,
        default=1,
        help="List what stayed at most this far under a threshold as almost flagged; 0 switches it off (default: 1)",
    )
    parser.add_argument(
        "--web-login-threshold",
        type=threshold_argument,
        default=5,
        help="Posts to one login page answered like failed logins within the time window "
             "for web login brute force (default: 5)",
    )
    parser.add_argument(
        "--web-scan-threshold",
        type=threshold_argument,
        default=15,
        help="Different paths answered 400, 403 or 404 within the time window for web scanning (default: 15)",
    )
    parser.add_argument(
        "--web-login-path",
        type=web_login_path_argument,
        action="append",
        default=None,
        help="Add a login page for the web rules, as a path that starts with / "
             "(may be given several times)",
    )
    parser.add_argument(
        "--year",
        type=year_argument,
        default=None,
        help="Year to assume for syslog timestamps, which carry none (default: the current year)",
    )
    parser.add_argument(
        "--sweep",
        action="store_true",
        help="Show how many sources each rule would flag at other thresholds",
    )
    parser.add_argument(
        "--show-skipped",
        action="store_true",
        help="List the lines that were not recognised at the end of the text report",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the report as JSON; stdout then holds the JSON document and nothing else",
    )
    parser.add_argument(
        "--output",
        help="Also save the JSON report to this file, with or without --json",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run the evasion self-test on synthetic attacks instead of reading a log; "
             "the threshold flags and --json apply, -l is not needed",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Do not show the banner (the artwork and the name) in front of the report; "
             "it is only ever shown in a terminal, and never with --json",
    )
    args = parser.parse_args()
    # parser.error prints the usage line and the message and ends the program
    # with exit code 2, exactly as when argparse itself finds -l missing.
    if args.log is None and not args.self_test:
        parser.error("the following arguments are required: -l/--log")
    return args


def run_self_test(thresholds: detection.Thresholds, json_mode: bool) -> None:
    """
    Run the evasion self-test (--self-test) and print its table, or its JSON document with --json.

    selftest is imported only here: an ordinary analysis never needs it.
    A MISSED scenario is a result, not an error, so the exit code stays 0.

    The scenarios are sized from the thresholds, and every scenario needs
    real dates for its log lines. A window of more years than the calendar
    has cannot become a date: Python raises OverflowError. That is the
    user's number to change, so it gets one line and exit code 1, not a
    traceback.
    """
    import selftest

    try:
        result = selftest.run_self_test(thresholds)
    except OverflowError:
        stop_with_error(
            "[!] The self-test cannot build its scenarios with a window this long: "
            "use a smaller --time-window-minutes or --slow-window-hours",
            json_mode,
        )
    if json_mode:
        print(json.dumps(result, indent=4))
    else:
        print(selftest.text_report(result), end="")


# === Messages for the user ===
# With --json, stdout carries the JSON document and nothing else, so that
# another program can read it as it is. Every other message then goes to
# stderr. Without --json everything goes to stdout, as it always did.
def print_to_stderr(message: str) -> None:
    """
    Print one message on stderr. Used as on_skip for the IOC list with --json.

    With stderr closed by the shell (2>&-), Python has None in its place,
    and print(file=None) would write to stdout, into the JSON document. So
    the message is dropped then: there is nowhere to put it.
    """
    if sys.stderr is None:
        return
    print(message, file=sys.stderr)


def tell_user(message: str, json_mode: bool) -> None:
    """Print a message that is not part of the report: on stderr with --json, on stdout without."""
    if json_mode:
        print_to_stderr(message)
    else:
        print(message)


def stop_with_error(message: str, json_mode: bool) -> None:
    """Print an error message (see tell_user) and end the program with exit code 1."""
    tell_user(message, json_mode)
    raise SystemExit(1)


def save_json_report(report: dict, output_path: str, json_mode: bool) -> None:
    """
    Write the JSON report to the --output file.

    A report that cannot be saved (the folder does not exist, no permission,
    ...) is the user's to fix, like a missing input file: one line and exit
    code 1, not a traceback.
    """
    try:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=4)
    except OSError as error:
        stop_with_error(f"[!] Could not write {output_path}: {error.strerror}", json_mode)


# === Started without any argument ===
# Whether this is Windows, where a file is not started by its first line and
# an older console knows no colour codes.
ON_WINDOWS = os.name == "nt"


def command_name() -> str:
    """
    Return a command that starts the tool again from where it was started, for the usage lines of the introduction.

    sys.argv[0] is the file Python was given, as it was written. Three cases:
    - The shell finds this very file by its bare name, because the file or
      a link to it lies in a folder of PATH: the bare name, "leonis".
    - The file was handed to Python and is no program of its own: a script
      (the name ends in .py, as in `python3 src/main.py`), a bare file name
      the shell does not find (`python3 leonis`), or any file on Windows.
      The command is "python3" (on Windows "python") and the file.
    - Otherwise the file was started as a program by its path: "./leonis".

    A path with a space or another character the shell would read is put in
    quotes (shlex.quote), so the line can be copied as it stands.
    """
    started_as = sys.argv[0]
    name = Path(started_as).name
    found_by_name = shutil.which(name)
    if found_by_name is not None and Path(found_by_name).resolve() == Path(started_as).resolve():
        return name
    is_script = name.endswith(".py")
    is_bare_name = os.path.dirname(started_as) == ""
    if is_script or is_bare_name or ON_WINDOWS:
        interpreter = "python" if ON_WINDOWS else "python3"
        return f"{interpreter} {shlex.quote(started_as)}"
    return shlex.quote(started_as)


def introduction(command: str) -> str:
    """
    Return the text that is shown when the tool is started without any argument.

    It says what the tool does, shows the four usual ways to run it, says
    that there is a web interface and where its setup is described, and
    points at the help page. `command` is what the person types to start the
    tool (see command_name).
    """
    usage_lines = [
        ("-l LOG", "analyse a log file"),
        ("-l LOG -i IOC_LIST", "also mark the addresses that are on an IOC list"),
        ("-l LOG --json", "print the report as JSON"),
        ("--self-test", "run made-up attacks against the rules"),
    ]
    longest = max(len(arguments) for arguments, meaning in usage_lines)
    lines = [
        f"{banner.NAME} reads a log file and reports the source addresses and accounts that",
        "look like an attack: password guessing in its fast, slow and distributed",
        "forms, password spraying, logins after many failures, scanning of a web",
        "server and more. Every finding names its rule, its severity and the log",
        "lines that prove it.",
        "",
        "It reads Linux SSH logs, Windows logon events and web server access logs.",
        "",
        "Usage:",
    ]
    for arguments, meaning in usage_lines:
        lines.append(f"  {command} {arguments.ljust(longest)}   {meaning}")
    lines.append("")
    # The web interface is an optional part with installs of its own, so the
    # introduction only says that it exists and where to read on.
    lines.append("Web interface: the same report in a browser, on this machine only. It needs")
    lines.append('a setup of its own, once: see "Web interface" in README.md.')
    lines.append("")
    lines.append(f"Help: {command} -h lists every option.")
    return "\n".join(lines) + "\n"


def show_introduction() -> None:
    """Print the banner (where a terminal can show it, see show_banner) and the introduction under it."""
    if show_banner(json_mode=False, switched_off=False):
        # An empty line between the banner and the text.
        print()
    print(introduction(command_name()), end="")


# === The banner ===
# The width that is assumed for a terminal that does not say how wide it is.
UNKNOWN_TERMINAL_WIDTH = 80


def colours_wanted() -> bool:
    """
    Say whether the banner may carry colour codes. Asked only when the banner goes to a terminal.

    Three things say no:
    - the NO_COLOR variable, set to anything but an empty text: the usual
      way to ask every program for plain text (https://no-color.org);
    - TERM=dumb: a terminal that says of itself that it knows no codes;
    - Windows: an older Windows console prints the codes as text, and
      nothing of this was tried there.
    """
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    if ON_WINDOWS:
        return False
    return True


def show_banner(json_mode: bool, switched_off: bool) -> bool:
    """
    Print the banner (see banner.py) in front of the report, when a person is looking at a terminal.

    Returns whether it was printed.

    Nothing is printed:
    - with --json: stdout then holds the JSON document and nothing else;
    - with --no-banner;
    - when stdout is not a terminal. isatty() answers that: a file
      (> report.txt), a pipe (| less) and the text buffer a test collects
      the output in are not terminals, so they get the report alone;
    - when the terminal cannot show the characters of the banner (see
      banner.can_be_written), or is too narrow for the name (see
      banner.banner_for).
    """
    if json_mode or switched_off:
        return False
    # stdout need not be a file that can be asked. A shell can start the
    # program with stdout closed (>&-), and Python then has None in its
    # place. A program that calls main() may have put an object of its own
    # there that can write and nothing more. Neither is a terminal.
    # (main() asks the same way before it flushes.)
    is_terminal = getattr(sys.stdout, "isatty", None)
    if is_terminal is None or not is_terminal():
        return False
    # An output can show the characters of the banner or it cannot. The
    # question is asked about both pictures, whichever of them the width
    # lets through, so the answer does not change with the width.
    encoding = getattr(sys.stdout, "encoding", None)
    if not banner.can_be_written(banner.ARTWORK + banner.NAME_IN_LARGE_LETTERS, encoding):
        return False
    # get_terminal_size takes the width from the COLUMNS variable when that
    # holds a number, and asks the terminal otherwise. A terminal that does
    # not know its width answers 0. Newer Python versions turn that 0 into
    # 80; Python 3.10 hands it on. The "or" makes it 80 on every version.
    columns = shutil.get_terminal_size().columns or UNKNOWN_TERMINAL_WIDTH
    text = banner.banner_for(columns, colours=colours_wanted())
    if text == "":
        return False
    print(text)
    return True


# === An output that cannot hold every character ===
def let_stdout_write_any_character() -> None:
    """
    Tell stdout to write a character it cannot encode as an escape ("\\xe9") instead of failing.

    The names in a log are chosen by whoever tried to log in. An output that
    is not UTF-8 cannot hold every character; a report redirected into a
    file on Windows is the usual case. Python would then end the program
    with a UnicodeEncodeError in the middle of the report, so one odd name
    in the log could hide every finding. stderr already works this way.
    """
    # A program that calls main() may have put something of its own in the
    # place of sys.stdout (the tests collect the output in an io.StringIO).
    # That keeps the text as it is and has no reconfigure().
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")


# === A reader that stops reading ===
def discard_remaining_output() -> None:
    """
    Point stdout at the null device, where everything written simply disappears.

    Called when the program that was reading the output has closed the pipe.
    Python sends on whatever is left in its output buffer once more when the
    program ends. Into a closed pipe that fails again, and Python then
    prints "Exception ignored ... BrokenPipeError" and ends with exit code
    120. With stdout pointed elsewhere, that last write has somewhere to go.
    (This is the recipe from the Python documentation, "Note on SIGPIPE".)
    """
    null_device = os.open(os.devnull, os.O_WRONLY)
    # dup2 makes the file number of stdout refer to the null device from now on.
    os.dup2(null_device, sys.stdout.fileno())


# === Main entry point ===
def run() -> None:
    """Read the arguments, run the analysis and print (and maybe save) the report."""
    let_stdout_write_any_character()
    # Started with no argument at all, the tool says what it is. That is the
    # answer to "what is this?", not a mistake, so the exit code is 0.
    # Arguments without a log are still a usage error (see parse_args).
    if len(sys.argv) == 1:
        show_introduction()
        return
    args = parse_args()
    show_banner(args.json, args.no_banner)

    thresholds = detection.Thresholds(
        bf_threshold=args.bf_threshold,
        spray_threshold=args.spray_threshold,
        success_after_fail_threshold=args.success_after_fail_threshold,
        time_window_minutes=args.time_window_minutes,
        multi_host_threshold=args.multi_host_threshold,
        distributed_threshold=args.distributed_threshold,
        slow_threshold=args.slow_threshold,
        slow_window_hours=args.slow_window_hours,
        near_miss_margin=args.near_miss_margin,
        web_login_threshold=args.web_login_threshold,
        web_scan_threshold=args.web_scan_threshold,
    )
    # --web-login-path is given any number of times; argparse collects them in a list, or None.
    web_login_paths = tuple(args.web_login_path or ())

    # The self-test reads no file: the other file flags (-l, -i, --output)
    # and --year, --sweep and --show-skipped have nothing to act on there.
    if args.self_test:
        run_self_test(thresholds, args.json)
        return

    log_path = Path(args.log)

    # Rejected IOC entries are printed before the report, so a typo in the
    # list is noticed. With --json they go to stderr with the other messages.
    if args.json:
        on_rejected_ioc = print_to_stderr
    else:
        on_rejected_ioc = print

    # Lines of the log that are not login events are only counted, unless
    # --show-skipped asks for them: then they are collected here and listed
    # at the end of the text report. The JSON report only counts them.
    skipped_lines = []
    if args.show_skipped and not args.json:
        on_skipped_line = skipped_lines.append
    else:
        on_skipped_line = None

    # The engine reports a problem by raising AnalyzerError. Here, and only
    # here, it becomes a printed message and exit code 1.
    try:
        ioc = detection.load_iocs(Path(args.ioc), on_skip=on_rejected_ioc) if args.ioc else None
        analysis = detection.analyze(
            log_path, ioc, thresholds,
            on_skip=on_skipped_line, assume_year=args.year, web_login_paths=web_login_paths,
        )
    except parsing.AnalyzerError as error:
        stop_with_error(str(error), args.json)

    # The file is written before anything is printed: if it cannot be
    # written, the user sees the error alone and not after a long report.
    report = reporting.json_report(analysis, include_sweep=args.sweep)
    if args.output:
        save_json_report(report, args.output, args.json)

    if args.json:
        print(json.dumps(report, indent=4))
    else:
        # The report ends with its own line break.
        print(reporting.text_report(analysis, skipped_lines, show_sweep=args.sweep), end="")

    if args.output:
        tell_user(f"[+] JSON report saved to {args.output}", args.json)


def main() -> None:
    """
    Run the command line (see run), and end quietly when nobody reads the output any more.

    In `python3 src/main.py -l auth.log | head -5`, head ends after five
    lines and closes the pipe. The next write into it raises
    BrokenPipeError. That is no error of the tool and nothing the user has
    to fix: the reader has seen what it wanted. So there is no message and
    the exit code stays 0. A --output file was written before anything was
    printed and is complete.
    """
    try:
        run()
        # What print() wrote may still wait in Python's output buffer. It is
        # sent on here, so that a closed pipe is noticed inside this try and
        # not when the program ends. Not every stdout can do that: with
        # stdout closed by the shell (>&-) Python has None in its place, and
        # an object of a calling program may only be able to write.
        flush = getattr(sys.stdout, "flush", None)
        if flush is not None:
            flush()
    except BrokenPipeError:
        discard_remaining_output()


if __name__ == "__main__":
    main()
