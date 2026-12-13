"""
The golden files: saved output of the real command line, one set per case.

A golden file is what `python3 src/main.py ...` printed on the day it was saved.
tests/test_cli_golden.py runs the same commands again and compares, byte for byte.

For each case in GOLDEN_CASES the folder tests/golden/ holds:
    <case>.stdout        what the command printed
    <case>.stderr        what it printed on stderr (only for cases that print there)
    <case>.report.json   the file written by --output (only for cases that write one)
and one shared file:
    exit_codes.json      the exit code of every case

To save today's behaviour again, run this from the leonis/ folder:
    PYTHONDONTWRITEBYTECODE=1 python3 tests/update_golden.py

Only do that on purpose. A golden file changes only in a commit whose message
explains every changed line, and it is never edited by hand: an editor that
adds a final newline or strips spaces would break the comparison.
"""

import json
import sys
import tempfile
from pathlib import Path

import helpers

EXIT_CODES_PATH = helpers.GOLDEN_DIR / "exit_codes.json"

THE_IOC_LIST = "iocs/bad_ips.txt"
# SSH lines carry no year, and a finding reports the times of its evidence.
# Every case that reads a log names the year, so that the saved output does
# not depend on the day it is run.
THE_YEAR = ["--year", "2026"]
SKIPS_LOG = "tests/fixtures/mixed_with_skips.log"
SKIPS_IOC_LIST = "tests/fixtures/iocs_with_rejects.txt"
RULE_ORDER_LOG = "tests/fixtures/rule_order.log"
NON_ASCII_LOG = "tests/fixtures/non_ascii_names.log"
NO_EVENTS_LOG = "tests/fixtures/no_login_events.log"
LINE_KINDS_LOG = "tests/fixtures/new_line_kinds.log"
DEMO_LOG = "sample_logs/modern_auth.log"
DEMO_IOC_LIST = "iocs/demo_iocs.txt"
WEB_DEMO_LOG = "sample_logs/web_access.log"

# Every command runs in the leonis/ folder with relative paths, because
# two of the messages repeat the path exactly as it was typed.
#
# "report_file": the case passes --output with this file name. It runs in an
# empty temporary folder instead (so nothing is written into the repo), which is
# why its input paths are absolute. Its output never repeats those paths.
#
# "stderr": the case is expected to print on stderr (with --json every message
# that is not the report goes there). What it printed there is saved as well.
# Every other case must leave stderr empty.
#
# "needs_missing_evtx_library": the case records what the tool says when
# python-evtx is not installed, so it cannot run where the library is installed.
GOLDEN_CASES = {
    # The two shipped samples, with the IOC list, as text and as JSON.
    "auth_ioc_text": {
        "args": ["-l", "sample_logs/auth.log", "-i", THE_IOC_LIST] + THE_YEAR,
    },
    "auth_ioc_json": {
        "args": ["-l", "sample_logs/auth.log", "-i", THE_IOC_LIST, "--json"] + THE_YEAR,
    },
    "windows_ioc_text": {
        "args": ["-l", "sample_logs/windows_auth.jsonl", "-i", THE_IOC_LIST] + THE_YEAR,
    },
    "windows_ioc_json": {
        "args": ["-l", "sample_logs/windows_auth.jsonl", "-i", THE_IOC_LIST, "--json"] + THE_YEAR,
    },
    # A log with lines that are not login events and an IOC list with lines
    # that are no entries. The text report only counts the log lines ...
    "skips_text": {
        "args": ["-l", SKIPS_LOG, "-i", SKIPS_IOC_LIST] + THE_YEAR,
    },
    # ... and lists them at the end with --show-skipped.
    "skips_show_skipped_text": {
        "args": ["-l", SKIPS_LOG, "-i", SKIPS_IOC_LIST, "--show-skipped"] + THE_YEAR,
    },
    # With --json, stdout is the JSON alone; the rejected IOC entries go to stderr.
    "skips_json": {
        "args": ["-l", SKIPS_LOG, "-i", SKIPS_IOC_LIST, "--json"] + THE_YEAR,
        "stderr": True,
    },
    # --output with --json: the same JSON on stdout and in the file; the
    # rejected IOC entries and "report saved" go to stderr.
    "skips_json_output": {
        "args": [
            "-l", str(helpers.PROJECT_DIR / SKIPS_LOG),
            "-i", str(helpers.PROJECT_DIR / SKIPS_IOC_LIST),
            "--json", "--output", "report.json",
        ] + THE_YEAR,
        "report_file": "report.json",
        "stderr": True,
    },
    # --sweep: how many sources each rule would flag at other thresholds.
    "auth_sweep_text": {
        "args": ["-l", "sample_logs/auth.log", "-i", THE_IOC_LIST, "--sweep"] + THE_YEAR,
    },
    # --output without --json: the text report, then "report saved", on stdout.
    "auth_text_output": {
        "args": [
            "-l", str(helpers.PROJECT_DIR / "sample_logs" / "auth.log"),
            "-i", str(helpers.PROJECT_DIR / THE_IOC_LIST),
            "--output", "report.json",
        ] + THE_YEAR,
        "report_file": "report.json",
    },
    # Files that cannot be read: one line and exit code 1, on stdout ...
    "missing_log": {
        "args": ["-l", "tests/fixtures/no_such_file.log"],
    },
    "missing_ioc": {
        "args": ["-l", "sample_logs/auth.log", "-i", "tests/fixtures/no_such_file.txt"],
    },
    # ... and on stderr with --json, so stdout never holds anything but JSON.
    "missing_log_json": {
        "args": ["-l", "tests/fixtures/no_such_file.log", "--json"],
        "stderr": True,
    },
    "evtx_without_library": {
        "args": ["-l", "tests/fixtures/x.evtx"],
        "needs_missing_evtx_library": True,
    },
    # A file in which no line is a login event: a warning, not an all-clear.
    "no_events_text": {
        "args": ["-l", NO_EVENTS_LOG] + THE_YEAR,
    },
    # A quiet log: every rule it holds is one step short of firing at the
    # default settings, so all of it is listed as almost flagged.
    "clean_text": {
        "args": ["-l", "tests/fixtures/clean.log"] + THE_YEAR,
    },
    # A log on the edge: brute force, spraying, a success after failures and
    # multi-host targeting each fire with nothing to spare. Its last two lines
    # are an administrator who logs in on two hosts and is not reported.
    "at_thresholds_text": {
        "args": ["-l", "tests/fixtures/at_thresholds.log"] + THE_YEAR,
    },
    # Two sources with several findings each. Under each source the findings
    # are listed with the most severe first, and in rule order among equals.
    "rule_order_text": {
        "args": ["-l", RULE_ORDER_LOG] + THE_YEAR,
    },
    # User and host names with letters outside ASCII (written as UTF-8 in the
    # log). The text report prints them as they are. JSON writes them as \u
    # escapes such as "jos\u00e9".
    "non_ascii_text": {
        "args": ["-l", NON_ASCII_LOG] + THE_YEAR,
    },
    "non_ascii_json": {
        "args": ["-l", NON_ASCII_LOG, "--json"] + THE_YEAR,
    },
    # A small log with one line of every kind the readers know besides the
    # plain "Failed password" and "Accepted password": both forms of the
    # time, sshd-session and sshd-auth, "Invalid user" lines with and
    # without a failed password behind them, "message repeated", key
    # failures, a forged source address in a user name, Windows status
    # codes, and the sshd lines that are left out on purpose. Of its 26
    # lines only two are listed as not recognised.
    "line_kinds_text": {
        "args": ["-l", LINE_KINDS_LOG, "--show-skipped"] + THE_YEAR,
    },
    # The demo log in the modern format with its own IOC list: every rule
    # fires at least once (the spray that ends in a login is CRITICAL), and
    # three sources stay just under a threshold.
    "modern_demo_text": {
        "args": ["-l", DEMO_LOG, "-i", DEMO_IOC_LIST] + THE_YEAR,
    },
    # The demo access log of a web shop with the same IOC list, with the
    # sweep: every web rule fires at least once, one source stays one post
    # under the brute-force threshold, and one listed address only browses.
    # Its times carry their year; --year is passed only like everywhere else.
    "web_demo_text": {
        "args": ["-l", WEB_DEMO_LOG, "-i", DEMO_IOC_LIST, "--sweep"] + THE_YEAR,
    },
    "web_demo_json": {
        "args": ["-l", WEB_DEMO_LOG, "-i", DEMO_IOC_LIST, "--json", "--sweep"] + THE_YEAR,
    },
}


# === Running one case ===
def can_run_here(name: str) -> bool:
    """Say whether this case can run with the Python that is running now."""
    case = GOLDEN_CASES[name]
    if case.get("needs_missing_evtx_library") and helpers.EVTX_LIBRARY_INSTALLED:
        return False
    return True


def run_case(name: str) -> dict:
    """
    Run one golden case and return {"rc", "stdout", "stderr", "report"}.

    "report" is the text of the file written by --output, or None when the case
    writes no file (or should have written one and did not).
    """
    case = GOLDEN_CASES[name]
    report_file = case.get("report_file")

    if report_file is None:
        rc, stdout, stderr = helpers.run_cli(case["args"])
        report = None
    else:
        with tempfile.TemporaryDirectory() as folder:
            rc, stdout, stderr = helpers.run_cli(case["args"], cwd=folder)
            report_path = Path(folder) / report_file
            report = None
            if report_path.exists():
                report = report_path.read_bytes().decode("utf-8")

    return {"rc": rc, "stdout": stdout, "stderr": stderr, "report": report}


# === Where the golden files are ===
def stdout_path(name: str) -> Path:
    """Return the golden file that holds the printed output of a case."""
    return helpers.GOLDEN_DIR / f"{name}.stdout"


def stderr_path(name: str) -> Path:
    """Return the golden file that holds what a case printed on stderr."""
    return helpers.GOLDEN_DIR / f"{name}.stderr"


def report_path(name: str) -> Path:
    """Return the golden file that holds the --output report of a case."""
    return helpers.GOLDEN_DIR / f"{name}.report.json"


def expected_golden_file_names() -> list:
    """List every file that should exist in tests/golden/, and no other should."""
    names = [EXIT_CODES_PATH.name]
    for name, case in GOLDEN_CASES.items():
        names.append(stdout_path(name).name)
        if case.get("stderr"):
            names.append(stderr_path(name).name)
        if "report_file" in case:
            names.append(report_path(name).name)
    return sorted(names)


def read_golden(path: Path) -> str:
    """Read a golden file exactly as saved (no newline translation)."""
    return path.read_bytes().decode("utf-8")


def read_exit_codes() -> dict:
    """Read the saved exit code of every case; an empty dict when none are saved yet."""
    if not EXIT_CODES_PATH.exists():
        return {}
    return json.loads(read_golden(EXIT_CODES_PATH))


# === Saving ===
def write_if_changed(path: Path, text: str) -> None:
    """Write a golden file and say whether its content changed."""
    new_bytes = text.encode("utf-8")
    if path.exists() and path.read_bytes() == new_bytes:
        print(f"  unchanged  {path.name}")
        return
    path.write_bytes(new_bytes)
    print(f"  WRITTEN    {path.name}")


def main() -> int:
    """Run every case and save what it printed. Returns the exit code for the shell."""
    helpers.GOLDEN_DIR.mkdir(exist_ok=True)
    exit_codes = read_exit_codes()
    problems = []

    for name, case in GOLDEN_CASES.items():
        if not can_run_here(name):
            print(f"  skipped    {name} (python-evtx is installed here; the saved file is kept)")
            continue

        result = run_case(name)

        # Exit code 0 or 1 with text on stderr, in a case that is not expected
        # to write there, means the tool crashed with a traceback. That must
        # never be saved as the expected behaviour.
        if result["rc"] in (0, 1) and result["stderr"] != "" and not case.get("stderr"):
            problems.append(f"{name}: wrote to stderr:\n{result['stderr']}")
            continue
        if "Traceback" in result["stderr"]:
            problems.append(f"{name}: crashed:\n{result['stderr']}")
            continue
        if "report_file" in case and result["report"] is None:
            problems.append(f"{name}: did not write {case['report_file']}")
            continue

        write_if_changed(stdout_path(name), result["stdout"])
        if case.get("stderr"):
            write_if_changed(stderr_path(name), result["stderr"])
        if "report_file" in case:
            write_if_changed(report_path(name), result["report"])
        exit_codes[name] = result["rc"]

    # Drop exit codes of cases that no longer exist, and keep the file in a stable order.
    saved_codes = {}
    for name in sorted(exit_codes):
        if name in GOLDEN_CASES:
            saved_codes[name] = exit_codes[name]
    write_if_changed(EXIT_CODES_PATH, json.dumps(saved_codes, indent=4) + "\n")

    for problem in problems:
        print(f"[!] NOT SAVED  {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
