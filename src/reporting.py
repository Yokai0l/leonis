"""
Reporting: turning the analysis into the text report and the JSON report.

Nothing here decides what is suspicious. Every finding, count and sentence
comes from the analysis that detection.analyze() returns; this module only
lays it out. The text report is built as a list of lines by one small
function per section, and text_report() joins them.
"""

from __future__ import annotations

import detection
import parsing

# === Layout of the text report ===
# The line that closes the block of one source IP or account.
SEPARATOR = "-" * 40
# The severities the header and the summary count, most severe first.
REPORTED_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM"]
# The "almost flagged" section lists this many entries. The rest are only
# counted: the JSON report has all of them.
NEAR_MISSES_SHOWN = 20
# The sweep table of one rule shows at most this many thresholds, so that it
# fits the width of a terminal. The JSON report has all of them.
SWEEP_COLUMNS = 12


# === Small pieces of text ===
def number_range(first: int, last: int) -> str:
    """Write one run of numbers: "9" for a single number, "3-5" for a run."""
    if first == last:
        return str(first)
    return f"{first}-{last}"


def collapse_numbers(numbers: list[int]) -> str:
    """
    Write rising numbers short, with runs as ranges: [3, 4, 5, 9] gives "3-5, 9".

    A finding can point at fifty lines in a row. Written one by one they
    would fill several screen lines and hide the one gap that matters.
    """
    runs = []
    run_start = None
    run_end = None
    for number in numbers:
        if run_start is None:
            run_start = number
        elif number != run_end + 1:
            # A gap: the run so far is complete.
            runs.append(number_range(run_start, run_end))
            run_start = number
        run_end = number
    if run_start is not None:
        runs.append(number_range(run_start, run_end))
    return ", ".join(runs)


def evidence_text(line_numbers: list[int], total: int, unit: str) -> str:
    """
    Name the lines (or records) of the evidence: "line 6", "lines 3-5, 9", "lines 1-50 (+11 more)".

    unit is "line" or "record" (see the "input" part of the analysis). The
    analysis keeps at most 50 numbers; total says how many there were in all.
    """
    if total == 1:
        noun = unit
    else:
        noun = unit + "s"
    text = f"{noun} {collapse_numbers(line_numbers)}"
    left_out = total - len(line_numbers)
    if left_out > 0:
        text += f" (+{left_out} more)"
    return text


def readable_time(iso_text: str) -> str:
    """Write an ISO time the way a person reads it: "2026-07-10T22:11:03" becomes "2026-07-10 22:11:03"."""
    return iso_text.replace("T", " ", 1)


def time_span_text(first_seen: str | None, last_seen: str | None) -> str:
    """
    Write when the evidence happened, in brackets with a space in front: " (a to b)", or " (a)" for one moment.

    "" when the evidence has no time at all, so no empty brackets are printed.
    """
    if first_seen is None:
        return ""
    if first_seen == last_seen:
        return f" ({readable_time(first_seen)})"
    return f" ({readable_time(first_seen)} to {readable_time(last_seen)})"


def evidence_line(entry: dict, unit: str) -> list[str]:
    """
    Return the evidence line under a finding or near miss, as a list of one line.

    An empty list when the entry points at no line: events built by a program
    instead of read from a file have no line numbers.
    """
    if not entry["evidence"]:
        return []
    where = evidence_text(entry["evidence"], entry["evidence_total"], unit)
    when = time_span_text(entry["first_seen"], entry["last_seen"])
    return [f"      evidence: {where}{when}"]


def printable(text: str) -> str:
    """
    Replace control characters by "?" (which ones: see parsing.replace_control_characters).

    A log line is written by whoever sent the login attempt. Printed raw, a
    control character in it could move the cursor or recolour the terminal
    and so change what the reader sees.

    The names inside the findings were cleaned when the log was read. This
    is for the one thing the report prints that was not: a whole log line
    (--show-skipped). The replacing itself exists once, in parsing.py.
    """
    return parsing.replace_control_characters(text)


# === Order of the blocks ===
def ip_block_order(item: tuple) -> tuple:
    """Sort key for (ip, result) pairs: the most severe first, then by address as a number (see parsing.address_order)."""
    ip, result = item
    return (-detection.SEVERITY_ORDER[result["max_severity"]], parsing.address_order(ip))


def account_block_order(item: tuple) -> tuple:
    """Sort key for (account, result) pairs: the most severe first, then by name."""
    account, result = item
    return (-detection.SEVERITY_ORDER[result["max_severity"]], account)


# === Counting for the header and the summary ===
def flagged_by_severity(analysis: dict) -> dict:
    """
    Count the flagged source IPs and accounts by their highest severity: {"CRITICAL": n, "HIGH": n, "MEDIUM": n}.

    Each source and each account is counted once, under the "Max Severity"
    of its block. The three numbers add up to the number of blocks in the
    text report, so the header says how many of them need looking at first.
    """
    counts = {}
    for severity in REPORTED_SEVERITIES:
        counts[severity] = 0
    for results in (analysis["ip_results"], analysis["account_results"]):
        for result in results.values():
            counts[result["max_severity"]] += 1
    return counts


def findings_by_severity(analysis: dict) -> dict:
    """
    Count the findings of every source IP and account per severity: {"CRITICAL": n, "HIGH": n, "MEDIUM": n}.

    A source with three findings is counted three times here. The JSON
    summary carries these numbers; the text header counts sources and
    accounts (see flagged_by_severity).
    """
    counts = {}
    for severity in REPORTED_SEVERITIES:
        counts[severity] = 0
    for results in (analysis["ip_results"], analysis["account_results"]):
        for result in results.values():
            for finding in result["findings"]:
                counts[finding["severity"]] += 1
    return counts


# === The sections of the text report ===
def input_line(input_part: dict) -> str:
    """
    Say what was read: "Input: 500 lines read, 470 web requests, 12 login events, 18 lines not recognised".

    - The web requests are only named when there are some, so the report
      of a log without web lines reads as it always did.
    - The login events are left out when there are none but there are web
      requests. With neither, "0 login events" stays: something has to say
      that nothing was found.
    - The lines not recognised only appear when there are some.
    An .evtx file does not say how many records it holds, so then only the
    events are counted.
    """
    unit = input_part["unit"]
    web_requests = input_part["web_requests"]
    parts = []
    if input_part["read"] is not None:
        parts.append(f"{detection.plural(input_part['read'], unit)} read")
    if web_requests > 0:
        parts.append(detection.plural(web_requests, "web request"))
    if input_part["events"] > 0 or web_requests == 0:
        parts.append(detection.plural(input_part["events"], "login event"))
    if input_part["not_recognised"]:
        parts.append(f"{detection.plural(input_part['not_recognised'], unit)} not recognised")
    return "Input: " + ", ".join(parts)


def flagged_line(analysis: dict) -> str:
    """
    Say what was found: "Flagged: 4 source IPs, 0 accounts | CRITICAL 1, HIGH 2, MEDIUM 1 | almost flagged: 3".

    The severities count the flagged sources and accounts, each under its
    highest severity. In the example, 1 + 2 + 1 are the 4 source IPs.
    """
    counts = flagged_by_severity(analysis)
    severity_parts = []
    for severity in REPORTED_SEVERITIES:
        severity_parts.append(f"{severity} {counts[severity]}")
    sources = detection.plural(len(analysis["ip_results"]), "source IP")
    accounts = detection.plural(len(analysis["account_results"]), "account")
    return (
        f"Flagged: {sources}, {accounts} | {', '.join(severity_parts)} "
        f"| almost flagged: {len(analysis['near_misses'])}"
    )


def header_lines(analysis: dict) -> list[str]:
    """Return the title and the two summary lines that start every text report."""
    return [
        "",
        "=== SOC ANALYSIS REPORT ===",
        "",
        input_line(analysis["input"]),
        flagged_line(analysis),
    ]


def verdict_lines(analysis: dict) -> list[str]:
    """
    Return the line that stands in for the findings when there are none. Nothing when there are findings.

    A log in which no line was an event (no login and no web request) gives
    no findings either, but that says nothing about the logins: the file may
    be the wrong one, or in a format the tool does not read. So it gets a
    warning, not an all-clear. A log of web requests alone gets no warning.
    """
    input_part = analysis["input"]
    if input_part["events"] == 0 and input_part["web_requests"] == 0:
        if input_part["read"] is None:
            how_many = ""
        else:
            how_many = f" ({detection.plural(input_part['read'], input_part['unit'])} read)"
        return [
            "",
            f"[!] No login events were recognised in this file{how_many}. "
            "This is not the same as a clean log.",
        ]
    if not analysis["ip_results"] and not analysis["account_results"]:
        return ["", "[+] No suspicious activity detected."]
    return []


def finding_lines(finding: dict, unit: str) -> list[str]:
    """
    Return the lines of one finding: severity, rule, ATT&CK id and sentence, then its evidence.

    For example "  - [HIGH] Brute Force (T1110.001): 5 failed logins ...".
    """
    label = finding["type"]
    if finding["mitre"] is not None:
        label += f" ({finding['mitre']['id']})"
    lines = [f"  - [{finding['severity']}] {label}: {finding['details']}"]
    lines += evidence_line(finding, unit)
    return lines


def block_lines(title: str, result: dict, unit: str) -> list[str]:
    """
    Return the block of one source IP or one account: its title, its highest severity, its findings.

    title is the first line, which names the source or the account. A line
    of dashes closes the block.
    """
    lines = [
        title,
        f"Max Severity: {result['max_severity']}",
    ]
    for finding in result["findings"]:
        lines += finding_lines(finding, unit)
    lines.append(SEPARATOR)
    return lines


def ip_section(analysis: dict) -> list[str]:
    """Return the blocks of all flagged source IPs, the most severe first. Nothing when none is flagged."""
    if not analysis["ip_results"]:
        return []
    unit = analysis["input"]["unit"]
    lines = [""]
    for ip, result in sorted(analysis["ip_results"].items(), key=ip_block_order):
        lines += block_lines(f"IP: {ip} ({result['ip_context']})", result, unit)
    return lines


def account_section(analysis: dict) -> list[str]:
    """
    Return the ACCOUNTS UNDER ATTACK section. Nothing when no account is flagged.

    These are findings about one account that no single source explains,
    such as guesses from many addresses (Distributed Brute Force).
    """
    if not analysis["account_results"]:
        return []
    unit = analysis["input"]["unit"]
    lines = ["", "=== ACCOUNTS UNDER ATTACK ==="]
    for account, result in sorted(analysis["account_results"].items(), key=account_block_order):
        lines += block_lines(f"Account: {result['user']} on {result['host']}", result, unit)
    return lines


def near_miss_section(analysis: dict) -> list[str]:
    """
    Return the ALMOST FLAGGED section: what stayed just under a threshold. Nothing when there is none.

    The analysis lists the closest first. Past NEAR_MISSES_SHOWN entries the
    rest are only counted, so a big log cannot bury the findings above.
    """
    near_misses = analysis["near_misses"]
    if not near_misses:
        return []
    unit = analysis["input"]["unit"]
    lines = ["", "=== ALMOST FLAGGED ==="]
    for near_miss in near_misses[:NEAR_MISSES_SHOWN]:
        lines.append(f"  - {near_miss['type']}, {near_miss['subject']}: {near_miss['details']}")
        lines += evidence_line(near_miss, unit)
    left_out = len(near_misses) - NEAR_MISSES_SHOWN
    if left_out > 0:
        lines.append(f"  (+{left_out} more, see --json)")
    return lines


def visible_steps(steps: list[dict], current: int) -> list[dict]:
    """
    Return the steps of one rule's sweep that fit in the table: all of them, or SWEEP_COLUMNS around the current threshold.

    The current threshold sits in the middle where it can; near the ends of
    the list the window is moved so that it stays SWEEP_COLUMNS wide.
    """
    if len(steps) <= SWEEP_COLUMNS:
        return steps
    current_position = 0
    for position, step in enumerate(steps):
        if step["threshold"] == current:
            current_position = position
    start = current_position - SWEEP_COLUMNS // 2
    start = min(start, len(steps) - SWEEP_COLUMNS)
    start = max(start, 0)
    return steps[start:start + SWEEP_COLUMNS]


def sweep_table_lines(rule: str, sweep_of_rule: dict) -> list[str]:
    """
    Return the table of one rule: its name and flag, a row of thresholds and a row of how many are flagged.

    The current threshold is marked with "*". Every column is as wide as its
    widest number needs, so the two rows stay lined up.
    """
    threshold_row = "  threshold"
    flagged_row = "  flagged  "
    for step in visible_steps(sweep_of_rule["steps"], sweep_of_rule["current"]):
        threshold_text = str(step["threshold"])
        if step["threshold"] == sweep_of_rule["current"]:
            threshold_text += "*"
        flagged_text = str(step["flagged"])
        width = max(4, len(threshold_text), len(flagged_text)) + 1
        threshold_row += threshold_text.rjust(width)
        flagged_row += flagged_text.rjust(width)
    return [
        "",
        f"{rule} ({sweep_of_rule['flag']})",
        threshold_row,
        flagged_row,
    ]


def sweep_section(analysis: dict) -> list[str]:
    """Return the THRESHOLD SWEEP section (--sweep): one small table per rule the sweep covers."""
    lines = [
        "",
        "=== THRESHOLD SWEEP ===",
        "How many sources (or accounts) each rule would flag at other thresholds, same time window. "
        "* marks the current setting.",
    ]
    for rule, sweep_of_rule in analysis["sweep"].items():
        lines += sweep_table_lines(rule, sweep_of_rule)
    return lines


def skipped_section(skipped_lines: list[str]) -> list[str]:
    """
    Return the LINES NOT RECOGNISED section (--show-skipped). Nothing when the list is empty.

    The lines come straight from the log, so control characters are replaced (see printable).
    """
    if not skipped_lines:
        return []
    lines = ["", "=== LINES NOT RECOGNISED ==="]
    for message in skipped_lines:
        lines.append(printable(message))
    return lines


def text_report(analysis: dict, skipped_lines: list[str] | None = None, show_sweep: bool = False) -> str:
    """
    Return the whole text report for an analysis, ending with a line break.

    skipped_lines are the messages about lines that were not recognised, to
    be listed at the end (--show-skipped). Without them those lines are only
    counted in the header: a real auth.log is mostly about other things, and
    printing each such line would bury the report.
    show_sweep adds the THRESHOLD SWEEP section (--sweep).
    """
    if skipped_lines is None:
        skipped_lines = []
    lines = header_lines(analysis)
    lines += verdict_lines(analysis)
    lines += ip_section(analysis)
    lines += account_section(analysis)
    lines += near_miss_section(analysis)
    if show_sweep:
        lines += sweep_section(analysis)
    lines += skipped_section(skipped_lines)
    return "\n".join(lines) + "\n"


# === The JSON report ===
def json_summary(analysis: dict) -> dict:
    """
    Return the "summary" part of the JSON report: how many sources, accounts, near misses and findings.

    "findings_by_severity" counts findings, as its name says. That differs
    from the text header, which counts each source and account once.
    """
    return {
        "total_flagged_ips": len(analysis["ip_results"]),
        "total_flagged_accounts": len(analysis["account_results"]),
        "total_near_misses": len(analysis["near_misses"]),
        "findings_by_severity": findings_by_severity(analysis),
    }


def json_report(analysis: dict, include_sweep: bool = False) -> dict:
    """
    Return the JSON report: the analysis with a summary in front, ready for json.dumps.

    The parts are the analysis's own; only "ip_results" is called "results"
    here, the name the JSON report has always used for it. Unlike the text
    report, nothing is shortened: every near miss and every sweep step is in
    it. The sweep is only included when asked for (--sweep).
    """
    report = {
        "summary": json_summary(analysis),
        "input": analysis["input"],
        "thresholds": analysis["thresholds"],
        "results": analysis["ip_results"],
        "account_results": analysis["account_results"],
        "near_misses": analysis["near_misses"],
    }
    if include_sweep:
        report["sweep"] = analysis["sweep"]
    return report
