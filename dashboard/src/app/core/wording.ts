/*
  The words of the report, as the command line writes them.

  The dashboard shows the same report as "python3 src/main.py", so a count or
  a line of evidence must read the same in both. Every function here mirrors
  one function of the Python code (named in its comment), and the tests
  compare their output with the saved output of the command line
  (tests/golden/).
*/

import { Evidence, Report, ReportInput, SelfTestResult, SelfTestScenario, SEVERITIES, Severity } from './models';

/** What the report says when it has findings for nobody (reporting.verdict_lines, without the "[+] " mark). */
export const NOTHING_FLAGGED_TEXT = 'No suspicious activity detected.';

/** Return the number with its noun: "1 host", "2 hosts" (detection.plural). */
export function plural(count: number, noun: string): string {
  if (count === 1) {
    return `1 ${noun}`;
  }
  return `${count} ${noun}s`;
}

// === Evidence ===
/** Write one run of numbers: "9" for a single number, "3-5" for a run (reporting.number_range). */
function numberRange(first: number, last: number): string {
  if (first === last) {
    return String(first);
  }
  return `${first}-${last}`;
}

/**
 * Write rising numbers short, with runs as ranges: [3, 4, 5, 9] gives "3-5, 9" (reporting.collapse_numbers).
 *
 * A finding can point at fifty lines in a row. Written one by one they
 * would hide the one gap that matters.
 */
export function collapseNumbers(numbers: number[]): string {
  const runs: string[] = [];
  let runStart: number | null = null;
  let runEnd = 0;
  for (const number of numbers) {
    if (runStart === null) {
      runStart = number;
    } else if (number !== runEnd + 1) {
      // A gap: the run so far is complete.
      runs.push(numberRange(runStart, runEnd));
      runStart = number;
    }
    runEnd = number;
  }
  if (runStart !== null) {
    runs.push(numberRange(runStart, runEnd));
  }
  return runs.join(', ');
}

/**
 * Name the lines (or records) of the evidence: "line 6", "lines 3-5, 9", "lines 1-50 (+11 more)" (reporting.evidence_text).
 *
 * unit is "line" or "record". The report keeps at most 50 numbers; total
 * says how many there were in all.
 */
export function evidenceText(lineNumbers: number[], total: number, unit: string): string {
  const noun = total === 1 ? unit : unit + 's';
  let text = `${noun} ${collapseNumbers(lineNumbers)}`;
  const leftOut = total - lineNumbers.length;
  if (leftOut > 0) {
    text += ` (+${leftOut} more)`;
  }
  return text;
}

/** Write an ISO time the way a person reads it: the "T" becomes a space (reporting.readable_time). */
function readableTime(isoText: string): string {
  return isoText.replace('T', ' ');
}

/**
 * Write when the evidence happened, in brackets with a space in front (reporting.time_span_text).
 *
 * " (a to b)", " (a)" for one moment, and "" when the evidence has no time,
 * so that no empty brackets are shown.
 */
export function timeSpanText(firstSeen: string | null, lastSeen: string | null): string {
  if (firstSeen === null) {
    return '';
  }
  if (lastSeen === null || firstSeen === lastSeen) {
    return ` (${readableTime(firstSeen)})`;
  }
  return ` (${readableTime(firstSeen)} to ${readableTime(lastSeen)})`;
}

/**
 * Return what stands behind "evidence: " under a finding or near miss (reporting.evidence_line).
 *
 * For example "lines 6-11 (2026-07-10 22:11:03 to 2026-07-10 22:11:25)".
 * "" when the entry points at no line.
 */
export function evidenceLine(entry: Evidence, unit: string): string {
  if (entry.evidence.length === 0) {
    return '';
  }
  return evidenceText(entry.evidence, entry.evidence_total, unit) + timeSpanText(entry.first_seen, entry.last_seen);
}

// === The header ===
/**
 * Say what was read: "500 lines read, 470 web requests, 12 login events, 18 lines not recognised".
 *
 * This is the line of the text report behind "Input: " (reporting.input_line):
 * - the web requests are only named when there are some;
 * - the login events are left out when there are none but there are web requests;
 * - the lines not recognised only appear when there are some;
 * - an .evtx file does not say how many records it holds, so "read" is then left out.
 */
export function inputText(input: ReportInput): string {
  const parts: string[] = [];
  if (input.read !== null) {
    parts.push(`${plural(input.read, input.unit)} read`);
  }
  if (input.web_requests > 0) {
    parts.push(plural(input.web_requests, 'web request'));
  }
  if (input.events > 0 || input.web_requests === 0) {
    parts.push(plural(input.events, 'login event'));
  }
  if (input.not_recognised !== null && input.not_recognised > 0) {
    parts.push(`${plural(input.not_recognised, input.unit)} not recognised`);
  }
  return parts.join(', ');
}

/**
 * Count the flagged sources and accounts by their highest severity (reporting.flagged_by_severity).
 *
 * Each source and each account is counted once, so the three numbers add
 * up to the number of cards on the Results screen. (The "summary" of the
 * JSON counts findings instead.)
 */
export function flaggedBySeverity(report: Report): Record<Severity, number> {
  const counts: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
  for (const result of Object.values(report.results)) {
    counts[result.max_severity] += 1;
  }
  for (const result of Object.values(report.account_results)) {
    counts[result.max_severity] += 1;
  }
  return counts;
}

/**
 * Write the "Flagged" line of the text report (reporting.flagged_line).
 *
 * "Flagged: 4 source IPs, 0 accounts | CRITICAL 1, HIGH 2, MEDIUM 1 | almost flagged: 3".
 * The Results screen shows these numbers as separate counters; this one
 * line is what a screen reader hears, and what the tests compare with the
 * command line's output.
 */
export function flaggedText(report: Report): string {
  const counts = flaggedBySeverity(report);
  const severityParts = SEVERITIES.map((severity) => `${severity} ${counts[severity]}`);
  const sources = plural(Object.keys(report.results).length, 'source IP');
  const accounts = plural(Object.keys(report.account_results).length, 'account');
  return `Flagged: ${sources}, ${accounts} | ${severityParts.join(', ')} | almost flagged: ${report.near_misses.length}`;
}

// === The line that stands in for the findings when there are none ===
/**
 * Say whether the log gave no event of any kind: no login and no web request.
 *
 * Such a report has no findings, but that says nothing about the log: the
 * file may be the wrong one. It gets a warning instead of an all-clear.
 */
export function hasNoEvents(input: ReportInput): boolean {
  return input.events === 0 && input.web_requests === 0;
}

/**
 * Write the warning for a log without any event (reporting.verdict_lines, without the "[!] " mark).
 *
 * "No login events were recognised in this file (3 lines read). This is not the same as a clean log."
 */
export function noEventsText(input: ReportInput): string {
  let howMany = '';
  if (input.read !== null) {
    howMany = ` (${plural(input.read, input.unit)} read)`;
  }
  return `No login events were recognised in this file${howMany}. This is not the same as a clean log.`;
}

// === The self-test ===
/**
 * Write the last column of the self-test table (selftest.caught_by_text).
 *
 * The rule and severity that caught the scenario ("Brute Force (HIGH)"),
 * the near miss ("almost: Brute Force"), or "-" when nothing names the attacker.
 */
export function caughtByText(scenario: SelfTestScenario): string {
  if (scenario.caught_by !== null) {
    return `${scenario.caught_by.rule} (${scenario.caught_by.severity})`;
  }
  if (scenario.almost_by !== null) {
    return `almost: ${scenario.almost_by}`;
  }
  return '-';
}

/** Write the summary line of the self-test: "13 caught, 5 almost, 5 missed" (selftest.summary_line). */
export function selfTestSummaryText(summary: SelfTestResult['summary']): string {
  return `${summary.caught} caught, ${summary.almost} almost, ${summary.missed} missed`;
}

/**
 * Say whether the address a scenario tried to get blamed stayed clean (selftest.framing_lines).
 *
 * "the framed address 10.0.0.5 stayed clean", or "... WAS FLAGGED".
 */
export function framingText(scenario: SelfTestScenario): string {
  const outcome = scenario.framed_address_clean ? 'stayed clean' : 'WAS FLAGGED';
  return `the framed address ${scenario.framed_address} ${outcome}`;
}

// === File sizes ===
/** The size units of formatBytes: each is 1024 of the one before. */
const SIZE_UNITS = ['bytes', 'KiB', 'MiB', 'GiB'];

/**
 * Write a number of bytes for people: "512 bytes", "1.5 KiB", "20 MiB".
 *
 * One digit behind the point, and none when it would be a zero. The
 * command line prints no file sizes, so this wording is the dashboard's own.
 */
export function formatBytes(bytes: number): string {
  let amount = bytes;
  let unit = 0;
  while (amount >= 1024 && unit < SIZE_UNITS.length - 1) {
    amount /= 1024;
    unit += 1;
  }
  if (unit === 0) {
    return plural(amount, 'byte');
  }
  // toFixed(1) rounds to one digit: 1.46 becomes "1.5". Number() drops a ".0".
  return `${Number(amount.toFixed(1))} ${SIZE_UNITS[unit]}`;
}
