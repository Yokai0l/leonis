/*
  Checking that a piece of JSON really is a report.

  TypeScript's types are promises made at build time. A file that the user
  opens, or an answer of a server, arrives at run time and can hold anything.
  isReport() looks at the value itself, field by field, before the rest of
  the app is allowed to treat it as a Report. After that check no template
  can fall over a missing list or a number where a text was expected.

  The checks are written by hand, one small function per shape of models.ts,
  so that each can be read next to the interface it stands for.
*/

import {
  AccountResult,
  Evidence,
  Finding,
  NearMiss,
  Report,
  ReportInput,
  ReportSummary,
  SEVERITIES,
  Severity,
  SourceResult,
  SweepOfRule,
  SweepStep,
} from './models';

// === Small checks ===
/** Say whether a value is a JSON object: {...}, not a list and not null. */
export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Say whether a value is a text. */
function isText(value: unknown): value is string {
  return typeof value === 'string';
}

/** Say whether a value is a number that can be shown (not NaN, not infinite). */
function isNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

/** Say whether a value is a list in which every entry passes the given check. */
function isListOf<T>(value: unknown, check: (entry: unknown) => entry is T): value is T[] {
  return Array.isArray(value) && value.every(check);
}

/** Say whether every value of an object passes the given check (the keys can be anything). */
function everyValue<T>(value: unknown, check: (entry: unknown) => entry is T): value is Record<string, T> {
  return isObject(value) && Object.values(value).every(check);
}

/** Say whether a value is one of the three severities. */
function isSeverity(value: unknown): value is Severity {
  return SEVERITIES.some((severity) => severity === value);
}

// === The parts of a report ===
/** Check the four evidence fields that findings and near misses share. */
function isEvidence(value: Record<string, unknown>): value is Record<string, unknown> & Evidence {
  return (
    (value['first_seen'] === null || isText(value['first_seen'])) &&
    (value['last_seen'] === null || isText(value['last_seen'])) &&
    isListOf(value['evidence'], isNumber) &&
    isNumber(value['evidence_total'])
  );
}

/** Check the ATT&CK label of a finding: null, or an id and a name. */
function isMitreOrNull(value: unknown): boolean {
  if (value === null) {
    return true;
  }
  return isObject(value) && isText(value['id']) && isText(value['name']);
}

/**
 * Check one finding: the fields every rule has.
 *
 * The extra fields of a rule are not checked. The page shows them as text
 * whatever they hold, and a later version of the engine may add new ones.
 */
function isFinding(value: unknown): value is Finding {
  return (
    isObject(value) &&
    isText(value['type']) &&
    isSeverity(value['severity']) &&
    isText(value['details']) &&
    isMitreOrNull(value['mitre']) &&
    isListOf(value['hosts'], isText) &&
    isListOf(value['users'], isText) &&
    isNumber(value['count']) &&
    isEvidence(value)
  );
}

/** Check the findings of one source address. */
function isSourceResult(value: unknown): value is SourceResult {
  return (
    isObject(value) &&
    isText(value['ip_context']) &&
    isSeverity(value['max_severity']) &&
    isListOf(value['findings'], isFinding)
  );
}

/** Check the findings of one account. */
function isAccountResult(value: unknown): value is AccountResult {
  return (
    isObject(value) &&
    isText(value['user']) &&
    isText(value['host']) &&
    isSeverity(value['max_severity']) &&
    isListOf(value['findings'], isFinding)
  );
}

/** Check one near miss. */
function isNearMiss(value: unknown): value is NearMiss {
  return (
    isObject(value) &&
    isText(value['type']) &&
    isText(value['subject']) &&
    isText(value['subject_kind']) &&
    isNumber(value['count']) &&
    isNumber(value['threshold']) &&
    isListOf(value['hosts'], isText) &&
    isListOf(value['users'], isText) &&
    isText(value['details']) &&
    isEvidence(value)
  );
}

/** Check the "input" part: what was read. */
function isReportInput(value: unknown): value is ReportInput {
  return (
    isObject(value) &&
    isText(value['unit']) &&
    (value['read'] === null || isNumber(value['read'])) &&
    isNumber(value['events']) &&
    isNumber(value['web_requests']) &&
    (value['not_recognised'] === null || isNumber(value['not_recognised'])) &&
    isListOf(value['ioc_rejected'], isText)
  );
}

/** Check the "summary" part: the counts at the top. */
function isReportSummary(value: unknown): value is ReportSummary {
  if (!isObject(value)) {
    return false;
  }
  const bySeverity = value['findings_by_severity'];
  return (
    isNumber(value['total_flagged_ips']) &&
    isNumber(value['total_flagged_accounts']) &&
    isNumber(value['total_near_misses']) &&
    isObject(bySeverity) &&
    SEVERITIES.every((severity) => isNumber(bySeverity[severity]))
  );
}

/** Check one column of a sweep. */
function isSweepStep(value: unknown): value is SweepStep {
  return isObject(value) && isNumber(value['threshold']) && isNumber(value['flagged']);
}

/** Check the sweep of one rule. */
function isSweepOfRule(value: unknown): value is SweepOfRule {
  return (
    isObject(value) &&
    isText(value['flag']) &&
    isNumber(value['current']) &&
    isListOf(value['steps'], isSweepStep)
  );
}

// === The whole report ===
/**
 * Say whether a value is a report as "python3 src/main.py --json" prints it.
 *
 * Every part the dashboard reads is checked. "sweep" may be missing: it is
 * only there when the sweep was asked for.
 */
export function isReport(value: unknown): value is Report {
  return (
    isObject(value) &&
    isReportSummary(value['summary']) &&
    isReportInput(value['input']) &&
    everyValue(value['thresholds'], isNumber) &&
    everyValue(value['results'], isSourceResult) &&
    everyValue(value['account_results'], isAccountResult) &&
    isListOf(value['near_misses'], isNearMiss) &&
    (value['sweep'] === undefined || everyValue(value['sweep'], isSweepOfRule))
  );
}

/**
 * Read a text as a report. null when the text is not JSON, or is JSON of another kind.
 *
 * Used for the answers of the API and for a file the user opens alike.
 */
export function readReport(text: string): Report | null {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return null;
  }
  if (isReport(value)) {
    return value;
  }
  return null;
}
