/*
  The "More" list of a finding: its hosts, users and count, and the extra fields of its rule.

  Every rule adds fields of its own to a finding ("sources" on Distributed
  Brute Force, "statuses" on Web Scanning, ...), and a later engine may add
  more. So the list is not written rule by rule: every field that is not one
  of the common ones is shown, under its own name, as text.
*/

import { Finding } from './models';

/** One line of the list: a name and a value, both plain text. */
export interface DetailRow {
  label: string;
  value: string;
}

/** The fields every finding has. The card shows them itself, so they are not "extras". */
const COMMON_FIELDS = [
  'type',
  'severity',
  'details',
  'mitre',
  'hosts',
  'users',
  'count',
  'first_seen',
  'last_seen',
  'evidence',
  'evidence_total',
];

/** What stands in for a list without entries. */
const NOTHING = 'none';

/** Say whether a value is a text or a number, which can be written as it is. */
function isPlain(value: unknown): value is string | number {
  return typeof value === 'string' || typeof value === 'number';
}

/**
 * Write any value of a finding as one text.
 *
 * - a text or a number: as it is;
 * - a list of those: joined with commas ("none" when it is empty);
 * - an object of those, such as status code -> count: "404: 20, 403: 2";
 * - anything else: as JSON, so that nothing is ever lost or guessed at.
 */
export function valueText(value: unknown): string {
  if (isPlain(value)) {
    return String(value);
  }
  if (Array.isArray(value) && value.every(isPlain)) {
    return value.length === 0 ? NOTHING : value.join(', ');
  }
  if (typeof value === 'object' && value !== null && !Array.isArray(value) && Object.values(value).every(isPlain)) {
    const pairs = Object.entries(value).map(([key, entry]) => `${key}: ${entry}`);
    return pairs.length === 0 ? NOTHING : pairs.join(', ');
  }
  return JSON.stringify(value) ?? NOTHING;
}

/** Turn a field name into a label: "failures_before" becomes "failures before". */
function labelOf(fieldName: string): string {
  return fieldName.replaceAll('_', ' ');
}

/**
 * Return the lines of the "More" list of a finding.
 *
 * First what every finding has (the technique, hosts, users, the count and
 * how much evidence there is), then the extra fields of its rule in the
 * order the engine wrote them.
 */
export function detailRows(finding: Finding): DetailRow[] {
  const rows: DetailRow[] = [];
  if (finding.mitre !== null) {
    rows.push({ label: 'ATT&CK technique', value: `${finding.mitre.id} ${finding.mitre.name}` });
  }
  rows.push({ label: 'hosts', value: valueText(finding.hosts) });
  rows.push({ label: 'users', value: valueText(finding.users) });
  rows.push({ label: 'count', value: valueText(finding.count) });
  rows.push({ label: 'evidence total', value: valueText(finding.evidence_total) });
  for (const [name, value] of Object.entries(finding)) {
    if (!COMMON_FIELDS.includes(name)) {
      rows.push({ label: labelOf(name), value: valueText(value) });
    }
  }
  return rows;
}
