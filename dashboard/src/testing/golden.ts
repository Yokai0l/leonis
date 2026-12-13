/*
  The saved outputs of the command line (leonis/tests/golden/), for the tests.

  These files are what "python3 src/main.py" really printed for the sample
  logs; the core test suite compares them byte for byte. Reading them here
  lets the dashboard's tests check against the real thing: that isReport
  accepts every real report, and that the dashboard words a line of evidence
  exactly as the command line does.
*/

import { readdirSync, readFileSync } from 'node:fs';

/** The folder, seen from dashboard/, which is where "ng test" runs. */
const GOLDEN_FOLDER = '../tests/golden';

/** Return the text of one golden file, for example goldenText('web_demo_text.stdout'). */
export function goldenText(name: string): string {
  return readFileSync(`${GOLDEN_FOLDER}/${name}`, 'utf8');
}

/** Return the names of the golden files that hold a JSON object, sorted. */
export function goldenJsonNames(): string[] {
  return readdirSync(GOLDEN_FOLDER)
    .filter((name) => goldenText(name).startsWith('{'))
    .sort();
}

/**
 * The pairs of golden files that show one analysis twice: as JSON and as text.
 *
 * Each pair was made with the same log, IOC list and flags, once with
 * --json and once without (see tests/update_golden.py).
 */
export const GOLDEN_PAIRS = [
  { json: 'auth_ioc_json.stdout', text: 'auth_ioc_text.stdout' },
  { json: 'windows_ioc_json.stdout', text: 'windows_ioc_text.stdout' },
  { json: 'skips_json.stdout', text: 'skips_text.stdout' },
  { json: 'non_ascii_json.stdout', text: 'non_ascii_text.stdout' },
  { json: 'web_demo_json.stdout', text: 'web_demo_text.stdout' },
];
