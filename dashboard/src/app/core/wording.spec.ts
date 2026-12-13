import { GOLDEN_PAIRS, goldenText } from '../../testing/golden';
import { finding, report } from '../../testing/reports';
import { Evidence, Report } from './models';
import {
  collapseNumbers,
  evidenceLine,
  evidenceText,
  flaggedBySeverity,
  flaggedText,
  formatBytes,
  hasNoEvents,
  inputText,
  noEventsText,
  NOTHING_FLAGGED_TEXT,
  plural,
  timeSpanText,
} from './wording';

/** Return every finding and near miss of a report: everything that has evidence. */
function entriesWithEvidence(golden: Report): Evidence[] {
  const entries: Evidence[] = [...golden.near_misses];
  for (const result of [...Object.values(golden.results), ...Object.values(golden.account_results)]) {
    entries.push(...result.findings);
  }
  return entries;
}

describe('the words of the command line', () => {
  it('writes a count with its noun', () => {
    expect(plural(0, 'account')).toBe('0 accounts');
    expect(plural(1, 'source IP')).toBe('1 source IP');
    expect(plural(2, 'source IP')).toBe('2 source IPs');
  });

  it('collapses runs of line numbers into ranges', () => {
    expect(collapseNumbers([])).toBe('');
    expect(collapseNumbers([6])).toBe('6');
    expect(collapseNumbers([6, 7, 8, 9, 10, 11])).toBe('6-11');
    expect(collapseNumbers([3, 4, 5, 9])).toBe('3-5, 9');
    expect(collapseNumbers([33, 34, 35, 37, 38, 39])).toBe('33-35, 37-39');
    expect(collapseNumbers([3, 6, 9])).toBe('3, 6, 9');
  });

  it('names the evidence as lines, a single line, records, and "(+N more)"', () => {
    expect(evidenceText([6, 7, 8, 9, 10, 11], 6, 'line')).toBe('lines 6-11');
    expect(evidenceText([70], 1, 'line')).toBe('line 70');
    expect(evidenceText([3, 4, 7], 3, 'record')).toBe('records 3-4, 7');
    expect(evidenceText([9], 1, 'record')).toBe('record 9');

    // The report keeps 50 numbers; 61 events were counted.
    const fifty = Array.from({ length: 50 }, (unused, index) => index + 1);
    expect(evidenceText(fifty, 61, 'line')).toBe('lines 1-50 (+11 more)');
  });

  it('writes the time of the evidence as a span, one moment, or nothing', () => {
    expect(timeSpanText('2026-07-10T22:11:03', '2026-07-10T22:11:25')).toBe(
      ' (2026-07-10 22:11:03 to 2026-07-10 22:11:25)',
    );
    expect(timeSpanText('2026-12-08T13:05:20.234220', '2026-12-08T13:05:20.234220')).toBe(
      ' (2026-12-08 13:05:20.234220)',
    );
    expect(timeSpanText(null, null)).toBe('');
  });

  it('puts both together, and writes nothing for an entry without line numbers', () => {
    const one = finding({ evidence: [70], evidence_total: 1, first_seen: '2026-12-08T13:05:20', last_seen: '2026-12-08T13:05:20' });
    const none = finding({ evidence: [], evidence_total: 0 });

    expect(evidenceLine(one, 'line')).toBe('line 70 (2026-12-08 13:05:20)');
    expect(evidenceLine(none, 'line')).toBe('');
  });

  it('says what was read, leaving out the parts that are zero', () => {
    const base = report().input;

    expect(inputText({ ...base, read: 88, events: 60, not_recognised: 13 })).toBe(
      '88 lines read, 60 login events, 13 lines not recognised',
    );
    expect(inputText({ ...base, read: 500, events: 12, web_requests: 470, not_recognised: 18 })).toBe(
      '500 lines read, 470 web requests, 12 login events, 18 lines not recognised',
    );
    expect(inputText({ ...base, read: 102, events: 0, web_requests: 102 })).toBe('102 lines read, 102 web requests');
    expect(inputText({ ...base, read: 1, events: 1 })).toBe('1 line read, 1 login event');
    expect(inputText({ ...base, read: 3, events: 0, not_recognised: 3 })).toBe(
      '3 lines read, 0 login events, 3 lines not recognised',
    );
    // An .evtx file: nothing about how much was read.
    expect(inputText({ ...base, unit: 'record', read: null, events: 40, not_recognised: null })).toBe('40 login events');
  });

  it('writes file sizes for people', () => {
    expect(formatBytes(0)).toBe('0 bytes');
    expect(formatBytes(1)).toBe('1 byte');
    expect(formatBytes(1023)).toBe('1023 bytes');
    expect(formatBytes(1024)).toBe('1 KiB');
    expect(formatBytes(1536)).toBe('1.5 KiB');
    expect(formatBytes(20 * 1024 * 1024)).toBe('20 MiB');
    expect(formatBytes(20 * 1024 * 1024 + 1)).toBe('20 MiB');
    expect(formatBytes(3.25 * 1024 * 1024 * 1024)).toBe('3.3 GiB');
  });
});

describe('the words of the command line, compared with its saved output', () => {
  for (const pair of GOLDEN_PAIRS) {
    it(`words the header and every line of evidence of ${pair.json} as ${pair.text} does`, () => {
      const golden: Report = JSON.parse(goldenText(pair.json));
      const lines = goldenText(pair.text).split('\n');

      expect(lines).toContain(`Input: ${inputText(golden.input)}`);
      expect(lines).toContain(flaggedText(golden));

      const entries = entriesWithEvidence(golden);
      expect(entries.length).toBeGreaterThan(0);
      for (const entry of entries) {
        expect(lines).toContain(`      evidence: ${evidenceLine(entry, golden.input.unit)}`);
      }
    });
  }

  it('counts each source once, under its highest severity', () => {
    const golden: Report = JSON.parse(goldenText('web_demo_json.stdout'));

    // The text header says "CRITICAL 0, HIGH 4, MEDIUM 1"; the JSON summary counts findings (7 of them HIGH or MEDIUM).
    expect(flaggedBySeverity(golden)).toEqual({ CRITICAL: 0, HIGH: 4, MEDIUM: 1 });
  });

  it('words the warning for a log without any event as the command line does', () => {
    const input = { ...report().input, read: 3, events: 0, not_recognised: 3 };

    expect(hasNoEvents(input)).toBe(true);
    expect(goldenText('no_events_text.stdout')).toContain(`[!] ${noEventsText(input)}\n`);
    // A log of web requests alone is not "without events".
    expect(hasNoEvents({ ...input, web_requests: 3 })).toBe(false);
  });

  it('leaves the number of lines out of that warning for an .evtx file', () => {
    const input = { ...report().input, unit: 'record', read: null, events: 0, not_recognised: null };

    expect(noEventsText(input)).toBe(
      'No login events were recognised in this file. This is not the same as a clean log.',
    );
  });

  it('words the all-clear as the command line does', () => {
    expect(goldenText('clean_text.stdout')).toContain(`[+] ${NOTHING_FLAGGED_TEXT}\n`);
  });
});
