import { TestBed } from '@angular/core/testing';
import { GOLDEN_PAIRS, goldenText } from '../../testing/golden';
import { finding, report, sampleReport } from '../../testing/reports';
import { Report } from './models';
import { accountsInOrder, ReportStore, rulesIn, sourcesInOrder } from './report.store';

describe('ReportStore', () => {
  let store: ReportStore;

  beforeEach(() => {
    store = TestBed.inject(ReportStore);
    store.setReport(sampleReport(), '{"the": "text"}', 'modern_auth.log');
  });

  /** The addresses (or account names) of the cards that are shown. */
  function keys(subjects: { key: string }[]): string[] {
    return subjects.map((subject) => subject.key);
  }

  // === The report itself ===
  it('starts without a report', () => {
    const empty = TestBed.runInInjectionContext(() => new ReportStore());

    expect(empty.report()).toBeNull();
    expect(empty.sources()).toEqual([]);
    expect(empty.shownNearMisses()).toEqual([]);
    expect(empty.rulesPresent()).toEqual([]);
  });

  it('keeps the report, the text it arrived as, and where it came from', () => {
    expect(store.report()?.summary.total_flagged_ips).toBe(6);
    expect(store.reportText()).toBe('{"the": "text"}');
    expect(store.sourceLabel()).toBe('modern_auth.log');
  });

  it('lists the sources in the order of the text report: by severity, then by address as a number', () => {
    expect(keys(store.sources())).toEqual([
      '198.51.100.90',
      '9.9.9.9',
      '10.20.0.66',
      '2001:db8::7',
      'scanner.example.test',
      '203.0.113.45',
    ]);
    expect(store.sources()[0].context).toBe('external');
    expect(store.accounts()[0].title).toBe('postgres on db01');
  });

  it('offers the rules of the report, findings and near misses, in the order of the Rules screen', () => {
    expect(store.rulesPresent()).toEqual([
      'Suspicious Login Success',
      'Brute Force',
      'Slow Brute Force',
      'Password Spraying',
      'Multi-Host Targeting',
      'Scanner Tool Seen',
      'Distributed Brute Force',
    ]);
  });

  it('puts a rule the dashboard does not know behind the known ones', () => {
    const changed = sampleReport();
    changed.near_misses[0].type = 'A Rule Of Version 2';

    expect(rulesIn(changed).at(-1)).toBe('A Rule Of Version 2');
  });

  it('forgets everything when the report is cleared', () => {
    store.text.set('root');
    store.clear();

    expect(store.report()).toBeNull();
    expect(store.reportText()).toBe('');
    expect(store.sourceLabel()).toBe('');
    expect(store.text()).toBe('');
  });

  // === The filters ===
  it('shows everything while no filter is set', () => {
    expect(store.filtersActive()).toBe(false);
    expect(store.shownSources().length).toBe(6);
    expect(store.shownAccounts().length).toBe(1);
    expect(store.shownNearMisses().length).toBe(2);
    expect(store.countText()).toBe('Showing 6 of 6 source IPs, 1 of 1 account, 2 of 2 almost flagged.');
  });

  it('filters by the highest severity of a source or account', () => {
    store.toggleSeverity('HIGH');

    expect(store.filtersActive()).toBe(true);
    expect(keys(store.shownSources())).toEqual(['198.51.100.90', '203.0.113.45']);
    expect(store.shownAccounts()).toEqual([]);
    // Near misses have no severity, so this filter leaves them alone.
    expect(store.shownNearMisses().length).toBe(2);

    store.toggleSeverity('HIGH');
    expect(store.shownSources().length).toBe(6);
  });

  it('counts the highest severity, not the severity of each finding', () => {
    store.toggleSeverity('MEDIUM');

    // 198.51.100.90 has a MEDIUM finding too, but it is a CRITICAL source and stays.
    expect(keys(store.shownSources())).not.toContain('203.0.113.45');
    expect(keys(store.shownSources())).toContain('198.51.100.90');
  });

  it('filters by rule: a card is shown whole when one of its findings is of that rule', () => {
    store.rule.set('Password Spraying');

    expect(keys(store.shownSources())).toEqual(['198.51.100.90']);
    expect(store.shownSources()[0].findings.length).toBe(2);
    expect(store.shownAccounts()).toEqual([]);
    expect(store.shownNearMisses().map((nearMiss) => nearMiss.subject)).toEqual(['203.0.113.77']);
  });

  it('filters by text in the address, the user names and the hosts, in any letter case', () => {
    store.text.set('198.51');
    expect(keys(store.shownSources())).toEqual(['198.51.100.90']);

    store.text.set('ROOT');
    expect(keys(store.shownSources())).toEqual(['9.9.9.9']);

    store.text.set('postmaster');
    expect(keys(store.shownSources())).toEqual(['2001:db8::7']);

    store.text.set('  db01 ');
    expect(keys(store.shownSources())).toEqual(['10.20.0.66']);
    expect(keys(store.shownAccounts())).toEqual(['postgres@db01']);
    expect(store.shownNearMisses().map((nearMiss) => nearMiss.subject)).toEqual(['10.20.0.44']);
  });

  it('finds an account by its user, and a near miss by its subject', () => {
    store.text.set('postgres');
    expect(keys(store.shownAccounts())).toEqual(['postgres@db01']);
    expect(store.shownSources()).toEqual([]);

    store.text.set('203.0.113.77');
    expect(store.shownNearMisses().length).toBe(1);
  });

  it('reads a finding with a million host names: a saved report can hold a list of any length', () => {
    // The engine cuts these lists at 50 names, but a saved report is a file that anybody can have written.
    const hosts = Array.from({ length: 1000000 }, (unused, index) => `host${index}`);
    const users = Array.from({ length: 1000000 }, (unused, index) => `user${index}`);
    const huge = report({
      results: {
        '203.0.113.5': { ip_context: 'external', max_severity: 'HIGH', findings: [finding({ hosts, users })] },
      },
      account_results: {
        'root@web01': { user: 'root', host: 'web01', max_severity: 'HIGH', findings: [finding({ hosts, users })] },
      },
    });

    store.setReport(huge, '{}', 'huge.json');
    store.text.set('HOST999999');

    expect(keys(store.shownSources())).toEqual(['203.0.113.5']);
    expect(keys(store.shownAccounts())).toEqual(['root@web01']);
  });

  it('applies all filters together', () => {
    store.text.set('web');
    expect(keys(store.shownSources())).toEqual(['198.51.100.90', '9.9.9.9', '10.20.0.66', 'scanner.example.test']);

    store.rule.set('Brute Force');
    expect(keys(store.shownSources())).toEqual(['9.9.9.9']);

    store.toggleSeverity('HIGH');
    expect(store.shownSources()).toEqual([]);
  });

  it('says so when the filters leave nothing', () => {
    expect(store.nothingShown()).toBe(false);

    store.text.set('no such thing anywhere');

    expect(store.nothingShown()).toBe(true);
    expect(store.countText()).toBe('Showing 0 of 6 source IPs, 0 of 1 account, 0 of 2 almost flagged.');
  });

  it('clears the filters on request, and when another report is put in', () => {
    store.toggleSeverity('CRITICAL');
    store.rule.set('Brute Force');
    store.text.set('root');

    store.clearFilters();
    expect(store.filtersActive()).toBe(false);
    expect(store.shownSources().length).toBe(6);

    store.text.set('root');
    store.setReport(report(), '{}', 'clean.log');
    expect(store.text()).toBe('');
    expect(store.filtersActive()).toBe(false);
  });
});

describe('the order of the cards, compared with the saved output of the command line', () => {
  for (const pair of GOLDEN_PAIRS) {
    it(`lists the sources of ${pair.json} in the order of ${pair.text}`, () => {
      const golden: Report = JSON.parse(goldenText(pair.json));
      const lines = goldenText(pair.text).split('\n');

      const blocks = lines.filter((line) => line.startsWith('IP: '));
      const cards = sourcesInOrder(golden).map((subject) => `IP: ${subject.title} (${subject.context})`);
      expect(cards).toEqual(blocks);

      const accountBlocks = lines.filter((line) => line.startsWith('Account: '));
      expect(accountsInOrder(golden).map((subject) => `Account: ${subject.title}`)).toEqual(accountBlocks);
    });
  }
});
