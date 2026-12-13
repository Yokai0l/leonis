import { goldenJsonNames, goldenText } from '../../testing/golden';
import { finding, report, sampleReport } from '../../testing/reports';
import { isReport, readReport } from './report-guards';

/** The one golden JSON file that is not a report: it lists the exit codes of the golden cases. */
const NOT_A_REPORT = 'exit_codes.json';

/** Return a real report of the command line as a plain value that a test may change. */
function realReport(): Record<string, any> {
  return JSON.parse(goldenText('web_demo_json.stdout'));
}

describe('isReport', () => {
  it('accepts every JSON report the command line saved in tests/golden', () => {
    const names = goldenJsonNames().filter((name) => name !== NOT_A_REPORT);

    // There are eight today. The number is checked so that an empty folder cannot pass.
    expect(names.length).toBeGreaterThanOrEqual(8);
    for (const name of names) {
      expect(isReport(JSON.parse(goldenText(name))), name).toBe(true);
    }
  });

  it('refuses the golden JSON file that is not a report', () => {
    expect(goldenJsonNames()).toContain(NOT_A_REPORT);
    expect(isReport(JSON.parse(goldenText(NOT_A_REPORT)))).toBe(false);
  });

  it('accepts the made-up reports of the tests, with and without a sweep', () => {
    expect(isReport(report())).toBe(true);
    expect(isReport(sampleReport())).toBe(true);
  });

  it('accepts the report of an .evtx file, which cannot say how much was read', () => {
    const evtx = report();
    evtx.input = { ...evtx.input, unit: 'record', read: null, not_recognised: null };

    expect(isReport(evtx)).toBe(true);
  });

  it('accepts a finding with an extra field it has never heard of', () => {
    const changed = realReport();
    changed['results']['192.0.2.15']['findings'][0]['field_of_a_later_version'] = { any: ['thing'] };

    expect(isReport(changed)).toBe(true);
  });

  it('refuses values that are not an object', () => {
    for (const value of [null, undefined, 'report', 7, true, [], [report()]]) {
      expect(isReport(value)).toBe(false);
    }
  });

  it('refuses a report with one part missing', () => {
    for (const part of ['summary', 'input', 'thresholds', 'results', 'account_results', 'near_misses']) {
      const changed = realReport();
      delete changed[part];
      expect(isReport(changed), part).toBe(false);
    }
  });

  it('refuses a report with one field of the wrong kind', () => {
    // Each entry changes one thing in a real report. Every result must be refused.
    const changes: Record<string, (changed: Record<string, any>) => void> = {
      'results is a list': (changed) => (changed['results'] = []),
      'near_misses is an object': (changed) => (changed['near_misses'] = {}),
      'a threshold is a text': (changed) => (changed['thresholds']['bf_threshold'] = '5'),
      'the lines read are a text': (changed) => (changed['input']['read'] = '102'),
      'web_requests is missing': (changed) => delete changed['input']['web_requests'],
      'ioc_rejected holds a number': (changed) => (changed['input']['ioc_rejected'] = [7]),
      'a severity count is missing': (changed) => delete changed['summary']['findings_by_severity']['HIGH'],
      'a total is null': (changed) => (changed['summary']['total_flagged_ips'] = null),
      'a source has no findings list': (changed) => delete changed['results']['192.0.2.15']['findings'],
      'a source has an unknown severity': (changed) => (changed['results']['192.0.2.15']['max_severity'] = 'LOW'),
      'a finding is a text': (changed) => (changed['results']['192.0.2.15']['findings'][0] = 'IOC Match'),
      'a finding has no details': (changed) => delete changed['results']['192.0.2.15']['findings'][0]['details'],
      'a finding has an unknown severity': (changed) =>
        (changed['results']['192.0.2.15']['findings'][0]['severity'] = 'critical'),
      'the ATT&CK label is a text': (changed) => (changed['results']['203.0.113.45']['findings'][0]['mitre'] = 'T1078'),
      'the ATT&CK label has no id': (changed) =>
        (changed['results']['203.0.113.45']['findings'][0]['mitre'] = { name: 'Valid Accounts' }),
      'the hosts are one text': (changed) => (changed['results']['192.0.2.15']['findings'][0]['hosts'] = 'web'),
      'the evidence holds a text': (changed) => (changed['results']['192.0.2.15']['findings'][0]['evidence'] = ['25']),
      'the evidence total is missing': (changed) =>
        delete changed['results']['192.0.2.15']['findings'][0]['evidence_total'],
      'first_seen is a number': (changed) => (changed['results']['192.0.2.15']['findings'][0]['first_seen'] = 2026),
      'a near miss has no subject': (changed) => delete changed['near_misses'][0]['subject'],
      'a near miss has no threshold': (changed) => delete changed['near_misses'][0]['threshold'],
      'the sweep is a list': (changed) => (changed['sweep'] = []),
      'a sweep has no current threshold': (changed) => delete changed['sweep']['Brute Force']['current'],
      'a sweep step has no count': (changed) => delete changed['sweep']['Brute Force']['steps'][0]['flagged'],
    };

    for (const [what, change] of Object.entries(changes)) {
      const changed = realReport();
      change(changed);
      expect(isReport(changed), what).toBe(false);
    }
  });

  it('refuses an account without its user and host', () => {
    const changed = sampleReport() as Record<string, any>;
    delete changed['account_results']['postgres@db01']['user'];

    expect(isReport(changed)).toBe(false);
  });

  it('refuses a number that cannot be shown', () => {
    const changed = report({ results: { '9.9.9.9': { ip_context: 'external', max_severity: 'HIGH', findings: [] } } });
    changed.results['9.9.9.9'].findings.push(finding({ count: Number.NaN }));

    expect(isReport(changed)).toBe(false);
  });
});

describe('readReport', () => {
  it('returns the report that a text holds', () => {
    const text = goldenText('web_demo_json.stdout');

    expect(readReport(text)?.summary.total_flagged_ips).toBe(5);
  });

  it('returns null for a text that is not JSON', () => {
    expect(readReport('')).toBeNull();
    expect(readReport('=== SOC ANALYSIS REPORT ===')).toBeNull();
    expect(readReport('{"summary": ')).toBeNull();
  });

  it('returns null for JSON that is not a report', () => {
    expect(readReport('[]')).toBeNull();
    expect(readReport('{"status": "ok", "version": "1.0"}')).toBeNull();
    expect(readReport(goldenText(NOT_A_REPORT))).toBeNull();
  });
});
