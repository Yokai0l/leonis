import { finding } from '../../testing/reports';
import { detailRows, valueText } from './finding-extras';

describe('the "More" list of a finding', () => {
  it('writes texts, numbers, lists and small objects as plain text', () => {
    expect(valueText('web01')).toBe('web01');
    expect(valueText(5)).toBe('5');
    expect(valueText(['db01', 'web01'])).toBe('db01, web01');
    expect(valueText([])).toBe('none');
    expect(valueText({ '403': 2, '404': 20 })).toBe('403: 2, 404: 20');
    expect(valueText({})).toBe('none');
  });

  it('writes anything else as JSON, so that nothing is lost', () => {
    expect(valueText(null)).toBe('null');
    expect(valueText(true)).toBe('true');
    expect(valueText([['nested']])).toBe('[["nested"]]');
    expect(valueText({ deep: { er: 1 } })).toBe('{"deep":{"er":1}}');
  });

  it('lists what every finding has, then the extra fields of the rule under their own names', () => {
    const rows = detailRows(
      finding({
        type: 'Suspicious Login Success',
        mitre: { id: 'T1078', name: 'Valid Accounts' },
        hosts: ['web02'],
        users: ['deploy', 'oracle'],
        count: 0,
        evidence_total: 4,
        failures_before: 3,
        usernames_tried: 3,
        hosts_tried: 1,
      }),
    );

    expect(rows).toEqual([
      { label: 'ATT&CK technique', value: 'T1078 Valid Accounts' },
      { label: 'hosts', value: 'web02' },
      { label: 'users', value: 'deploy, oracle' },
      { label: 'count', value: '0' },
      { label: 'evidence total', value: '4' },
      { label: 'failures before', value: '3' },
      { label: 'usernames tried', value: '3' },
      { label: 'hosts tried', value: '1' },
    ]);
  });

  it('leaves the technique out for a rule without one, and says "none" for a finding without users', () => {
    const rows = detailRows(finding({ mitre: null, users: [], statuses: { '404': 20 }, sample_paths: ['/a', '/b'] }));

    expect(rows.map((row) => row.label)).toEqual(['hosts', 'users', 'count', 'evidence total', 'statuses', 'sample paths']);
    expect(rows[1].value).toBe('none');
    expect(rows[4].value).toBe('404: 20');
    expect(rows[5].value).toBe('/a, /b');
  });

  it('shows a field that a later engine adds', () => {
    const later = { ...finding(), country_codes: ['LV', 'TR'] };

    expect(detailRows(later).at(-1)).toEqual({ label: 'country codes', value: 'LV, TR' });
  });
});
