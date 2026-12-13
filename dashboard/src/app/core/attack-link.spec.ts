import { attackUrl } from './attack-link';

describe('the ATT&CK link', () => {
  it('is built for a technique and for a sub-technique', () => {
    expect(attackUrl('T1110')).toBe('https://attack.mitre.org/techniques/T1110/');
    expect(attackUrl('T1110.001')).toBe('https://attack.mitre.org/techniques/T1110/001/');
    expect(attackUrl('T1595.003')).toBe('https://attack.mitre.org/techniques/T1595/003/');
  });

  it('is not built for anything that only looks like an id', () => {
    const notIds = [
      '',
      'T111',
      'T11100',
      't1110',
      'T1110.01',
      'T1110.0001',
      'T1110.',
      'T1110/001',
      ' T1110',
      'T1110 ',
      'T1110\n',
      'TA0006',
      'T1110.001.002',
      'T1110?x=1',
      'T1110/../../evil',
      'javascript:alert(1)',
      'https://evil.example.test/T1110',
    ];

    for (const text of notIds) {
      expect(attackUrl(text), JSON.stringify(text)).toBeNull();
    }
  });
});
