import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { RulesAnswer } from '../../core/models';
import { LOG_LIMITS, RULE_INFO } from '../../core/rule-info';
import { THRESHOLD_INFO } from '../../core/threshold-info';
import { RulesPage } from './rules';

/**
 * What GET /api/rules answers, cut down to five rules. Two things differ from
 * the real answer on purpose: the Brute Force default is 8, and the last
 * rule is one this dashboard has never heard of.
 */
const ANSWER: RulesAnswer = {
  rules: [
    { name: 'IOC Match', mitre: null },
    { name: 'Brute Force', mitre: { id: 'T1110.001', name: 'Brute Force: Password Guessing' } },
    { name: 'Slow Brute Force', mitre: { id: 'T1110.001', name: 'Brute Force: Password Guessing' } },
    { name: 'Web Scanning', mitre: { id: 'T1595.003', name: 'Active Scanning: Wordlist Scanning' } },
    { name: 'Cloud Login From Two Countries', mitre: { id: 'not-an-id', name: 'A technique of a later version' } },
  ],
  thresholds: { bf_threshold: 8, time_window_minutes: 5, slow_threshold: 20, slow_window_hours: 24, web_scan_threshold: 15 },
  limits: { max_log_bytes: 20971520, max_ioc_bytes: 1048576 },
  samples: [],
};

describe('RulesPage', () => {
  let fixture: ComponentFixture<RulesPage>;
  let page: HTMLElement;
  let server: HttpTestingController;

  beforeEach(async () => {
    TestBed.configureTestingModule({ providers: [provideHttpClient(), provideHttpClientTesting()] });
    server = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(RulesPage);
    page = fixture.nativeElement;
    await fixture.whenStable();
  });

  afterEach(() => {
    server.verify();
  });

  /** Answer the call the page makes when it starts. */
  async function answer(): Promise<void> {
    server.expectOne('/api/rules').flush(ANSWER);
    await fixture.whenStable();
  }

  /** The text of an element with every run of white space as one space. */
  function textOf(element: Element | null): string {
    return (element?.textContent ?? '').replace(/\s+/g, ' ').trim();
  }

  const row = (index: number) => Array.from(page.querySelectorAll('tbody tr')[index].children);

  it('lists the rules in the order of the API', async () => {
    await answer();

    expect(Array.from(page.querySelectorAll('tbody th')).map(textOf)).toEqual(ANSWER.rules.map((rule) => rule.name));
  });

  it('shows the ATT&CK label of a rule as a link with the name of the technique, or "none"', async () => {
    await answer();

    expect(textOf(row(0)[1])).toBe('none');
    const link = row(1)[1].querySelector('a') as HTMLAnchorElement;
    expect(link.getAttribute('href')).toBe('https://attack.mitre.org/techniques/T1110/001/');
    expect(link.rel).toBe('noopener noreferrer');
    expect(link.target).toBe('_blank');
    expect(textOf(link)).toBe('T1110.001');
    // The name of the technique stands under its id.
    expect(textOf(row(1)[1].querySelector('.technique-name'))).toBe('Brute Force: Password Guessing');
  });

  it('shows the threshold that drives each rule with the default the API names', async () => {
    await answer();

    expect(textOf(row(0)[2])).toBe('no threshold');
    // 8, not the 5 of the real engine: the number is the API's, not the dashboard's.
    expect(textOf(row(1)[2])).toBe('Brute Force: guesses: 8');
    expect(Array.from(row(2)[2].querySelectorAll('.threshold')).map(textOf)).toEqual([
      'Slow Brute Force: guesses: 20',
      'Slow window (hours): 24',
    ]);
    expect(textOf(row(3)[2])).toBe('Web Scanning: paths: 15');
  });

  it('says in a sentence what each rule looks for', async () => {
    await answer();

    expect(textOf(row(1)[3])).toBe('Guesses at one user on one host within the time window.');
    expect(textOf(row(3)[3])).toBe('Many different paths answered 400, 403 or 404 within the time window.');
  });

  it('still lists a rule it has no sentence for, with its label as plain text when the id is not a technique id', async () => {
    await answer();

    expect(textOf(row(4)[0])).toBe('Cloud Login From Two Countries');
    expect(row(4)[1].querySelector('a')).toBeNull();
    expect(textOf(row(4)[1].querySelector('app-technique-link'))).toBe('not-an-id');
    expect(textOf(row(4)[1].querySelector('.technique-name'))).toBe('A technique of a later version');
    expect(textOf(row(4)[2])).toBe('no threshold');
    expect(textOf(row(4)[3])).toBe('');
  });

  it('names the default time window', async () => {
    await answer();

    expect(page.textContent).toContain('The time window is 5 minutes by default.');
  });

  it('lists under the table what the logs cannot show, also while the API has not answered', async () => {
    expect(textOf(page.querySelector('section h2'))).toBe('What the logs cannot show');
    expect(page.querySelectorAll('section li').length).toBe(LOG_LIMITS.length);

    await answer();

    expect(Array.from(page.querySelectorAll('section li')).map(textOf)).toEqual(LOG_LIMITS);
  });

  it('shows the one line of an error and asks again on request', async () => {
    server.expectOne('/api/rules').flush({ error: 'The analysis failed unexpectedly.' }, { status: 500, statusText: 'Server Error' });
    await fixture.whenStable();

    expect(textOf(page.querySelector('[role=alert]'))).toBe('The analysis failed unexpectedly.');
    expect(page.querySelector('table')).toBeNull();

    (Array.from(page.querySelectorAll('button')).find((button) => textOf(button) === 'Ask the API again') as HTMLButtonElement).click();
    await fixture.whenStable();
    await answer();

    expect(page.querySelector('[role=alert]')).toBeNull();
    expect(page.querySelectorAll('tbody tr').length).toBe(5);
  });
});

describe('what the dashboard knows about the rules', () => {
  it('has a sentence for each of the thirteen rules of version 1.0, in the engine\'s order', () => {
    // The order of detection.RULE_ORDER, which GET /api/rules sends.
    expect(RULE_INFO.map((rule) => rule.name)).toEqual([
      'IOC Match',
      'Suspicious Login Success',
      'Possible Web Login Success',
      'Brute Force',
      'Slow Brute Force',
      'Web Login Brute Force',
      'Password Spraying',
      'Multi-Host Targeting',
      'Log Injection Attempt',
      'Sensitive File Request',
      'Web Scanning',
      'Scanner Tool Seen',
      'Distributed Brute Force',
    ]);
    for (const rule of RULE_INFO) {
      expect(rule.looksFor.length, rule.name).toBeGreaterThan(20);
    }
  });

  it('only names thresholds that exist', () => {
    const known = THRESHOLD_INFO.map((threshold) => threshold.name);

    for (const rule of RULE_INFO) {
      for (const name of rule.thresholds) {
        expect(known, `${rule.name}: ${name}`).toContain(name);
      }
    }
  });
});
