import { TestBed } from '@angular/core/testing';
import { finding, nearMiss, report, sampleReport } from '../../testing/reports';
import { goldenText } from '../../testing/golden';
import { Report } from '../core/models';
import { sourcesInOrder, accountsInOrder } from '../core/report.store';
import { ErrorBanner } from './error-banner/error-banner';
import { EvidenceLines } from './evidence-lines/evidence-lines';
import { NearMissList, NEAR_MISSES_SHOWN } from './near-miss-list/near-miss-list';
import { SeverityBadge } from './severity-badge/severity-badge';
import { FINDINGS_SHOWN, SubjectCard } from './subject-card/subject-card';
import { REJECTED_SHOWN, SummaryBar } from './summary-bar/summary-bar';

/*
  The small components that only show what they are given. Each test draws
  one of them with some inputs and reads the page.
*/

/** Draw a component with the given inputs and return its element. */
async function draw(component: any, inputs: Record<string, unknown>): Promise<HTMLElement> {
  const fixture = TestBed.createComponent(component);
  for (const [name, value] of Object.entries(inputs)) {
    fixture.componentRef.setInput(name, value);
  }
  await fixture.whenStable();
  return fixture.nativeElement as HTMLElement;
}

/** The text of an element with every run of white space as one space. */
function textOf(element: Element | null): string {
  return (element?.textContent ?? '').replace(/\s+/g, ' ').trim();
}

describe('SeverityBadge', () => {
  it('shows the word, with a colour class of its own for each severity', async () => {
    for (const [severity, colour] of [['CRITICAL', 'critical'], ['HIGH', 'high'], ['MEDIUM', 'medium']]) {
      const badge = (await draw(SeverityBadge, { severity })).querySelector('.badge')!;
      expect(textOf(badge)).toBe(severity);
      expect(badge.classList.contains(colour)).toBe(true);
    }
  });

  it('puts a count behind the word when it is given one', async () => {
    expect(textOf(await draw(SeverityBadge, { severity: 'HIGH', count: 6 }))).toBe('HIGH 6');
    expect(textOf(await draw(SeverityBadge, { severity: 'CRITICAL', count: 0 }))).toBe('CRITICAL 0');
  });

  it('shows any other word as text without a colour', async () => {
    const badge = (await draw(SeverityBadge, { severity: '<b>LOW</b>' })).querySelector('.badge')!;

    expect(badge.textContent).toBe('<b>LOW</b>');
    expect(badge.className).toBe('badge');
  });
});

describe('ErrorBanner', () => {
  it('shows nothing without a message, and the message as an alert', async () => {
    expect((await draw(ErrorBanner, {})).querySelector('[role=alert]')).toBeNull();

    const banner = await draw(ErrorBanner, { message: "year: '<i>x</i>' is not a year from 1 to 9999" });
    expect(banner.querySelector('[role=alert]')?.textContent).toBe("year: '<i>x</i>' is not a year from 1 to 9999");
    expect(banner.querySelector('i')).toBeNull();
  });
});

describe('EvidenceLines', () => {
  it('words the evidence as the command line does', async () => {
    const element = await draw(EvidenceLines, { entry: finding({ evidence: [3, 4, 5, 9], evidence_total: 4 }), unit: 'line' });

    expect(textOf(element)).toBe('evidence: lines 3-5, 9 (2026-07-10 22:11:03 to 2026-07-10 22:11:20)');
  });

  it('shows nothing for an entry that points at no line', async () => {
    const element = await draw(EvidenceLines, { entry: finding({ evidence: [], evidence_total: 0 }), unit: 'line' });

    expect(textOf(element)).toBe('');
  });
});

describe('SubjectCard', () => {
  it('shows a source: its address, where it is from, its highest severity and all its findings', async () => {
    const subject = sourcesInOrder(sampleReport())[0];
    const card = await draw(SubjectCard, { subject, unit: 'line' });

    expect(card.querySelector('h3')?.textContent).toBe('198.51.100.90');
    expect(card.querySelector('.context')?.textContent).toBe('external');
    expect(textOf(card.querySelector('.max'))).toBe('Max severity CRITICAL');
    expect(card.querySelectorAll('app-finding-card').length).toBe(2);
    expect(card.querySelector('article')?.classList.contains('is-critical')).toBe(true);
  });

  it('shows an account as "user on host", without a label for where it is from', async () => {
    const subject = accountsInOrder(sampleReport())[0];
    const card = await draw(SubjectCard, { subject, unit: 'line' });

    expect(card.querySelector('h3')?.textContent).toBe('postgres on db01');
    expect(card.querySelector('.context')).toBeNull();
    expect(textOf(card.querySelector('.max'))).toBe('Max severity HIGH');
  });

  it('shows a host name that holds markup as text', async () => {
    const hostile = report({
      results: { '<img src=x onerror=alert(1)>': { ip_context: 'unknown', max_severity: 'HIGH', findings: [finding()] } },
    });
    const card = await draw(SubjectCard, { subject: sourcesInOrder(hostile)[0], unit: 'line' });

    expect(card.querySelector('h3')?.textContent).toBe('<img src=x onerror=alert(1)>');
    expect(card.querySelector('img')).toBeNull();
  });

  /** Build the card of one source with as many findings as asked for, each against another user. */
  function subjectWithFindings(howMany: number) {
    const findings = Array.from({ length: howMany }, (unused, index) => finding({ users: [`user${index}`] }));
    const long = report({ results: { '203.0.113.5': { ip_context: 'external', max_severity: 'HIGH', findings } } });
    return sourcesInOrder(long)[0];
  }

  it('shows the first twenty findings of a long card, and the rest on request', async () => {
    const fixture = TestBed.createComponent(SubjectCard);
    fixture.componentRef.setInput('subject', subjectWithFindings(FINDINGS_SHOWN + 5));
    fixture.componentRef.setInput('unit', 'line');
    await fixture.whenStable();
    const card = fixture.nativeElement as HTMLElement;

    expect(card.querySelectorAll('app-finding-card').length).toBe(20);
    const button = card.querySelector('button')!;
    // The last words are for a screen reader: they name the card the button belongs to.
    expect(textOf(button)).toBe('Show all 25 findings of 203.0.113.5');
    expect(button.getAttribute('aria-expanded')).toBe('false');

    button.focus();
    button.click();
    await fixture.whenStable();

    expect(card.querySelectorAll('app-finding-card').length).toBe(25);
    // The button stays in its place and keeps the keyboard focus; it now leads back.
    expect(document.activeElement).toBe(button);
    expect(textOf(button)).toBe('Show only the first 20 findings of 203.0.113.5');
    expect(button.getAttribute('aria-expanded')).toBe('true');

    button.click();
    await fixture.whenStable();

    expect(card.querySelectorAll('app-finding-card').length).toBe(20);
    expect(document.activeElement).toBe(button);
  });

  it('has no button under a card of twenty findings or fewer', async () => {
    const card = await draw(SubjectCard, { subject: subjectWithFindings(FINDINGS_SHOWN), unit: 'line' });

    expect(card.querySelectorAll('app-finding-card').length).toBe(20);
    expect(card.querySelector('button')).toBeNull();
  });
});

describe('NearMissList', () => {
  it('words each entry as the text report does: the rule, the subject, how far it got, the evidence', async () => {
    const list = await draw(NearMissList, { nearMisses: [nearMiss()], unit: 'line' });

    expect(textOf(list.querySelector('li p'))).toBe(
      "Brute Force, 10.20.0.44: 4 of 5 failed logins against user 'erin' on host 'db01' within 5 minutes",
    );
    expect(textOf(list.querySelector('.evidence'))).toBe(
      'evidence: lines 42-43, 45-46 (2026-07-10 11:05:02 to 2026-07-10 11:06:31)',
    );
  });

  it('agrees with the saved text report of the web demo', async () => {
    const golden: Report = JSON.parse(goldenText('web_demo_json.stdout'));
    const list = await draw(NearMissList, { nearMisses: golden.near_misses, unit: golden.input.unit });

    expect(goldenText('web_demo_text.stdout')).toContain(`  - ${textOf(list.querySelector('li p'))}\n`);
  });

  it('shows the first twenty entries of a long list, and the rest on request', async () => {
    const many = Array.from({ length: NEAR_MISSES_SHOWN + 5 }, (unused, index) => nearMiss({ subject: `10.0.0.${index}` }));
    const fixture = TestBed.createComponent(NearMissList);
    fixture.componentRef.setInput('nearMisses', many);
    fixture.componentRef.setInput('unit', 'line');
    await fixture.whenStable();
    const list = fixture.nativeElement as HTMLElement;

    expect(list.querySelectorAll('li').length).toBe(20);
    const button = list.querySelector('button')!;
    expect(textOf(button)).toBe('Show 5 more');
    expect(button.getAttribute('aria-expanded')).toBe('false');

    button.focus();
    button.click();
    await fixture.whenStable();

    expect(list.querySelectorAll('li').length).toBe(25);
    // The button stays in its place and keeps the keyboard focus; it now leads back.
    expect(document.activeElement).toBe(button);
    expect(textOf(button)).toBe('Show the first 20 only');
    expect(button.getAttribute('aria-expanded')).toBe('true');

    button.click();
    await fixture.whenStable();

    expect(list.querySelectorAll('li').length).toBe(20);
    expect(document.activeElement).toBe(button);
    expect(textOf(button)).toBe('Show 5 more');
  });

  it('has no button under a list of twenty entries or fewer', async () => {
    const twenty = Array.from({ length: NEAR_MISSES_SHOWN }, (unused, index) => nearMiss({ subject: `10.0.0.${index}` }));
    const list = await draw(NearMissList, { nearMisses: twenty, unit: 'line' });

    expect(list.querySelectorAll('li').length).toBe(20);
    expect(list.querySelector('button')).toBeNull();
  });
});

describe('SummaryBar', () => {
  it('says where the report came from and what was read, in the words of the text report', async () => {
    const golden: Report = JSON.parse(goldenText('skips_json.stdout'));
    const bar = await draw(SummaryBar, { report: golden, sourceLabel: 'skips.log' });
    const lines = goldenText('skips_text.stdout').split('\n');

    expect(textOf(bar.querySelector('p'))).toBe('Report of skips.log');
    expect(lines).toContain(textOf(bar.querySelectorAll('p')[1]));
    // The "Flagged" line is there once as a sentence for screen readers ...
    expect(lines).toContain(textOf(bar.querySelector('p.visually-hidden')));
    // ... and once as counters for the eye, with the same numbers.
    const counters = Array.from(bar.querySelectorAll('.counters li')).map(textOf);
    expect(counters).toEqual(['Flagged:', '2 source IPs', '0 accounts', 'CRITICAL 1', 'HIGH 1', 'MEDIUM 0', 'almost flagged: 0']);
    expect(bar.querySelector('.counters')?.getAttribute('aria-hidden')).toBe('true');
  });

  it('repeats the lines of the IOC list that were skipped, as the command line prints them', async () => {
    const golden: Report = JSON.parse(goldenText('skips_json.stdout'));
    const bar = await draw(SummaryBar, { report: golden, sourceLabel: 'skips.log' });
    const lines = goldenText('skips_text.stdout').split('\n');

    const skipped = Array.from(bar.querySelectorAll('.rejected li')).map(textOf);
    expect(skipped).toEqual(['Skipping invalid IOC entry: bad-host.example', 'Skipping invalid IOC entry: 203.0.113.999']);
    for (const line of skipped) {
      expect(lines).toContain(line);
    }
  });

  /** Build a clean report whose IOC list had as many skipped lines as asked for. */
  function reportWithSkipped(howMany: number): Report {
    const skipped = Array.from({ length: howMany }, (unused, index) => `not an address ${index}`);
    return report({ input: { ...report().input, ioc_rejected: skipped } });
  }

  it('shows the first ten skipped lines of a long list, and the rest on request', async () => {
    // Thousands of skipped lines mean that a wrong file was chosen as the IOC list;
    // shown all at once they would push the findings far out of sight.
    const fixture = TestBed.createComponent(SummaryBar);
    fixture.componentRef.setInput('report', reportWithSkipped(REJECTED_SHOWN + 2));
    fixture.componentRef.setInput('sourceLabel', 'auth.log');
    await fixture.whenStable();
    const bar = fixture.nativeElement as HTMLElement;

    expect(bar.querySelectorAll('.rejected li').length).toBe(10);
    expect(textOf(bar.querySelector('.rejected li'))).toBe('Skipping invalid IOC entry: not an address 0');
    const button = bar.querySelector<HTMLButtonElement>('.rejected button')!;
    expect(textOf(button)).toBe('Show all 12 skipped IOC entries');
    expect(button.getAttribute('aria-expanded')).toBe('false');

    button.focus();
    button.click();
    await fixture.whenStable();

    expect(bar.querySelectorAll('.rejected li').length).toBe(12);
    // The button stays in its place and keeps the keyboard focus; it now leads back.
    expect(document.activeElement).toBe(button);
    expect(textOf(button)).toBe('Show only the first 10 skipped IOC entries');
    expect(button.getAttribute('aria-expanded')).toBe('true');

    button.click();
    await fixture.whenStable();

    expect(bar.querySelectorAll('.rejected li').length).toBe(10);
    expect(document.activeElement).toBe(button);
  });

  it('has no button under ten skipped lines or fewer', async () => {
    const bar = await draw(SummaryBar, { report: reportWithSkipped(REJECTED_SHOWN), sourceLabel: 'auth.log' });

    expect(bar.querySelectorAll('.rejected li').length).toBe(10);
    expect(bar.querySelector('.rejected button')).toBeNull();
  });

  it('has no such notice when no line was skipped', async () => {
    const bar = await draw(SummaryBar, { report: sampleReport(), sourceLabel: 'modern_auth.log' });

    expect(bar.querySelector('.rejected')).toBeNull();
  });

  it('lists the thresholds the analysis ran with, under their labels', async () => {
    const bar = await draw(SummaryBar, { report: sampleReport(), sourceLabel: 'modern_auth.log' });

    const rows = Array.from(bar.querySelectorAll('.threshold')).map(
      (row) => `${textOf(row.querySelector('dt'))} = ${textOf(row.querySelector('dd'))}`,
    );
    expect(rows).toEqual(['Brute Force: guesses = 5', 'Password Spraying: user names = 3', 'Time window (minutes) = 5']);
  });
});
