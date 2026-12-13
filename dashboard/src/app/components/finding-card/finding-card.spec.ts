import { ComponentFixture, TestBed } from '@angular/core/testing';
import { finding } from '../../../testing/reports';
import { Finding } from '../../core/models';
import { FindingCard } from './finding-card';

/** What an attacker might put into a log in the hope that a report page runs it. */
const HOSTILE = '<img src=x onerror=alert(1)>';

describe('FindingCard', () => {
  let fixture: ComponentFixture<FindingCard>;
  let card: HTMLElement;

  /** Draw the card of one finding. */
  async function show(shown: Finding, unit = 'line'): Promise<void> {
    fixture = TestBed.createComponent(FindingCard);
    fixture.componentRef.setInput('finding', shown);
    fixture.componentRef.setInput('unit', unit);
    await fixture.whenStable();
    card = fixture.nativeElement;
  }

  it('shows the severity, the rule, the sentence and the evidence as the command line words it', async () => {
    await show(finding());

    expect(card.querySelector('app-severity-badge')?.textContent?.trim()).toBe('HIGH');
    expect(card.querySelector('.rule')?.textContent).toBe('Brute Force');
    expect(card.querySelector('.details')?.textContent).toBe(
      "5 failed logins against user 'root' on host 'web01' within 5 minutes",
    );
    expect(card.querySelector('.evidence')?.textContent?.trim()).toBe(
      'evidence: lines 6-10 (2026-07-10 22:11:03 to 2026-07-10 22:11:20)',
    );
  });

  it('counts records, not lines, for the report of an .evtx file', async () => {
    await show(finding({ evidence: [9], evidence_total: 1 }), 'record');

    expect(card.querySelector('.evidence')?.textContent).toContain('record 9');
  });

  // === The hostile-string test of the design ===
  it('shows a hostile string in the details as those characters, and builds no element from it', async () => {
    await show(finding({ details: `Tried 1 username: ${HOSTILE}` }));

    expect(card.querySelector('.details')?.textContent).toBe(`Tried 1 username: ${HOSTILE}`);
    expect(card.querySelector('img')).toBeNull();
    // In the page's source the "<" is written as "&lt;": text, not a tag.
    expect(card.querySelector('.details')?.innerHTML).toContain('&lt;img src=x onerror=alert(1)&gt;');
  });

  it('does the same for every other text of a finding', async () => {
    await show(
      finding({
        type: HOSTILE,
        mitre: { id: HOSTILE, name: HOSTILE },
        hosts: [HOSTILE],
        users: [HOSTILE],
        forged_sources: [HOSTILE],
        statuses: { [HOSTILE]: 1 },
        path: '<script>alert(1)</script>',
      }),
    );

    expect(card.querySelector('.rule')?.textContent).toBe(HOSTILE);
    expect(card.textContent).toContain('<script>alert(1)</script>');
    expect(card.querySelector('img')).toBeNull();
    expect(card.querySelector('script')).toBeNull();
    // The id is not a technique id, so there is no link at all.
    expect(card.querySelector('a')).toBeNull();
    const values = Array.from(card.querySelectorAll('dd')).map((value) => value.textContent);
    expect(values).toContain(HOSTILE);
    expect(values).toContain(`${HOSTILE}: 1`);
  });

  // === The ATT&CK link ===
  it('links a technique id to its ATT&CK page, in a new tab that learns nothing about this page', async () => {
    await show(finding({ mitre: { id: 'T1110.001', name: 'Brute Force: Password Guessing' } }));

    const link = card.querySelector('a') as HTMLAnchorElement;
    expect(link.textContent).toBe('T1110.001');
    expect(link.getAttribute('href')).toBe('https://attack.mitre.org/techniques/T1110/001/');
    expect(link.target).toBe('_blank');
    expect(link.rel).toBe('noopener noreferrer');
    expect(link.getAttribute('aria-label')).toContain('Brute Force: Password Guessing');
  });

  it('shows an id of another shape as plain text', async () => {
    await show(finding({ mitre: { id: 'javascript:alert(1)', name: 'Not a technique' } }));

    expect(card.querySelector('a')).toBeNull();
    expect(card.querySelector('.head')?.textContent).toContain('javascript:alert(1)');
  });

  it('shows no id for a rule without a technique', async () => {
    await show(finding({ type: 'IOC Match', mitre: null }));

    expect(card.querySelector('a')).toBeNull();
    expect(card.querySelector('.head .mono')).toBeNull();
  });

  // === "More" ===
  it('keeps the hosts, users, counts and extras in a list that is closed at first', async () => {
    await show(finding({ type: 'Distributed Brute Force', sources: ['198.51.100.11', '198.51.100.12'], source_count: 2 }));

    const more = card.querySelector('details') as HTMLDetailsElement;
    expect(more.open).toBe(false);
    expect(more.querySelector('summary')?.textContent).toContain('More');
    const rows = Array.from(more.querySelectorAll('.row-of-list')).map(
      (row) => `${row.querySelector('dt')?.textContent}=${row.querySelector('dd')?.textContent}`,
    );
    expect(rows).toEqual([
      'ATT&CK technique=T1110.001 Brute Force: Password Guessing',
      'hosts=web01',
      'users=root',
      'count=5',
      'evidence total=5',
      'sources=198.51.100.11, 198.51.100.12',
      'source count=2',
    ]);
  });
});
