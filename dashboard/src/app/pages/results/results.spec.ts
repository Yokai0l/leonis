import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { goldenText } from '../../../testing/golden';
import { finding, nearMiss, report, sampleReport } from '../../../testing/reports';
import { Report } from '../../core/models';
import { reportLoaded } from '../../core/report-loaded.guard';
import { ReportStore } from '../../core/report.store';
import { DOWNLOAD_NAME, ResultsPage } from './results';
import { CARDS_PER_STEP } from './subject-section';

describe('ResultsPage', () => {
  let fixture: ComponentFixture<ResultsPage>;
  let page: HTMLElement;
  let store: ReportStore;
  /** Every address the page asked the router to show. */
  let visited: string[];

  beforeEach(() => {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    store = TestBed.inject(ReportStore);
    visited = [];
    vi.spyOn(TestBed.inject(Router), 'navigateByUrl').mockImplementation(async (address) => {
      visited.push(String(address));
      return true;
    });
  });

  /** Put a report into the store and draw the screen. */
  async function show(shown: Report, text = '{}', label = 'a.log'): Promise<void> {
    store.setReport(shown, text, label);
    fixture = TestBed.createComponent(ResultsPage);
    page = fixture.nativeElement;
    await fixture.whenStable();
  }

  /** The text of an element with every run of white space as one space. */
  function textOf(element: Element | null): string {
    return (element?.textContent ?? '').replace(/\s+/g, ' ').trim();
  }

  /** Press a button that is found by its text. */
  async function press(text: string): Promise<void> {
    const button = Array.from(page.querySelectorAll('button')).find((candidate) => textOf(candidate) === text);
    expect(button, `a button "${text}"`).toBeTruthy();
    button!.click();
    await fixture.whenStable();
  }

  const headings = () => Array.from(page.querySelectorAll('h1, h2:not(.visually-hidden)')).map(textOf);
  const cardTitles = () => Array.from(page.querySelectorAll('app-subject-card h3')).map(textOf);
  const statusLine = () => textOf(page.querySelector('[role=status]'));

  // === The whole report ===
  it('shows the sections in the order of the text report', async () => {
    await show(sampleReport());

    expect(headings()).toEqual(['Results', 'Flagged sources', 'Accounts under attack', 'Almost flagged', 'Threshold sweep']);
    expect(cardTitles()).toEqual([
      '198.51.100.90',
      '9.9.9.9',
      '10.20.0.66',
      '2001:db8::7',
      'scanner.example.test',
      '203.0.113.45',
      'postgres on db01',
    ]);
    expect(page.querySelectorAll('app-near-miss-list li').length).toBe(2);
    expect(page.querySelectorAll('app-sweep-chart').length).toBe(1);
  });

  it('shows the web demo as the command line prints it: the same blocks, findings and words', async () => {
    const golden: Report = JSON.parse(goldenText('web_demo_json.stdout'));
    const text = goldenText('web_demo_text.stdout');
    await show(golden, '{}', 'web_access.log');

    for (const card of Array.from(page.querySelectorAll('app-subject-card'))) {
      const address = textOf(card.querySelector('h3'));
      const context = textOf(card.querySelector('.context'));
      const severity = textOf(card.querySelector('.max app-severity-badge'));
      expect(text).toContain(`IP: ${address} (${context})\nMax Severity: ${severity}\n`);
    }
    for (const card of Array.from(page.querySelectorAll('app-finding-card'))) {
      const severity = textOf(card.querySelector('app-severity-badge'));
      const rule = textOf(card.querySelector('.rule'));
      const technique = card.querySelector('.head .mono') ? ` (${textOf(card.querySelector('.head .mono'))})` : '';
      const details = card.querySelector('.details')?.textContent;
      expect(text).toContain(`  - [${severity}] ${rule}${technique}: ${details}\n      ${textOf(card.querySelector('.evidence'))}\n`);
    }
    expect(page.querySelectorAll('app-finding-card').length).toBe(8);
    expect(page.querySelectorAll('app-sweep-chart').length).toBe(8);
  });

  it('keeps the headings in order: one h1, sections as h2, cards as h3', async () => {
    await show(sampleReport());

    expect(page.querySelectorAll('h1').length).toBe(1);
    const levels = Array.from(page.querySelectorAll('h1, h2, h3')).map((heading) => Number(heading.tagName[1]));
    for (let index = 1; index < levels.length; index++) {
      // A heading is never more than one level deeper than the one before it.
      expect(levels[index] - levels[index - 1]).toBeLessThanOrEqual(1);
    }
  });

  it('has no sweep section when the report was made without the sweep', async () => {
    const withoutSweep = sampleReport();
    delete withoutSweep.sweep;
    await show(withoutSweep);

    expect(headings()).not.toContain('Threshold sweep');
    expect(page.querySelector('app-sweep-chart')).toBeNull();
  });

  // === Nothing flagged ===
  it('says in the command line\'s words that nothing was flagged, and still lists what was almost flagged', async () => {
    await show(report({ near_misses: [nearMiss()] }));

    expect(textOf(page.querySelector('.notice-good'))).toBe('No suspicious activity detected.');
    expect(goldenText('clean_text.stdout')).toContain(`[+] ${textOf(page.querySelector('.notice-good'))}\n`);
    expect(headings()).toEqual(['Results', 'Almost flagged']);
    expect(page.querySelector('app-result-filters')).not.toBeNull();
  });

  it('shows no filters for a report with nothing to filter', async () => {
    await show(report());

    expect(textOf(page.querySelector('.notice-good'))).toBe('No suspicious activity detected.');
    expect(page.querySelector('app-result-filters')).toBeNull();
    expect(headings()).toEqual(['Results']);
  });

  it('warns, instead of giving the all-clear, when the log held no event at all', async () => {
    const empty = report();
    empty.input = { ...empty.input, read: 3, events: 0, not_recognised: 3 };
    await show(empty);

    const warning = textOf(page.querySelector('.notice-warning'));
    expect(warning).toBe(
      'Warning: No login events were recognised in this file (3 lines read). This is not the same as a clean log.',
    );
    expect(goldenText('no_events_text.stdout')).toContain(`[!] ${warning.replace('Warning: ', '')}\n`);
    expect(page.querySelector('.notice-good')).toBeNull();
  });

  // === Filters ===
  it('announces how much is shown, and again when a filter changes it', async () => {
    await show(sampleReport());
    expect(statusLine()).toBe('Showing 6 of 6 source IPs, 1 of 1 account, 2 of 2 almost flagged.');

    await press('HIGH');

    expect(statusLine()).toBe('Showing 2 of 6 source IPs, 0 of 1 account, 2 of 2 almost flagged.');
    expect(cardTitles()).toEqual(['198.51.100.90', '203.0.113.45']);
    expect(headings()).not.toContain('Accounts under attack');
  });

  it('marks each severity switch as pressed or not for a screen reader', async () => {
    await show(sampleReport());
    const switches = () =>
      Array.from(page.querySelectorAll('.switch')).map((button) => `${textOf(button)}=${button.getAttribute('aria-pressed')}`);

    expect(switches()).toEqual(['CRITICAL=true', 'HIGH=true', 'MEDIUM=true']);
    await press('MEDIUM');
    expect(switches()).toEqual(['CRITICAL=true', 'HIGH=true', 'MEDIUM=false']);
  });

  it('offers the rules of the report in the rule filter and filters by the chosen one', async () => {
    await show(sampleReport());
    const select = page.querySelector('#rule-filter') as HTMLSelectElement;

    expect(Array.from(select.options).map((option) => option.textContent?.trim())).toEqual(['Every rule', ...store.rulesPresent()]);
    expect(page.querySelector('label[for=rule-filter]')?.textContent).toBe('Rule');

    select.value = 'Distributed Brute Force';
    select.dispatchEvent(new Event('change'));
    await fixture.whenStable();

    expect(cardTitles()).toEqual(['postgres on db01']);
    expect(headings()).toEqual(['Results', 'Accounts under attack', 'Threshold sweep']);
  });

  it('filters by a text typed into the labelled text field', async () => {
    await show(sampleReport());
    const field = page.querySelector('#text-filter') as HTMLInputElement;
    expect(page.querySelector('label[for=text-filter]')?.textContent).toBe('Address, user or host');

    field.value = 'db01';
    field.dispatchEvent(new Event('input'));
    await fixture.whenStable();

    expect(cardTitles()).toEqual(['10.20.0.66', 'postgres on db01']);
    expect(page.querySelectorAll('app-near-miss-list li').length).toBe(1);
  });

  it('says so when the filters leave nothing, and shows everything again on "Clear filters"', async () => {
    await show(sampleReport());
    const clear = Array.from(page.querySelectorAll('button')).find((button) => textOf(button) === 'Clear filters')!;
    expect(clear.disabled).toBe(true);

    store.text.set('no such thing');
    await fixture.whenStable();

    expect(textOf(page.querySelector('p.notice'))).toContain('Nothing matches the filters.');
    expect(cardTitles()).toEqual([]);
    expect(statusLine()).toBe('Showing 0 of 6 source IPs, 0 of 1 account, 0 of 2 almost flagged.');
    // The sweep is about the whole log and is never filtered.
    expect(page.querySelectorAll('app-sweep-chart').length).toBe(1);

    await press('Clear filters');

    expect(cardTitles().length).toBe(7);
    expect((page.querySelector('#text-filter') as HTMLInputElement).value).toBe('');
    expect(page.querySelector('p.notice')).toBeNull();
  });

  // === Many sources ===
  it('draws the first fifty cards of a long list, and fifty more on request', async () => {
    const results: Report['results'] = {};
    for (let index = 0; index < CARDS_PER_STEP + 7; index++) {
      results[`10.0.${Math.floor(index / 250)}.${index % 250}`] = {
        ip_context: 'internal',
        max_severity: 'HIGH',
        findings: [finding()],
      };
    }
    await show(report({ results }));

    expect(cardTitles().length).toBe(50);
    const button = Array.from(page.querySelectorAll('button')).find((candidate) => textOf(candidate).startsWith('Show 7 more'))!;
    button.focus();
    await press('Show 7 more (7 not shown)');
    expect(cardTitles().length).toBe(57);

    // The button did not disappear with its last press (the keyboard focus would be lost with it):
    // it is the same one, still focused, and now leads back to the first fifty.
    expect(document.activeElement).toBe(button);
    expect(textOf(button)).toBe('Show the first 50 only');
    await press('Show the first 50 only');
    expect(cardTitles().length).toBe(50);
    expect(textOf(button)).toBe('Show 7 more (7 not shown)');
  });

  it('has no such button under a list of fifty cards or fewer', async () => {
    const results: Report['results'] = {};
    for (let index = 0; index < CARDS_PER_STEP; index++) {
      results[`10.0.0.${index}`] = { ip_context: 'internal', max_severity: 'HIGH', findings: [finding()] };
    }
    await show(report({ results }));

    expect(cardTitles().length).toBe(50);
    expect(page.querySelector('app-subject-section button')).toBeNull();
  });

  // === The two buttons ===
  it('downloads the report exactly as it was received', async () => {
    const received = goldenText('web_demo_json.stdout');
    await show(JSON.parse(received), received, 'web_access.log');
    let saved: Blob | null = null;
    let savedAs = '';
    vi.spyOn(URL, 'createObjectURL').mockImplementation((file) => {
      saved = file as Blob;
      return 'blob:the-report';
    });
    const freed = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      savedAs = `${this.download} <- ${this.getAttribute('href')}`;
    });

    await press('Download JSON');

    expect(await saved!.text()).toBe(received);
    expect(saved!.type).toBe('application/json');
    expect(savedAs).toBe(`${DOWNLOAD_NAME} <- blob:the-report`);
    expect(freed).toHaveBeenCalledWith('blob:the-report');
  });

  it('forgets the report and goes to the start page on "New analysis"', async () => {
    await show(sampleReport());

    await press('New analysis');

    expect(store.report()).toBeNull();
    expect(visited).toEqual(['/']);
    expect(page.querySelector('h1')).toBeNull();
  });
});

describe('the guard of the Results screen', () => {
  /** Ask the guard as the router does. */
  function ask(): unknown {
    return TestBed.runInInjectionContext(() => reportLoaded({} as never, {} as never));
  }

  it('sends the user to the start page while no report is loaded', () => {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    TestBed.inject(ReportStore).clear();

    expect(String(ask())).toBe('/');
  });

  it('lets the user in once a report is loaded', () => {
    TestBed.configureTestingModule({ providers: [provideRouter([])] });
    TestBed.inject(ReportStore).setReport(sampleReport(), '{}', 'a.log');

    expect(ask()).toBe(true);
  });
});
