import { ComponentFixture, TestBed } from '@angular/core/testing';
import { goldenText } from '../../../testing/golden';
import { Report, SweepOfRule, SweepStep } from '../../core/models';
import { barHeights, SWEEP_COLUMNS, SweepChart, visibleSteps } from './sweep-chart';

/** Make the steps of a sweep with thresholds 1, 2, 3 ... from a list of counts. */
function stepsOf(counts: number[]): SweepStep[] {
  return counts.map((flagged, index) => ({ threshold: index + 1, flagged }));
}

describe('the scaling of the sweep chart', () => {
  it('gives no bars for no steps', () => {
    expect(barHeights([])).toEqual([]);
  });

  it('gives one step the full height, or none when it flags nothing', () => {
    expect(barHeights(stepsOf([4]))).toEqual([100]);
    expect(barHeights(stepsOf([0]))).toEqual([0]);
  });

  it('measures many steps against the tallest one', () => {
    expect(barHeights(stepsOf([16, 4, 2, 2, 1, 0]))).toEqual([100, 25, 12.5, 12.5, 6.25, 0]);
    // The tallest need not be the first.
    expect(barHeights(stepsOf([1, 5, 10]))).toEqual([10, 50, 100]);
  });

  it('gives every bar the height 0 when nothing is flagged at any threshold', () => {
    expect(barHeights(stepsOf([0, 0, 0, 0]))).toEqual([0, 0, 0, 0]);
  });
});

describe('the steps the sweep chart shows at first', () => {
  const fifty = stepsOf(Array.from({ length: 50 }, (unused, index) => 50 - index));
  const thresholds = (steps: SweepStep[]) => steps.map((step) => step.threshold);

  it('shows every step of a sweep that fits', () => {
    expect(visibleSteps([], 5)).toEqual([]);
    expect(visibleSteps(stepsOf([3, 2, 1]), 2).length).toBe(3);
    expect(visibleSteps(stepsOf(new Array(SWEEP_COLUMNS).fill(1)), 5).length).toBe(SWEEP_COLUMNS);
  });

  it('shows twelve steps of a longer sweep, with the current threshold in the middle', () => {
    expect(thresholds(visibleSteps(fifty, 20))).toEqual([14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25]);
  });

  it('keeps the window twelve wide near both ends of the sweep', () => {
    expect(thresholds(visibleSteps(fifty, 2))).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    expect(thresholds(visibleSteps(fifty, 49))).toEqual([39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50]);
  });

  it('cuts the sweep of the web demo as the text report does', () => {
    const golden: Report = JSON.parse(goldenText('web_demo_json.stdout'));
    const sweep = golden.sweep!['Web Scanning'];
    const tableRow = goldenText('web_demo_text.stdout')
      .split('\n')
      .filter((line) => line.startsWith('  threshold'))[6];

    const shown = visibleSteps(sweep.steps, sweep.current).map((step) =>
      step.threshold === sweep.current ? `${step.threshold}*` : String(step.threshold),
    );
    expect(tableRow.trim().split(/\s+/).slice(1)).toEqual(shown);
  });
});

describe('SweepChart', () => {
  let fixture: ComponentFixture<SweepChart>;
  let chart: HTMLElement;

  /** Draw the chart of one rule. */
  async function show(sweep: SweepOfRule): Promise<void> {
    fixture = TestBed.createComponent(SweepChart);
    fixture.componentRef.setInput('rule', 'Brute Force');
    fixture.componentRef.setInput('sweep', sweep);
    await fixture.whenStable();
    chart = fixture.nativeElement;
  }

  /** The columns of bars (the column of the two names in front of them is not one). */
  const columns = () => Array.from(chart.querySelectorAll('.bars .column'));
  const heights = () => Array.from(chart.querySelectorAll('.bar')).map((bar) => (bar as HTMLElement).style.height);

  it('names the rule and its flag, and draws one bar per threshold with both numbers written out', async () => {
    await show({ flag: '--bf-threshold', current: 3, steps: stepsOf([16, 4, 2, 0]) });

    expect(chart.querySelector('figcaption')?.textContent).toContain('Brute Force');
    expect(chart.querySelector('figcaption')?.textContent).toContain('--bf-threshold');
    expect(columns().length).toBe(4);
    expect(heights()).toEqual(['100%', '25%', '12.5%', '0%']);
    expect(columns().map((column) => column.querySelector('.flagged')?.textContent?.trim())).toEqual([
      'flagged: 16',
      'flagged: 4',
      'flagged: 2',
      'flagged: 0',
    ]);
  });

  it('lets the flag wrap: in a saved report it can be any text, however long', async () => {
    const long = '--' + 'x'.repeat(600);
    await show({ flag: long, current: 3, steps: stepsOf([16, 4, 2, 0]) });

    const flag = chart.querySelector('figcaption .flag-of-rule') as HTMLElement;
    expect(flag.textContent).toBe(long);
    // The class "flag" (styles.css) is for flags written in the dashboard's own sentences: it
    // forbids a line break, and with a text of this length the page would be wider than the screen.
    expect(flag.classList.contains('flag')).toBe(false);
  });

  it('marks the current threshold with a "*" and with words for a screen reader, not by colour alone', async () => {
    await show({ flag: '--bf-threshold', current: 3, steps: stepsOf([16, 4, 2, 0]) });

    const current = columns().filter((column) => column.classList.contains('current'));
    expect(current.length).toBe(1);
    expect(current[0].querySelector('.threshold')?.textContent?.replace(/\s+/g, ' ').trim()).toBe(
      'at threshold 3* (the current setting)',
    );
    expect(columns()[0].querySelector('.threshold')?.textContent?.replace(/\s+/g, ' ').trim()).toBe('at threshold 1');
  });

  it('says so when a sweep has no steps', async () => {
    await show({ flag: '--bf-threshold', current: 5, steps: [] });

    expect(columns().length).toBe(0);
    expect(chart.textContent).toContain('has no steps');
  });

  it('shows twelve bars of a long sweep around the current one, and all of them on request', async () => {
    const counts = Array.from({ length: 30 }, (unused, index) => 30 - index);
    await show({ flag: '--web-scan-threshold', current: 15, steps: stepsOf(counts) });

    expect(columns().length).toBe(12);
    expect(chart.querySelector('.current .threshold')?.textContent).toContain('15');
    expect(chart.querySelector('.cut')?.textContent).toContain('12 of 30 thresholds');
    // Measured against the tallest bar that is drawn (threshold 9 flags 22), not against threshold 1.
    expect(heights()[0]).toBe('100%');

    (chart.querySelector('.cut button') as HTMLButtonElement).click();
    await fixture.whenStable();

    expect(columns().length).toBe(30);
    expect(chart.querySelector('.cut')?.textContent).toContain('All 30 thresholds.');
  });

  it('keeps the button of a long sweep in its place, so that the keyboard focus stays on it, and shows fewer again', async () => {
    const counts = Array.from({ length: 30 }, (unused, index) => 30 - index);
    await show({ flag: '--web-scan-threshold', current: 15, steps: stepsOf(counts) });
    const button = chart.querySelector('.cut button') as HTMLButtonElement;
    const words = () => button.textContent?.replace(/\s+/g, ' ').trim();
    expect(words()).toBe('Show all thresholds of Brute Force');
    expect(button.getAttribute('aria-expanded')).toBe('false');

    button.focus();
    button.click();
    await fixture.whenStable();

    // The same button is still on the page and still has the focus.
    expect(document.activeElement).toBe(button);
    expect(words()).toBe('Show fewer thresholds of Brute Force');
    expect(button.getAttribute('aria-expanded')).toBe('true');

    button.click();
    await fixture.whenStable();

    expect(columns().length).toBe(12);
    expect(document.activeElement).toBe(button);
    expect(words()).toBe('Show all thresholds of Brute Force');
  });

  it('offers no such button for a sweep that is shown whole anyway', async () => {
    await show({ flag: '--bf-threshold', current: 3, steps: stepsOf(new Array(SWEEP_COLUMNS).fill(1)) });

    expect(columns().length).toBe(SWEEP_COLUMNS);
    expect(chart.querySelector('button')).toBeNull();
  });

  it('explains the two numbers once, for the eye only, in a column of the same build as the bars', async () => {
    await show({ flag: '--bf-threshold', current: 3, steps: stepsOf([16, 4, 2, 0]) });

    const names = chart.querySelector('.names') as HTMLElement;
    expect(Array.from(names.children).map((part) => part.textContent)).toEqual(['flagged', '', 'threshold']);
    // Hidden from screen readers, which hear "flagged: 16 at threshold 1" at every bar.
    expect(names.getAttribute('aria-hidden')).toBe('true');
    // The same three parts as a column of bars, so both are equally tall.
    expect(names.children.length).toBe(columns()[1].children.length);
    // It is not one of the bars.
    expect(chart.querySelectorAll('ol.bars > li').length).toBe(4);
  });

  it('is no stop of the Tab key: the bars wrap into rows, so there is no box to scroll', async () => {
    const counts = Array.from({ length: 30 }, (unused, index) => 30 - index);
    await show({ flag: '--web-scan-threshold', current: 15, steps: stepsOf(counts) });

    expect(chart.querySelector('[tabindex]')).toBeNull();
    // The one control of a long chart is its button.
    expect(chart.querySelectorAll('button, a, input, select').length).toBe(1);
  });
});
