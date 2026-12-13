import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { UNREACHABLE_TEXT } from '../../core/api.service';
import { SelfTestResult, SelfTestScenario } from '../../core/models';
import { SelfTestPage } from './self-test';

/** Build one scenario as the API sends it. Fields that are not given get plain values. */
function scenario(fields: Partial<SelfTestScenario>): SelfTestScenario {
  return {
    name: 'control: plain brute force',
    evades: 'Brute Force',
    trick: 'Nothing: the guesses come fast from one address, which the rule must catch.',
    control: false,
    verdict: 'CAUGHT',
    caught_by: { rule: 'Brute Force', severity: 'HIGH' },
    almost_by: null,
    framed_address: null,
    framed_address_clean: null,
    ...fields,
  };
}

/** A result with one scenario of each verdict and one that frames an address, as GET /api/self-test answers. */
const RESULT: SelfTestResult = {
  thresholds: { bf_threshold: 5 },
  summary: { caught: 2, almost: 1, missed: 1 },
  scenarios: [
    scenario({ control: true }),
    scenario({
      name: 'brute force one under',
      trick: 'The attacker stops one guess short of the threshold and moves on.',
      verdict: 'ALMOST',
      caught_by: null,
      almost_by: 'Brute Force',
    }),
    scenario({
      name: 'spraying slower than the window',
      evades: 'Password Spraying',
      trick: 'Only one user name is tried per time window, and no rule counts user names over a longer time.',
      verdict: 'MISSED',
      caught_by: null,
    }),
    scenario({
      name: 'forged source address in the user name',
      trick: 'The user name ends in "from 10.0.0.5 port 22 ssh2".',
      framed_address: '10.0.0.5',
      framed_address_clean: true,
    }),
  ],
};

describe('SelfTestPage', () => {
  let fixture: ComponentFixture<SelfTestPage>;
  let page: HTMLElement;
  let server: HttpTestingController;

  beforeEach(async () => {
    TestBed.configureTestingModule({ providers: [provideHttpClient(), provideHttpClientTesting()] });
    server = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(SelfTestPage);
    page = fixture.nativeElement;
    await fixture.whenStable();
  });

  afterEach(() => {
    server.verify();
  });

  /** Answer the call the page makes when it starts. */
  async function answer(result: SelfTestResult = RESULT): Promise<void> {
    server.expectOne('/api/self-test').flush(result);
    await fixture.whenStable();
  }

  /** The text of an element with every run of white space as one space. */
  function textOf(element: Element | null): string {
    return (element?.textContent ?? '').replace(/\s+/g, ' ').trim();
  }

  const rows = () => Array.from(page.querySelectorAll('tbody tr')).map((row) => Array.from(row.children).map(textOf));

  it('says that the self-test is running until the answer is there', async () => {
    expect(textOf(page.querySelector('[role=status]'))).toBe('Running the self-test ...');
    expect(page.querySelector('table')).toBeNull();

    await answer();

    expect(textOf(page.querySelector('[role=status]'))).toBe('');
  });

  it('shows the table of the command line: scenario, tries to evade, verdict, caught by', async () => {
    await answer();

    expect(Array.from(page.querySelectorAll('thead th')).map(textOf)).toEqual([
      'Scenario',
      'Tries to evade',
      'Verdict',
      'Caught by',
    ]);
    expect(rows()).toEqual([
      ['control: plain brute force', 'Brute Force', 'CAUGHT', 'Brute Force (HIGH)'],
      ['brute force one under', 'Brute Force', 'ALMOST', 'almost: Brute Force'],
      ['spraying slower than the window', 'Password Spraying', 'MISSED', '-'],
      ['forged source address in the user name', 'Brute Force', 'CAUGHT', 'Brute Force (HIGH)'],
    ]);
  });

  it('shows the summary line of the command line', async () => {
    await answer();

    expect(textOf(page.querySelector('.summary'))).toBe('2 caught, 1 almost, 1 missed');
  });

  it('shows every verdict as a word, with a colour class that only repeats the word', async () => {
    await answer();

    const verdicts = Array.from(page.querySelectorAll('tbody .verdict'));
    expect(verdicts.map(textOf)).toEqual(['CAUGHT', 'ALMOST', 'MISSED', 'CAUGHT']);
    expect(verdicts.map((verdict) => verdict.className)).toEqual([
      'verdict caught',
      'verdict almost',
      'verdict missed',
      'verdict caught',
    ]);
    // The three verdicts are explained under the table.
    expect(Array.from(page.querySelectorAll('.legend dt')).map(textOf)).toEqual(['CAUGHT', 'ALMOST', 'MISSED']);
  });

  it('explains what got through: the trick of every scenario that was not caught', async () => {
    await answer();

    const sections = Array.from(page.querySelectorAll('section'));
    expect(textOf(sections[0].querySelector('h2'))).toBe('What gets through, and how');
    expect(Array.from(sections[0].querySelectorAll('li')).map(textOf)).toEqual([
      'brute force one under (ALMOST): The attacker stops one guess short of the threshold and moves on.',
      'spraying slower than the window (MISSED): Only one user name is tried per time window, and no rule counts user names over a longer time.',
    ]);
  });

  it('says whether an address that an attack tried to get blamed stayed clean', async () => {
    await answer();

    const framed = Array.from(page.querySelectorAll('section'))[1];
    expect(textOf(framed.querySelector('h2'))).toBe('Framed addresses');
    expect(textOf(framed.querySelector('li'))).toBe(
      'forged source address in the user name: the framed address 10.0.0.5 stayed clean',
    );
  });

  it('says so loudly when a framed address was flagged, and leaves both lists out when they are empty', async () => {
    const flagged = scenario({ name: 'forged', framed_address: '10.0.0.5', framed_address_clean: false });
    await answer({ thresholds: {}, summary: { caught: 1, almost: 0, missed: 0 }, scenarios: [flagged] });

    expect(textOf(page.querySelector('section li'))).toBe('forged: the framed address 10.0.0.5 WAS FLAGGED');
    expect(Array.from(page.querySelectorAll('section h2')).map(textOf)).toEqual(['Framed addresses']);
  });

  it('keeps the table a table for screen readers when its rows are stacked on a narrow screen', async () => {
    await answer();

    expect(page.querySelector('table')?.getAttribute('role')).toBe('table');
    expect(page.querySelector('tbody tr')?.getAttribute('role')).toBe('row');
    expect(page.querySelector('tbody th')?.getAttribute('role')).toBe('rowheader');
    // Each cell carries the name of its column, which the narrow layout writes in front of it.
    expect(Array.from(page.querySelectorAll('tbody tr:first-child td')).map((cell) => cell.getAttribute('data-label'))).toEqual([
      'Tries to evade',
      'Verdict',
      'Caught by',
    ]);
  });

  it('shows the one line of an error and runs the test again on request', async () => {
    server.expectOne('/api/self-test').error(new ProgressEvent('error'));
    await fixture.whenStable();

    expect(textOf(page.querySelector('[role=alert]'))).toBe(UNREACHABLE_TEXT);
    expect(page.querySelector('table')).toBeNull();

    (Array.from(page.querySelectorAll('button')).find((button) => textOf(button) === 'Run it again') as HTMLButtonElement).click();
    await fixture.whenStable();
    await answer();

    expect(page.querySelector('[role=alert]')).toBeNull();
    expect(rows().length).toBe(4);
  });
});
