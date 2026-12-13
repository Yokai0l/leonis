import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { By } from '@angular/platform-browser';
import { provideRouter, Router } from '@angular/router';
import { goldenText } from '../../../testing/golden';
import { FileDrop } from '../../components/file-drop/file-drop';
import { UNREACHABLE_TEXT } from '../../core/api.service';
import { RulesAnswer } from '../../core/models';
import { ReportStore } from '../../core/report.store';
import { AnalyzePage, MAX_SAVED_REPORT_BYTES, NOT_A_SAVED_REPORT_TEXT } from './analyze';

/** What GET /api/rules answers, cut down to what this screen uses. The log limit is tiny, so a test can go over it. */
const RULES: RulesAnswer = {
  rules: [],
  thresholds: { bf_threshold: 5, distributed_threshold: 5, near_miss_margin: 1 },
  limits: { max_log_bytes: 64, max_ioc_bytes: 32 },
  samples: [
    { name: 'auth', title: 'SSH logins, traditional syslog format' },
    { name: 'web', title: 'Access log of a web shop' },
  ],
};

describe('AnalyzePage', () => {
  let fixture: ComponentFixture<AnalyzePage>;
  let page: HTMLElement;
  let server: HttpTestingController;
  let store: ReportStore;
  /** Every address the page asked the router to show. */
  let visited: string[];

  beforeEach(async () => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    });
    server = TestBed.inject(HttpTestingController);
    store = TestBed.inject(ReportStore);
    store.clear();
    visited = [];
    vi.spyOn(TestBed.inject(Router), 'navigateByUrl').mockImplementation(async (address) => {
      visited.push(String(address));
      return true;
    });
    fixture = TestBed.createComponent(AnalyzePage);
    page = fixture.nativeElement;
    await fixture.whenStable();
  });

  afterEach(() => {
    server.verify();
  });

  /** Answer the call for the rules that the page makes when it starts. */
  async function answerRules(): Promise<void> {
    server.expectOne('/api/rules').flush(RULES);
    await fixture.whenStable();
  }

  /** Put a file into one of the two zones (0: the log, 1: the IOC list), as if it had been dropped there. */
  async function chooseFile(zone: number, file: File): Promise<void> {
    const zones = fixture.debugElement.queryAll(By.directive(FileDrop));
    (zones[zone].componentInstance as FileDrop).take(file);
    await fixture.whenStable();
  }

  /** Press a button that is found by its text. */
  async function press(text: string): Promise<void> {
    const buttons = Array.from(page.querySelectorAll('button'));
    const button = buttons.find((candidate) => candidate.textContent?.trim() === text);
    expect(button, `a button "${text}"`).toBeTruthy();
    button!.click();
    await fixture.whenStable();
  }

  const errorLine = () => page.querySelector('[role=alert]')?.textContent?.trim() ?? '';
  const statusLine = () => page.querySelector('[role=status]')?.textContent?.trim() ?? '';
  const analyzeButton = () => page.querySelector('button[type=submit]') as HTMLButtonElement;

  // === What the page shows ===
  it('says that it is asking the API, then shows the demo logs by their titles', async () => {
    expect(statusLine()).toContain('Asking the API');
    expect(analyzeButton().disabled).toBe(true);

    await answerRules();

    expect(statusLine()).toBe('');
    expect(analyzeButton().disabled).toBe(false);
    const demos = Array.from(page.querySelectorAll('.demos button')).map((button) => button.textContent?.trim());
    expect(demos).toEqual(['SSH logins, traditional syslog format', 'Access log of a web shop']);
  });

  it('shows the banner of the tool above its heading', async () => {
    await answerRules();
    const banner = page.querySelector('app-banner');
    expect(banner?.querySelector('app-artwork svg')).toBeTruthy();
    expect(banner?.querySelector('app-large-name svg')).toBeTruthy();
    // The banner comes first on the page, and the heading of the screen after it.
    const heading = page.querySelector('h1');
    expect(heading?.textContent).toBe('Analyze a log');
    expect(banner!.compareDocumentPosition(heading!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('names the upload limits of the API under the two zones', async () => {
    await answerRules();

    const hints = Array.from(page.querySelectorAll('app-file-drop .hint')).map((hint) => hint.textContent);
    expect(hints[0]).toContain('At most 64 bytes.');
    expect(hints[1]).toContain('At most 32 bytes.');
  });

  it('has a label for every field, and one threshold field per threshold of the API with its default', async () => {
    await answerRules();

    for (const input of Array.from(page.querySelectorAll('input:not([type=file])'))) {
      expect(page.querySelector(`label[for="${input.id}"]`) ?? input.closest('label'), input.id).toBeTruthy();
    }
    const fields = Array.from(page.querySelectorAll('app-threshold-panel input')) as HTMLInputElement[];
    expect(fields.map((field) => field.id)).toEqual([
      'threshold-bf_threshold',
      'threshold-distributed_threshold',
      'threshold-near_miss_margin',
    ]);
    expect(fields.map((field) => field.value)).toEqual(['5', '5', '1']);
    // Closed at first.
    expect((page.querySelector('details') as HTMLDetailsElement).open).toBe(false);
    expect((page.querySelector('input[type=checkbox]') as HTMLInputElement).checked).toBe(true);
  });

  // === Analyze ===
  it('asks for a log first and sends nothing without one', async () => {
    await answerRules();

    await press('Analyze');

    expect(errorLine()).toBe('Choose a log file first.');
    server.expectNone('/api/analyze');
  });

  it('refuses a log over the limit of the API before anything is sent', async () => {
    await answerRules();

    await chooseFile(0, new File(['x'.repeat(65)], 'big.log'));
    await press('Analyze');

    expect(page.querySelector('app-file-drop [role=alert]')?.textContent).toContain('larger than the limit of 64 bytes');
    server.expectNone('/api/analyze');
  });

  it('uploads the log with the options, says what it is waiting for, and then shows the report', async () => {
    await answerRules();
    await chooseFile(0, new File(['a log line\n'], 'auth.log'));
    await chooseFile(1, new File(['203.0.113.7\n'], 'bad_ips.txt'));

    await press('Analyze');

    expect(statusLine()).toBe('Uploading and analysing auth.log (11 bytes) ...');
    expect(analyzeButton().disabled).toBe(true);
    expect((page.querySelector('.demos button') as HTMLButtonElement).disabled).toBe(true);

    const call = server.expectOne('/api/analyze');
    const form = call.request.body as FormData;
    expect((form.get('log') as File).name).toBe('auth.log');
    expect((form.get('ioc') as File).name).toBe('bad_ips.txt');
    expect(form.get('bf_threshold')).toBe('5');
    expect(form.get('distributed_threshold')).toBe('5');
    expect(form.get('near_miss_margin')).toBe('1');
    expect(form.has('year')).toBe(false);
    expect(form.get('sweep')).toBe('true');

    const text = goldenText('auth_ioc_json.stdout');
    call.flush(text);
    await fixture.whenStable();

    expect(store.report()?.summary.total_flagged_ips).toBe(4);
    expect(store.reportText()).toBe(text);
    expect(store.sourceLabel()).toBe('auth.log');
    expect(visited).toEqual(['/results']);
    expect(statusLine()).toBe('');
  });

  it('sends the year and a changed threshold as they were typed', async () => {
    await answerRules();
    await chooseFile(0, new File(['x'], 'auth.log'));
    const year = page.querySelector('#year') as HTMLInputElement;
    year.value = '2025';
    year.dispatchEvent(new Event('input'));
    const threshold = page.querySelector('#threshold-bf_threshold') as HTMLInputElement;
    threshold.value = '8';
    threshold.dispatchEvent(new Event('input'));
    (page.querySelector('input[type=checkbox]') as HTMLInputElement).click();
    await fixture.whenStable();

    expect(page.querySelector('summary')?.textContent).toContain('1 threshold changed');
    await press('Analyze');

    const form = server.expectOne('/api/analyze').request.body as FormData;
    expect(form.get('year')).toBe('2025');
    expect(form.get('bf_threshold')).toBe('8');
    expect(form.get('sweep')).toBe('false');
  });

  it('does not send a threshold that is not a number, and opens the panel to show which', async () => {
    await answerRules();
    await chooseFile(0, new File(['x'], 'auth.log'));
    const threshold = page.querySelector('#threshold-distributed_threshold') as HTMLInputElement;
    threshold.value = '1';
    threshold.dispatchEvent(new Event('input'));
    await fixture.whenStable();

    await press('Analyze');

    server.expectNone('/api/analyze');
    expect(errorLine()).toContain('One of the options is not valid');
    expect((page.querySelector('details') as HTMLDetailsElement).open).toBe(true);
    expect(threshold.getAttribute('aria-invalid')).toBe('true');
    expect(page.querySelector('app-threshold-panel .field-error')?.textContent).toContain('Not a whole number of 2 or more.');

    // "Reset to defaults" makes the form valid again.
    await press('Reset to defaults');
    expect(threshold.value).toBe('5');
    expect(page.querySelector('app-threshold-panel .field-error')).toBeNull();
  });

  it('leaves a panel that the user has open as it is when only the year is at fault', async () => {
    await answerRules();
    await chooseFile(0, new File(['x'], 'auth.log'));
    // The user opens the panel ...
    const panel = page.querySelector('details') as HTMLDetailsElement;
    panel.open = true;
    panel.dispatchEvent(new Event('toggle'));
    // ... and types a year that is none.
    const year = page.querySelector('#year') as HTMLInputElement;
    year.value = '20x6';
    year.dispatchEvent(new Event('input'));
    await fixture.whenStable();

    await press('Analyze');

    server.expectNone('/api/analyze');
    expect(errorLine()).toContain('One of the options is not valid');
    expect(year.getAttribute('aria-invalid')).toBe('true');
    // No threshold is at fault, so there is no reason to touch the panel: closing it would
    // hide the fields the user is working in.
    expect(panel.open).toBe(true);
  });

  it('shows the one line of an error of the API, and is ready again', async () => {
    await answerRules();
    await chooseFile(0, new File(['x'], 'records.evtx'));
    await press('Analyze');

    server
      .expectOne('/api/analyze')
      .flush('{"error": "log: a raw .evtx file is read by the command line only", "field": "log"}', {
        status: 415,
        statusText: 'Unsupported Media Type',
      });
    await fixture.whenStable();

    expect(errorLine()).toBe('log: a raw .evtx file is read by the command line only');
    expect(statusLine()).toBe('');
    expect(analyzeButton().disabled).toBe(false);
    expect(store.report()).toBeNull();
    expect(visited).toEqual([]);
  });

  it('opens the thresholds panel when the API finds a threshold at fault', async () => {
    await answerRules();
    await chooseFile(0, new File(['x'], 'auth.log'));
    await press('Analyze');

    server
      .expectOne('/api/analyze')
      .flush('{"error": "bf_threshold: not acceptable", "field": "bf_threshold"}', { status: 422, statusText: 'Unprocessable' });
    await fixture.whenStable();

    expect(errorLine()).toBe('bf_threshold: not acceptable');
    expect((page.querySelector('details') as HTMLDetailsElement).open).toBe(true);
  });

  // === Try a demo log ===
  it('asks for a demo log by its name and labels the report with its title', async () => {
    await answerRules();

    await press('Access log of a web shop');

    expect(statusLine()).toBe('Analysing the demo log "Access log of a web shop" ...');
    server.expectOne('/api/samples/web').flush(goldenText('web_demo_json.stdout'));
    await fixture.whenStable();

    expect(store.sourceLabel()).toBe('Access log of a web shop');
    expect(store.report()?.input.web_requests).toBe(102);
    expect(visited).toEqual(['/results']);
  });

  // === Open a saved report ===
  it('opens a report that the command line saved, with no call to the API', async () => {
    await answerRules();
    const text = goldenText('auth_text_output.report.json');

    await fixture.componentInstance.openSavedReport(new File([text], 'report.json'));

    expect(store.report()?.summary.total_flagged_ips).toBe(4);
    expect(store.reportText()).toBe(text);
    expect(store.sourceLabel()).toBe('report.json');
    expect(visited).toEqual(['/results']);
  });

  it('refuses a saved report that is not a report', async () => {
    await answerRules();
    const notReports = [
      'not JSON at all',
      '{"status": "ok", "version": "1.0"}',
      goldenText('exit_codes.json'),
      goldenText('auth_ioc_text.stdout'),
      goldenText('auth_ioc_json.stdout').replace('"near_misses"', '"near_miss"'),
    ];

    for (const text of notReports) {
      await fixture.componentInstance.openSavedReport(new File([text], 'something.json'));
      await fixture.whenStable();

      expect(errorLine()).toBe(NOT_A_SAVED_REPORT_TEXT);
      expect(store.report()).toBeNull();
    }
    expect(visited).toEqual([]);
  });

  it('refuses a saved report that is far too large without reading it', async () => {
    await answerRules();
    const huge = new File(['{}'], 'huge.json');
    Object.defineProperty(huge, 'size', { value: MAX_SAVED_REPORT_BYTES + 1 });
    const read = vi.spyOn(huge, 'text');

    await fixture.componentInstance.openSavedReport(huge);
    await fixture.whenStable();

    expect(read).not.toHaveBeenCalled();
    expect(errorLine()).toBe(NOT_A_SAVED_REPORT_TEXT);
  });

  // === Without the API ===
  it('says that the API cannot be reached, offers to ask again, and still opens a saved report', async () => {
    server.expectOne('/api/rules').error(new ProgressEvent('error'));
    await fixture.whenStable();

    expect(errorLine()).toBe(UNREACHABLE_TEXT);
    expect(page.querySelector('.demos button')).toBeNull();

    await press('Ask the API again');
    expect(statusLine()).toContain('Asking the API');
    await answerRules();
    expect(errorLine()).toBe('');
    expect(page.querySelectorAll('.demos button').length).toBe(2);

    await fixture.componentInstance.openSavedReport(new File([goldenText('web_demo_json.stdout')], 'web.json'));
    expect(visited).toEqual(['/results']);
  });

  it('drops a call that is still open when the user leaves the screen', async () => {
    await answerRules();
    await press('Access log of a web shop');
    const call = server.expectOne('/api/samples/web');

    fixture.destroy();

    expect(call.cancelled).toBe(true);
    expect(visited).toEqual([]);
  });
});
