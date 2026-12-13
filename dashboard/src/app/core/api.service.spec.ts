import { HttpErrorResponse, provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { goldenText } from '../../testing/golden';
import {
  analyzeForm,
  ApiError,
  ApiService,
  NOT_A_REPORT_TEXT,
  ReceivedReport,
  toApiError,
  UNREACHABLE_TEXT,
  UNREADABLE_TEXT,
} from './api.service';

describe('ApiService', () => {
  let api: ApiService;
  /** Stands in for the server: it shows which calls were made and lets a test answer them. */
  let server: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({ providers: [provideHttpClient(), provideHttpClientTesting()] });
    api = TestBed.inject(ApiService);
    server = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    // No test may leave a call unanswered, or make one it did not mean to.
    server.verify();
  });

  /** Subscribe to a call and return where its failure will be put. */
  function failureOf(call: { subscribe: (observer: { error: (error: ApiError) => void }) => unknown }): { error: ApiError | null } {
    const result: { error: ApiError | null } = { error: null };
    call.subscribe({ error: (error: ApiError) => (result.error = error) });
    return result;
  }

  // === Each endpoint ===
  it('asks GET /api/health', () => {
    let version = '';
    api.health().subscribe((health) => (version = health.version));

    const call = server.expectOne('/api/health');
    expect(call.request.method).toBe('GET');
    call.flush({ status: 'ok', version: '1.0' });
    expect(version).toBe('1.0');
  });

  it('asks GET /api/rules', () => {
    let names: string[] = [];
    api.rules().subscribe((answer) => (names = answer.rules.map((rule) => rule.name)));

    const call = server.expectOne('/api/rules');
    expect(call.request.method).toBe('GET');
    call.flush({
      rules: [{ name: 'IOC Match', mitre: null }],
      thresholds: { bf_threshold: 5 },
      limits: { max_log_bytes: 20971520, max_ioc_bytes: 1048576 },
      samples: [{ name: 'auth', title: 'SSH logins' }],
    });
    expect(names).toEqual(['IOC Match']);
  });

  it('asks GET /api/self-test', () => {
    let caught = 0;
    api.selfTest().subscribe((result) => (caught = result.summary.caught));

    const call = server.expectOne('/api/self-test');
    expect(call.request.method).toBe('GET');
    call.flush({ thresholds: {}, summary: { caught: 13, almost: 5, missed: 5 }, scenarios: [] });
    expect(caught).toBe(13);
  });

  it('asks GET /api/samples/<name> and hands out the report with its text, unchanged', () => {
    const text = goldenText('web_demo_json.stdout');
    let received: ReceivedReport | null = null;
    api.sample('web').subscribe((answer) => (received = answer));

    const call = server.expectOne('/api/samples/web');
    expect(call.request.method).toBe('GET');
    expect(call.request.responseType).toBe('text');
    call.flush(text);

    expect(received!.text).toBe(text);
    expect(received!.report.summary.total_flagged_ips).toBe(5);
  });

  it('keeps a sample name inside one part of the path', () => {
    api.sample('../../etc/passwd').subscribe({ error: () => undefined });

    const call = server.expectOne('/api/samples/..%2F..%2Fetc%2Fpasswd');
    call.flush('{"error": "There is no demo log of this name."}', { status: 404, statusText: 'Not Found' });
  });

  it('posts the form of /api/analyze with the names the API expects', () => {
    const log = new File(['line one\n'], 'auth.log');
    const ioc = new File(['203.0.113.7\n'], 'bad.txt');
    const text = goldenText('auth_ioc_json.stdout');
    let received: ReceivedReport | null = null;
    api
      .analyze({ log, ioc, thresholds: { bf_threshold: '8', near_miss_margin: '0' }, year: '2026', sweep: true })
      .subscribe((answer) => (received = answer));

    const call = server.expectOne('/api/analyze');
    expect(call.request.method).toBe('POST');
    expect(call.request.responseType).toBe('text');
    const form = call.request.body as FormData;
    expect([...form.keys()]).toEqual(['log', 'ioc', 'bf_threshold', 'near_miss_margin', 'year', 'sweep']);
    expect(form.get('log')).toBeInstanceOf(File);
    expect(form.get('bf_threshold')).toBe('8');
    expect(form.get('near_miss_margin')).toBe('0');
    expect(form.get('year')).toBe('2026');
    expect(form.get('sweep')).toBe('true');

    call.flush(text);
    expect(received!.text).toBe(text);
  });

  it('leaves the IOC list and the year out of the form when there are none', () => {
    const form = analyzeForm({ log: new File(['x'], 'a.log'), ioc: null, thresholds: {}, year: '', sweep: false });

    expect([...form.keys()]).toEqual(['log', 'sweep']);
    expect(form.get('sweep')).toBe('false');
  });

  // === Each shape of error ===
  it('passes on the line of an API error that names a form field', () => {
    const request = { log: new File(['x'], 'a.log'), ioc: null, thresholds: { bf_threshold: '0' }, year: '', sweep: false };
    const result = failureOf(api.analyze(request));

    // The report endpoints ask for text, so the error arrives as text too.
    server
      .expectOne('/api/analyze')
      .flush('{"error": "bf_threshold: \'0\' is not a whole number of 1 or more", "field": "bf_threshold"}', {
        status: 422,
        statusText: 'Unprocessable Content',
      });

    expect(result.error).toBeInstanceOf(ApiError);
    expect(result.error?.status).toBe(422);
    expect(result.error?.message).toBe("bf_threshold: '0' is not a whole number of 1 or more");
    expect(result.error?.field).toBe('bf_threshold');
  });

  it('passes on the line of an API error without a field', () => {
    const result = failureOf(api.sample('nope'));

    server
      .expectOne('/api/samples/nope')
      .flush('{"error": "There is no demo log of this name."}', { status: 404, statusText: 'Not Found' });

    expect(result.error?.status).toBe(404);
    expect(result.error?.message).toBe('There is no demo log of this name.');
    expect(result.error?.field).toBeNull();
  });

  it('passes on the line of an API error that arrives as parsed JSON', () => {
    const result = failureOf(api.selfTest());

    server
      .expectOne('/api/self-test')
      .flush({ error: 'The analysis failed unexpectedly.' }, { status: 500, statusText: 'Internal Server Error' });

    expect(result.error?.status).toBe(500);
    expect(result.error?.message).toBe('The analysis failed unexpectedly.');
  });

  it('names the status of an error that is not in the shape of the API', () => {
    const result = failureOf(api.rules());

    server.expectOne('/api/rules').flush('<html>Some other server</html>', { status: 403, statusText: 'Forbidden' });

    expect(result.error?.status).toBe(403);
    expect(result.error?.message).toBe('The server answered with status 403 and no explanation.');
  });

  it('does the same for an error that is text which is not JSON, on a report endpoint', () => {
    const result = failureOf(api.sample('web'));

    server.expectOne('/api/samples/web').flush('Internal Server Error', { status: 500, statusText: 'Server Error' });

    expect(result.error?.message).toBe('The server answered with status 500 and no explanation.');
  });

  it('says that the API cannot be reached when a server in between could not reach it', () => {
    // "ng serve" answers 502 with an empty body for /api while the API is not running.
    for (const status of [502, 503, 504]) {
      const result = failureOf(api.rules());

      server.expectOne('/api/rules').flush('', { status, statusText: 'Gateway' });

      expect(result.error?.status).toBe(status);
      expect(result.error?.message).toBe(UNREACHABLE_TEXT);
    }
  });

  it('still passes on the line of the API itself under such a status', () => {
    const result = failureOf(api.rules());

    server.expectOne('/api/rules').flush({ error: 'The API is being restarted.' }, { status: 503, statusText: 'Unavailable' });

    expect(result.error?.message).toBe('The API is being restarted.');
  });

  it('refuses an answer 200 that is not a report', () => {
    const result = failureOf(api.sample('web'));

    server.expectOne('/api/samples/web').flush('{"hint": "this is some other server"}');

    expect(result.error?.message).toBe(NOT_A_REPORT_TEXT);
  });

  it('says that an answer 200 that is not JSON could not be read', () => {
    // This is what the HTTP client reports when it cannot parse a body it expected to be JSON.
    const failure = new HttpErrorResponse({ status: 200, error: { error: new SyntaxError('bad'), text: '<html>' } });

    expect(toApiError(failure).message).toBe(UNREADABLE_TEXT);
  });

  // === No answer at all ===
  it('says that the API cannot be reached when the network fails', () => {
    const result = failureOf(api.rules());

    server.expectOne('/api/rules').error(new ProgressEvent('error'));

    expect(result.error?.status).toBe(0);
    expect(result.error?.message).toBe(UNREACHABLE_TEXT);
  });

  it('turns anything else that goes wrong into an ApiError as well', () => {
    expect(toApiError(new Error('something inside the app'))).toBeInstanceOf(ApiError);
    expect(toApiError('a text').message).toBe(UNREADABLE_TEXT);
  });
});
