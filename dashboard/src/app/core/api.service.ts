/*
  The one place that talks to the API. Nothing else in the app makes an HTTP call.

  Every address is relative ("/api/..."), so the calls go to the server the
  page itself came from: the API when it serves the built dashboard, or the
  development server, which forwards /api to the API (proxy.conf.json).

  Every failure, whatever its cause, reaches the caller as one ApiError with
  one line of text that can be shown as it is.
*/

import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { catchError, map, Observable, throwError } from 'rxjs';
import { Health, Report, RulesAnswer, SelfTestResult } from './models';
import { isObject, readReport } from './report-guards';

// === What the service hands out ===
/** A report together with the text it arrived as, which "Download JSON" saves unchanged. */
export interface ReceivedReport {
  report: Report;
  text: string;
}

/** What the Analyze screen asks for: the fields of the form of POST /api/analyze (api/forms.py). */
export interface AnalyzeRequest {
  log: File;
  ioc: File | null;
  /** Threshold name -> the number as it was typed. The API checks each one itself. */
  thresholds: Record<string, string>;
  /** The year for syslog times, or "" to leave it to the engine (the current year). */
  year: string;
  /** Whether the report shall include the threshold sweep. */
  sweep: boolean;
}

/** A call to the API that did not work. `message` is one line for the user. */
export class ApiError extends Error {
  /**
   * status is the HTTP status of the answer, or 0 when there was no answer.
   * field is the form field at fault ("log", "bf_threshold", ...), or null.
   */
  constructor(
    readonly status: number,
    message: string,
    readonly field: string | null = null,
  ) {
    super(message);
  }
}

// === The texts of failures the API has no line for ===
export const UNREACHABLE_TEXT = 'The API cannot be reached. Is its server running?';
export const UNREADABLE_TEXT = 'The answer of the API could not be read.';
export const NOT_A_REPORT_TEXT = 'The answer of the API is not a report.';

/**
 * The statuses with which a server in between says that it could not reach the server behind it:
 * 502 Bad Gateway, 503 Service Unavailable, 504 Gateway Timeout. The development server
 * ("ng serve") answers 502 for /api while the API is not running.
 */
const GATEWAY_STATUSES = [502, 503, 504];

/** The line for an answer that failed without saying why (not in the shape of the API's errors). */
function unexplainedText(status: number): string {
  return `The server answered with status ${status} and no explanation.`;
}

/**
 * Return the body of a failed answer as a value.
 *
 * The API sends {"error": "..."} as JSON. When the call asked for text
 * (the report endpoints do, see receivedReport), the client hands that JSON
 * over as text, and it is parsed here.
 */
function bodyOf(error: HttpErrorResponse): unknown {
  if (typeof error.error !== 'string') {
    return error.error;
  }
  try {
    return JSON.parse(error.error);
  } catch {
    return null;
  }
}

/**
 * Turn whatever went wrong with a call into an ApiError.
 *
 * - No answer at all (status 0): the server is not running, or the network is gone.
 * - An answer in the API's one error shape, {"error": "<one line>"} with
 *   "field" when a form field is at fault: that line, as it is.
 * - A status of success with a body that is not JSON: the answer could not be read.
 * - A gateway status without such a line: the API cannot be reached either,
 *   only that a server in between noticed it.
 * - Anything else: the status alone.
 */
export function toApiError(error: unknown): ApiError {
  if (error instanceof ApiError) {
    return error;
  }
  if (!(error instanceof HttpErrorResponse)) {
    return new ApiError(0, UNREADABLE_TEXT);
  }
  if (error.status === 0) {
    return new ApiError(0, UNREACHABLE_TEXT);
  }
  const body = bodyOf(error);
  if (isObject(body) && typeof body['error'] === 'string') {
    const field = typeof body['field'] === 'string' ? body['field'] : null;
    return new ApiError(error.status, body['error'], field);
  }
  if (error.status >= 200 && error.status < 300) {
    return new ApiError(error.status, UNREADABLE_TEXT);
  }
  if (GATEWAY_STATUSES.includes(error.status)) {
    return new ApiError(error.status, UNREACHABLE_TEXT);
  }
  return new ApiError(error.status, unexplainedText(error.status));
}

/** Pass a failure on to the caller as an ApiError (see toApiError). */
function failed(error: unknown): Observable<never> {
  return throwError(() => toApiError(error));
}

/** Check the text of an answer and return it as a report, or throw an ApiError when it is not one. */
function receivedReport(text: string): ReceivedReport {
  const report = readReport(text);
  if (report === null) {
    throw new ApiError(200, NOT_A_REPORT_TEXT);
  }
  return { report, text };
}

/**
 * Build the form of POST /api/analyze from a request.
 *
 * The field names are the API's (api/forms.py). A browser sends such a form
 * as "multipart/form-data", the same way it sends a form with a file field.
 */
export function analyzeForm(request: AnalyzeRequest): FormData {
  const form = new FormData();
  form.append('log', request.log);
  if (request.ioc !== null) {
    form.append('ioc', request.ioc);
  }
  for (const [name, value] of Object.entries(request.thresholds)) {
    form.append(name, value);
  }
  if (request.year !== '') {
    form.append('year', request.year);
  }
  form.append('sweep', request.sweep ? 'true' : 'false');
  return form;
}

// === The service ===
@Injectable({ providedIn: 'root' })
export class ApiService {
  private readonly http = inject(HttpClient);

  /** GET /api/health: is the server up, and which version is it? */
  health(): Observable<Health> {
    return this.http.get<Health>('/api/health').pipe(catchError(failed));
  }

  /** GET /api/rules: the rules, the default thresholds, the upload limits and the demo logs. */
  rules(): Observable<RulesAnswer> {
    return this.http.get<RulesAnswer>('/api/rules').pipe(catchError(failed));
  }

  /** GET /api/self-test: the result of the evasion self-test at the default thresholds. */
  selfTest(): Observable<SelfTestResult> {
    return this.http.get<SelfTestResult>('/api/self-test').pipe(catchError(failed));
  }

  /** GET /api/samples/<name>: the report of one of the built-in demo logs, with the sweep. */
  sample(name: string): Observable<ReceivedReport> {
    // The names come from /api/rules. encodeURIComponent makes sure that a
    // name can never be read as more than one part of the path.
    const address = `/api/samples/${encodeURIComponent(name)}`;
    return this.reportFrom(this.http.get(address, { responseType: 'text' }));
  }

  /** POST /api/analyze: upload a log (and an IOC list) and get its report. */
  analyze(request: AnalyzeRequest): Observable<ReceivedReport> {
    return this.reportFrom(this.http.post('/api/analyze', analyzeForm(request), { responseType: 'text' }));
  }

  /**
   * Finish a call that answers a report.
   *
   * The report is asked for as text, not as parsed JSON, for two reasons:
   * "Download JSON" must save exactly what was received, and the text is
   * checked with isReport before anything is shown.
   */
  private reportFrom(call: Observable<string>): Observable<ReceivedReport> {
    return call.pipe(map(receivedReport), catchError(failed));
  }
}
