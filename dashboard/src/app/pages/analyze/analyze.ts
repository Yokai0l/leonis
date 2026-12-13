import { Component, computed, DestroyRef, ElementRef, inject, signal, viewChild } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { ReactiveFormsModule } from '@angular/forms';
import { Router } from '@angular/router';
import { Observable } from 'rxjs';
import { Banner } from '../../components/banner/banner';
import { ErrorBanner } from '../../components/error-banner/error-banner';
import { FileDrop, sizeRefusal } from '../../components/file-drop/file-drop';
import { ApiError, ApiService, ReceivedReport } from '../../core/api.service';
import { RulesAnswer, SampleEntry } from '../../core/models';
import { readReport } from '../../core/report-guards';
import { ReportStore } from '../../core/report.store';
import { buildAnalyzeForm, fillThresholds, YEAR_ERROR_TEXT } from '../../core/thresholds-form';
import { formatBytes } from '../../core/wording';
import { OtherSources } from './other-sources';
import { ThresholdPanel } from './threshold-panel';

/**
 * The largest saved report that is opened, in bytes (50 MiB).
 *
 * A report is far smaller: every list in it is cut at 50 entries. The limit
 * only keeps a huge file, picked by mistake, from freezing the page.
 */
export const MAX_SAVED_REPORT_BYTES = 50 * 1024 * 1024;

/** What the page says about a file that is not a report. */
export const NOT_A_SAVED_REPORT_TEXT =
  'This file is not a report of Leonis. Open a JSON file that the command line wrote with --output or --json.';

/**
 * The Analyze screen (the start page): choose a log and have it analysed.
 *
 * Three ways lead to a report: upload a log, try one of the built-in demo
 * logs, or open a report the command line saved. Each ends the same way:
 * the report goes into the store and the Results screen is shown.
 */
@Component({
  selector: 'app-analyze-page',
  imports: [ReactiveFormsModule, Banner, ErrorBanner, FileDrop, OtherSources, ThresholdPanel],
  styleUrl: './analyze.css',
  templateUrl: './analyze.html',
})
export class AnalyzePage {
  private readonly api = inject(ApiService);
  private readonly store = inject(ReportStore);
  private readonly router = inject(Router);
  private readonly destroyRef = inject(DestroyRef);
  /**
   * The part of the template that holds the status line and the error (marked there with #messages).
   * It is undefined until the page has been drawn for the first time.
   */
  private readonly messages = viewChild<ElementRef<HTMLElement>>('messages');

  /** The rules, defaults, limits and demo logs of the API. null until they have arrived. */
  protected readonly rules = signal<RulesAnswer | null>(null);
  /** The line that says what went wrong, or "". */
  protected readonly error = signal('');
  /** What the page is waiting for, or "" when it is not waiting. */
  protected readonly status = signal('');
  protected readonly busy = computed(() => this.status() !== '');

  protected readonly logFile = signal<File | null>(null);
  protected readonly iocFile = signal<File | null>(null);
  /** The thresholds, the year and the sweep (see core/thresholds-form.ts). */
  protected readonly form = buildAnalyzeForm();
  protected readonly thresholdsOpen = signal(false);
  protected readonly yearErrorText = YEAR_ERROR_TEXT;

  /** Ask the API for its rules as soon as the page is made. */
  constructor() {
    this.loadRules();
  }

  // === The texts under the two file zones ===
  /** Say which logs are read and how large one may be. */
  protected logHint(): string {
    const kinds = 'Linux SSH log, Windows logons as JSON lines, or an nginx or Apache access log.';
    const limit = this.rules()?.limits.max_log_bytes;
    return limit === undefined ? kinds : `${kinds} At most ${formatBytes(limit)}.`;
  }

  /** Say what an IOC list is and how large one may be. */
  protected iocHint(): string {
    const kinds = 'Known-bad addresses: one address or CIDR range per line.';
    const limit = this.rules()?.limits.max_ioc_bytes;
    return limit === undefined ? kinds : `${kinds} At most ${formatBytes(limit)}.`;
  }

  // === Asking the API ===
  /** Load what GET /api/rules answers, and give the form its threshold fields. */
  protected loadRules(): void {
    this.begin('Asking the API for its rules and limits ...');
    this.whileHere(this.api.rules()).subscribe({
      next: (rules) => {
        fillThresholds(this.form, rules.thresholds);
        this.rules.set(rules);
        this.status.set('');
      },
      error: (error: ApiError) => this.fail(error),
    });
  }

  /** The "Analyze" button: check what can be checked here, then upload. */
  protected analyze(): void {
    const log = this.logFile();
    if (log === null) {
      this.say('Choose a log file first.');
      return;
    }
    if (this.form.invalid) {
      // A threshold that is at fault may be hidden in the closed panel: open it.
      // The panel is never closed here. When only the year is at fault, a panel
      // that the user has open stays open, with the fields they are working in.
      if (this.form.controls.thresholds.invalid) {
        this.thresholdsOpen.set(true);
      }
      this.say('One of the options is not valid. Correct the marked field first.');
      return;
    }
    this.begin(`Uploading and analysing ${log.name} (${formatBytes(log.size)}) ...`);
    const request = {
      log,
      ioc: this.iocFile(),
      thresholds: this.form.controls.thresholds.getRawValue(),
      year: this.form.controls.year.value,
      sweep: this.form.controls.sweep.value,
    };
    this.showWhenReceived(this.api.analyze(request), log.name);
  }

  /** One of the "Try a demo log" buttons. */
  protected tryDemo(sample: SampleEntry): void {
    this.begin(`Analysing the demo log "${sample.title}" ...`);
    this.showWhenReceived(this.api.sample(sample.name), sample.title);
  }

  // === Opening a saved report (this needs no API) ===
  /**
   * Read a file as a saved report and show it. A file that is not a report is refused with one line.
   *
   * Nothing of the file is trusted before readReport has checked it.
   */
  async openSavedReport(file: File): Promise<void> {
    if (sizeRefusal(file.size, MAX_SAVED_REPORT_BYTES) !== '') {
      this.say(NOT_A_SAVED_REPORT_TEXT);
      return;
    }
    const text = await file.text();
    const report = readReport(text);
    if (report === null) {
      this.say(NOT_A_SAVED_REPORT_TEXT);
      return;
    }
    this.show({ report, text }, file.name);
  }

  // === Helpers ===
  /** Stop a call when the user leaves this screen, so that a late answer cannot pull them back to Results. */
  private whileHere<T>(call: Observable<T>): Observable<T> {
    return call.pipe(takeUntilDestroyed(this.destroyRef));
  }

  /** Wait for a report and show it; label says where it came from. */
  private showWhenReceived(call: Observable<ReceivedReport>, label: string): void {
    this.whileHere(call).subscribe({
      next: (received) => this.show(received, label),
      error: (error: ApiError) => this.fail(error),
    });
  }

  /** Put a report into the store and go to the Results screen. */
  private show(received: ReceivedReport, label: string): void {
    this.status.set('');
    this.error.set('');
    this.store.setReport(received.report, received.text, label);
    void this.router.navigateByUrl('/results');
  }

  /** Start waiting: say what for, and take the last error away. */
  private begin(what: string): void {
    this.error.set('');
    this.status.set(what);
    this.bringMessagesIntoView();
  }

  /** Stop waiting and show one line about what went wrong. */
  private say(message: string): void {
    this.status.set('');
    this.error.set(message);
    this.bringMessagesIntoView();
  }

  /** A call to the API failed: show its line, and open the panel when a threshold is at fault. */
  private fail(error: ApiError): void {
    if (error.field !== null && error.field in this.form.controls.thresholds.controls) {
      this.thresholdsOpen.set(true);
    }
    this.say(error.message);
  }

  /** Scroll to the status line and the error: on a small screen they can be far above the button that was pressed. */
  private bringMessagesIntoView(): void {
    // The first "?." is for the call made while the page is being built, when
    // nothing is drawn yet. The second is for the tests: their stand-in for a
    // browser cannot scroll.
    this.messages()?.nativeElement.scrollIntoView?.({ block: 'nearest' });
  }
}
