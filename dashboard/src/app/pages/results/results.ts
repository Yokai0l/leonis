import { Component, computed, inject } from '@angular/core';
import { Router } from '@angular/router';
import { NearMissList } from '../../components/near-miss-list/near-miss-list';
import { SummaryBar } from '../../components/summary-bar/summary-bar';
import { SweepChart } from '../../components/sweep-chart/sweep-chart';
import { ReportStore } from '../../core/report.store';
import { hasNoEvents, noEventsText, NOTHING_FLAGGED_TEXT } from '../../core/wording';
import { ResultFilters } from './result-filters';
import { SubjectSection } from './subject-section';

/** The name of the file that "Download JSON" saves. Fixed: nothing of a log or an upload goes into a file name. */
export const DOWNLOAD_NAME = 'soc-analysis-report.json';

/**
 * The Results screen: the report in the store, in the order of the text report.
 *
 * The summary, then one card per flagged source, the accounts under attack,
 * what was almost flagged, and the threshold sweep when the report has one.
 */
@Component({
  selector: 'app-results-page',
  imports: [NearMissList, ResultFilters, SubjectSection, SummaryBar, SweepChart],
  styleUrl: './results.css',
  templateUrl: './results.html',
})
export class ResultsPage {
  protected readonly store = inject(ReportStore);
  private readonly router = inject(Router);

  protected readonly nothingFlaggedText = NOTHING_FLAGGED_TEXT;

  /** The warning for a log that gave no event of any kind, or "" when it gave some. */
  protected readonly noEventsWarning = computed(() => {
    const report = this.store.report();
    if (report === null || !hasNoEvents(report.input)) {
      return '';
    }
    return noEventsText(report.input);
  });

  /** Whether the report flags nobody: no source and no account. */
  protected readonly nothingFlagged = computed(
    () => this.store.sources().length === 0 && this.store.accounts().length === 0,
  );

  /** Whether there is anything the filters could select. */
  protected readonly hasEntries = computed(() => {
    const nearMisses = this.store.report()?.near_misses.length ?? 0;
    return !this.nothingFlagged() || nearMisses > 0;
  });

  /** The sweeps of the report as a list of [rule, sweep], in the engine's order. Empty when it has none. */
  protected readonly sweeps = computed(() => Object.entries(this.store.report()?.sweep ?? {}));

  /**
   * "Download JSON": save the report exactly as it was received.
   *
   * The text is wrapped as a file in the browser's memory (a Blob), and a
   * link to it is pressed by code. Nothing is sent anywhere.
   */
  protected download(): void {
    const file = new Blob([this.store.reportText()], { type: 'application/json' });
    const address = URL.createObjectURL(file);
    const link = document.createElement('a');
    link.href = address;
    link.download = DOWNLOAD_NAME;
    link.click();
    // The address is only needed for the click; freeing it frees the memory.
    URL.revokeObjectURL(address);
  }

  /** "New analysis": forget the report and go back to the start page. */
  protected newAnalysis(): void {
    this.store.clear();
    void this.router.navigateByUrl('/');
  }
}
