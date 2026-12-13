import { Component, computed, input, signal } from '@angular/core';
import { Report, SEVERITIES } from '../../core/models';
import { thresholdInfo } from '../../core/threshold-info';
import { flaggedBySeverity, flaggedText, inputText, plural } from '../../core/wording';
import { SeverityBadge } from '../severity-badge/severity-badge';

/**
 * How many skipped lines of the IOC list are shown at first.
 *
 * A typing mistake in the list gives one or two such lines. Thousands of them
 * mean that the wrong file was chosen as the IOC list (a log, for example):
 * then every line of that file is skipped, and shown all at once they pushed
 * the findings hundreds of screens down.
 */
export const REJECTED_SHOWN = 10;

/**
 * The top of the Results screen: where the report came from, what was read, and what was found.
 *
 * It is the header of the text report, with the same words and numbers:
 *   Input: 88 lines read, 60 login events, 13 lines not recognised
 *   Flagged: 7 source IPs, 1 account | CRITICAL 1, HIGH 6, MEDIUM 1 | almost flagged: 3
 */
@Component({
  selector: 'app-summary-bar',
  imports: [SeverityBadge],
  styleUrl: './summary-bar.css',
  templateUrl: './summary-bar.html',
})
export class SummaryBar {
  readonly report = input.required<Report>();
  /** The name of the file, or the title of the demo log. */
  readonly sourceLabel = input.required<string>();

  protected readonly severities = SEVERITIES;
  protected readonly inputText = computed(() => inputText(this.report().input));
  /** The whole "Flagged" line as one sentence, for screen readers. */
  protected readonly flaggedText = computed(() => flaggedText(this.report()));
  protected readonly sources = computed(() => plural(Object.keys(this.report().results).length, 'source IP'));
  protected readonly accounts = computed(() => plural(Object.keys(this.report().account_results).length, 'account'));
  /** Severity -> how many sources and accounts have it as their highest. */
  protected readonly bySeverity = computed(() => flaggedBySeverity(this.report()));

  protected readonly rejectedShownAtFirst = REJECTED_SHOWN;
  /** Whether the user asked for every skipped line of a long list. */
  protected readonly showAllRejected = signal(false);
  /** The skipped lines of the IOC list that are drawn: all of them, or the first ten. */
  protected readonly rejected = computed(() => {
    const lines = this.report().input.ioc_rejected;
    return this.showAllRejected() ? lines : lines.slice(0, REJECTED_SHOWN);
  });
  /** Whether more lines were skipped than are shown at first, so that there is a button under them. */
  protected readonly manyRejected = computed(() => this.report().input.ioc_rejected.length > REJECTED_SHOWN);

  /** The thresholds the analysis ran with, each under its label for people. */
  protected readonly thresholds = computed(() =>
    Object.entries(this.report().thresholds).map(([name, value]) => ({ label: thresholdInfo(name).label, value })),
  );
}
