import { Component, computed, input } from '@angular/core';

/**
 * The word CRITICAL, HIGH or MEDIUM in its colour.
 *
 * The colour is only ever an addition to the word: somebody who cannot tell
 * the colours apart reads the same thing. `count` puts a number behind the
 * word ("HIGH 6"), for the counters at the top of a report.
 */
@Component({
  selector: 'app-severity-badge',
  styleUrl: './severity-badge.css',
  template: `<span class="badge" [class]="colourClass()">{{ severity() }}@if (count() !== null) { {{ count() }} }</span>`,
})
export class SeverityBadge {
  readonly severity = input.required<string>();
  readonly count = input<number | null>(null);

  /** The style class of the severity. A word that is none of the three gets no colour. */
  protected readonly colourClass = computed(() => {
    const classes: Record<string, string> = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium' };
    return classes[this.severity()] ?? '';
  });
}
