import { Component, computed, input, signal } from '@angular/core';
import { NearMiss } from '../../core/models';
import { EvidenceLines } from '../evidence-lines/evidence-lines';

/** How many entries are shown at first. The text report shows as many (reporting.NEAR_MISSES_SHOWN). */
export const NEAR_MISSES_SHOWN = 20;

/**
 * The "almost flagged" list: what stayed just under a threshold, the closest first.
 *
 * Each entry reads as in the text report: the rule, the source or account,
 * and "4 of 5 ...". A long list is cut after 20 entries, with a button that
 * shows the rest and hides it again, so that it cannot bury what comes after it.
 */
@Component({
  selector: 'app-near-miss-list',
  imports: [EvidenceLines],
  styleUrl: './near-miss-list.css',
  templateUrl: './near-miss-list.html',
})
export class NearMissList {
  readonly nearMisses = input.required<NearMiss[]>();
  /** "line" or "record": what the evidence numbers count. */
  readonly unit = input.required<string>();

  protected readonly shownAtFirst = NEAR_MISSES_SHOWN;
  /** Whether the user asked for the whole list. */
  protected readonly showAll = signal(false);
  protected readonly visible = computed(() =>
    this.showAll() ? this.nearMisses() : this.nearMisses().slice(0, NEAR_MISSES_SHOWN),
  );
  /** How many entries come after the first twenty: what the button under the list shows and hides. */
  protected readonly afterTheFirst = computed(() => Math.max(0, this.nearMisses().length - NEAR_MISSES_SHOWN));
}
