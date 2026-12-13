import { Component, computed, input, signal } from '@angular/core';
import { SubjectCard } from '../../components/subject-card/subject-card';
import { FlaggedSubject } from '../../core/report.store';

/**
 * How many cards a section shows at first, and how many more each press of "Show more" adds.
 *
 * A large log can flag thousands of sources. Drawing them all at once would
 * make the page slow for a list nobody reads to its end in one go.
 */
export const CARDS_PER_STEP = 50;

/**
 * One section of cards on the Results screen: the flagged sources, or the accounts under attack.
 */
@Component({
  selector: 'app-subject-section',
  imports: [SubjectCard],
  styleUrl: './subject-section.css',
  templateUrl: './subject-section.html',
})
export class SubjectSection {
  /** The heading of the section, for example "Flagged sources". */
  readonly heading = input.required<string>();
  /** The cards to show, in their order (what the filters left). */
  readonly subjects = input.required<FlaggedSubject[]>();
  /** "line" or "record": what the evidence numbers count. */
  readonly unit = input.required<string>();

  /** How many cards are shown at most right now. */
  protected readonly limit = signal(CARDS_PER_STEP);
  protected readonly visible = computed(() => this.subjects().slice(0, this.limit()));
  /** How many cards are not shown yet. */
  protected readonly leftOut = computed(() => Math.max(0, this.subjects().length - this.limit()));
  /** How many the next press of "Show more" adds. */
  protected readonly nextStep = computed(() => Math.min(CARDS_PER_STEP, this.leftOut()));

  protected readonly cardsPerStep = CARDS_PER_STEP;
  /** Whether the list is longer than its first batch, so that there is a button under it. */
  protected readonly isLong = computed(() => this.subjects().length > CARDS_PER_STEP);

  /**
   * The one button under a long list: show the next batch of cards, or, once
   * all are shown, go back to the first batch.
   *
   * It is one button for both, which stays in its place: a button that
   * disappeared with the last press would take the keyboard focus with it.
   */
  protected showMoreOrStartAgain(): void {
    if (this.leftOut() > 0) {
      this.limit.update((limit) => limit + CARDS_PER_STEP);
    } else {
      this.limit.set(CARDS_PER_STEP);
    }
  }
}
