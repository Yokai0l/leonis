import { Component, computed, input, signal } from '@angular/core';
import { FlaggedSubject } from '../../core/report.store';
import { FindingCard } from '../finding-card/finding-card';
import { SeverityBadge } from '../severity-badge/severity-badge';

/**
 * How many findings a card shows at first.
 *
 * One address that guesses at thousands of user names gets a Brute Force
 * finding for each of them, and all of them belong to its one card. Drawn
 * all at once, 20,000 findings made the page stand still for seconds. The
 * engine lists the most severe findings first, so the first twenty are the
 * ones to read first.
 */
export const FINDINGS_SHOWN = 20;

/**
 * The card of one flagged source address, or of one flagged account: its name,
 * its highest severity, and its findings.
 *
 * In the text report this is one block: "IP: 198.51.100.90 (external)",
 * "Max Severity: CRITICAL", then one line per finding. A card with more than
 * twenty findings shows the first twenty, with a button that shows the rest
 * and hides it again.
 */
@Component({
  selector: 'app-subject-card',
  imports: [FindingCard, SeverityBadge],
  styleUrl: './subject-card.css',
  templateUrl: './subject-card.html',
})
export class SubjectCard {
  readonly subject = input.required<FlaggedSubject>();
  /** "line" or "record": what the evidence numbers count. */
  readonly unit = input.required<string>();

  protected readonly shownAtFirst = FINDINGS_SHOWN;
  /** Whether the user asked for every finding of a long card. */
  protected readonly showAll = signal(false);
  /** The findings that are drawn: all of them, or the first twenty. */
  protected readonly visible = computed(() => {
    const findings = this.subject().findings;
    return this.showAll() ? findings : findings.slice(0, FINDINGS_SHOWN);
  });
  /** Whether the card has more findings than it shows at first, so that there is a button under them. */
  protected readonly isLong = computed(() => this.subject().findings.length > FINDINGS_SHOWN);
}
