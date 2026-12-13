import { Component, computed, input } from '@angular/core';
import { detailRows } from '../../core/finding-extras';
import { Finding } from '../../core/models';
import { EvidenceLines } from '../evidence-lines/evidence-lines';
import { SeverityBadge } from '../severity-badge/severity-badge';
import { TechniqueLink } from '../technique-link/technique-link';

/**
 * One finding: its severity, rule and ATT&CK id, its sentence, its evidence, and a "More" list.
 *
 * Every text of a finding can hold something an attacker wrote into the log
 * (a user name, a path, a user agent). The template therefore only uses
 * {{ ... }} and [property] bindings, which Angular writes into the page as
 * text. Nothing here builds HTML from a string.
 */
@Component({
  selector: 'app-finding-card',
  imports: [EvidenceLines, SeverityBadge, TechniqueLink],
  styleUrl: './finding-card.css',
  templateUrl: './finding-card.html',
})
export class FindingCard {
  readonly finding = input.required<Finding>();
  /** "line" or "record": what the evidence numbers count. */
  readonly unit = input.required<string>();

  /** The lines of the "More" list. */
  protected readonly rows = computed(() => detailRows(this.finding()));
}
