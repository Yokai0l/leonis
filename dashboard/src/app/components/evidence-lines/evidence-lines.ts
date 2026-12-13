import { Component, computed, input } from '@angular/core';
import { Evidence } from '../../core/models';
import { evidenceLine } from '../../core/wording';

/**
 * The evidence of a finding or near miss, worded as the command line words it:
 * "evidence: lines 6-11 (2026-07-10 22:11:03 to 2026-07-10 22:11:25)".
 *
 * It shows nothing for an entry that points at no line.
 */
@Component({
  selector: 'app-evidence-lines',
  styleUrl: './evidence-lines.css',
  template: `
    @if (text()) {
      <p class="evidence mono"><span class="muted">evidence:</span> {{ text() }}</p>
    }
  `,
})
export class EvidenceLines {
  /** The finding or near miss. */
  readonly entry = input.required<Evidence>();
  /** "line" or "record": what the numbers count (the "unit" of the report's input). */
  readonly unit = input.required<string>();

  protected readonly text = computed(() => evidenceLine(this.entry(), this.unit()));
}
