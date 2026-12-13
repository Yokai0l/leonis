import { Component, computed, input } from '@angular/core';
import { attackUrl } from '../../core/attack-link';
import { MitreTechnique } from '../../core/models';

/**
 * The id of an ATT&CK technique, as a link to its page on attack.mitre.org.
 *
 * The link is only made when the id has the shape of a technique id (see
 * core/attack-link.ts); any other id is shown as plain text. It opens in a
 * new tab, and rel="noopener noreferrer" keeps the other site from learning
 * where the visitor came from and from getting a handle on this page.
 */
@Component({
  selector: 'app-technique-link',
  template: `
    @if (url(); as address) {
      <a
        class="mono"
        target="_blank"
        rel="noopener noreferrer"
        [href]="address"
        [attr.aria-label]="'ATT&CK technique ' + technique().id + ', ' + technique().name + ' (opens in a new tab)'"
        >{{ technique().id }}</a
      >
    } @else {
      <span class="mono">{{ technique().id }}</span>
    }
  `,
})
export class TechniqueLink {
  readonly technique = input.required<MitreTechnique>();

  /** The address of the technique's page, or null when the id is not a technique id. */
  protected readonly url = computed(() => attackUrl(this.technique().id));
}
