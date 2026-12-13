import { Component, computed, input, model } from '@angular/core';
import { FormControl, ReactiveFormsModule } from '@angular/forms';
import { Thresholds } from '../../core/models';
import { ThresholdInfo, thresholdInfo } from '../../core/threshold-info';
import { AnalyzeForm, changedThresholds, resetThresholds, thresholdErrorText } from '../../core/thresholds-form';
import { plural } from '../../core/wording';

/**
 * The "Thresholds" panel of the Analyze screen: one number field per threshold.
 *
 * It is closed at first. The fields belong to the form of the page (see
 * core/thresholds-form.ts); this component only draws them.
 */
@Component({
  selector: 'app-threshold-panel',
  imports: [ReactiveFormsModule],
  styleUrl: './threshold-panel.css',
  templateUrl: './threshold-panel.html',
})
export class ThresholdPanel {
  /** The form of the page. Its "thresholds" part holds one field per threshold. */
  readonly form = input.required<AnalyzeForm>();
  /** The default of every threshold, as GET /api/rules sends them. */
  readonly defaults = input.required<Thresholds>();
  /** Whether the panel is open. The page opens it when a threshold is at fault. */
  readonly open = model(false);

  /** The thresholds to show, in the API's order, each with its label and hint. */
  protected readonly fields = computed(() => Object.keys(this.defaults()).map(thresholdInfo));

  /** Return the form field of one threshold. */
  protected control(name: string): FormControl<string> {
    return this.form().controls.thresholds.controls[name];
  }

  /** Return the sentence under a field that holds something it does not accept. */
  protected errorText(field: ThresholdInfo): string {
    return thresholdErrorText(field.smallest);
  }

  /** Say next to the title how many thresholds were changed, so that it shows while the panel is closed. */
  protected changedText(): string {
    const changed = changedThresholds(this.form(), this.defaults());
    if (changed === 0) {
      return 'all at their defaults';
    }
    return `${plural(changed, 'threshold')} changed`;
  }

  /** Put every threshold back to its default. */
  protected reset(): void {
    resetThresholds(this.form(), this.defaults());
  }

  /** The user opened or closed the panel: remember it. */
  protected onToggle(event: Event): void {
    this.open.set((event.target as HTMLDetailsElement).open);
  }
}
