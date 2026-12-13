import { Component, computed, input, signal } from '@angular/core';
import { SweepOfRule, SweepStep } from '../../core/models';

/** The chart shows at most this many thresholds at first, as the table of the text report does (reporting.SWEEP_COLUMNS). */
export const SWEEP_COLUMNS = 12;

/**
 * Return the steps of a sweep that are shown at first: all of them, or SWEEP_COLUMNS around the current threshold.
 *
 * A sweep can have up to 50 steps. Shown all at once they would fill several
 * rows, most of them far from the threshold in use. So the current one is
 * put in the middle where it can be; near the ends of the list the window is
 * moved so that it stays SWEEP_COLUMNS wide. This mirrors reporting.visible_steps.
 */
export function visibleSteps(steps: SweepStep[], current: number): SweepStep[] {
  if (steps.length <= SWEEP_COLUMNS) {
    return steps;
  }
  let currentPosition = 0;
  steps.forEach((step, position) => {
    if (step.threshold === current) {
      currentPosition = position;
    }
  });
  let start = currentPosition - SWEEP_COLUMNS / 2;
  start = Math.min(start, steps.length - SWEEP_COLUMNS);
  start = Math.max(start, 0);
  return steps.slice(start, start + SWEEP_COLUMNS);
}

/**
 * Return the height of each bar, in percent of the tallest one.
 *
 * The tallest bar is 100, a count of 0 is 0, and the others lie between in
 * proportion. When nothing is flagged at any threshold, every bar is 0
 * (there is no tallest one to measure against). No steps give no bars.
 */
export function barHeights(steps: SweepStep[]): number[] {
  let tallest = 0;
  for (const step of steps) {
    tallest = Math.max(tallest, step.flagged);
  }
  if (tallest === 0) {
    return steps.map(() => 0);
  }
  return steps.map((step) => (step.flagged / tallest) * 100);
}

/** One bar of the chart. */
interface Bar {
  threshold: number;
  flagged: number;
  /** The height in percent of the tallest bar that is shown. */
  height: number;
  /** Whether this is the threshold the analysis ran with. */
  current: boolean;
}

/**
 * The sweep of one rule as a small bar chart: one bar per threshold, as tall as
 * the number of sources (or accounts) the rule would flag at it.
 *
 * Both numbers are written at every bar, so nothing has to be hovered or
 * guessed from a height. The current threshold is marked three ways: the
 * accent colour, bold, and the "*" the text report uses. The bars are plain
 * boxes sized with CSS: no chart library. Bars that do not fit next to each
 * other go on in a second row, so no threshold is ever out of sight.
 */
@Component({
  selector: 'app-sweep-chart',
  styleUrl: './sweep-chart.css',
  templateUrl: './sweep-chart.html',
})
export class SweepChart {
  /** The name of the rule. */
  readonly rule = input.required<string>();
  readonly sweep = input.required<SweepOfRule>();

  /** Whether the user asked for every step of a long sweep. */
  protected readonly showAll = signal(false);

  /** The steps that are drawn. */
  private readonly shownSteps = computed(() => {
    const sweep = this.sweep();
    return this.showAll() ? sweep.steps : visibleSteps(sweep.steps, sweep.current);
  });

  /** Whether the sweep has more steps than are drawn at first, so that there is a choice to offer. */
  protected readonly isLong = computed(() => this.sweep().steps.length > SWEEP_COLUMNS);

  protected readonly bars = computed<Bar[]>(() => {
    const steps = this.shownSteps();
    // The heights are measured against the tallest bar that is drawn. Measured
    // against a threshold of 1 that is out of sight, the others would all be slivers.
    const heights = barHeights(steps);
    return steps.map((step, index) => ({
      threshold: step.threshold,
      flagged: step.flagged,
      height: heights[index],
      current: step.threshold === this.sweep().current,
    }));
  });
}
