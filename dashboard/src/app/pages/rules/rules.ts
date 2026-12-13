import { Component, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { ErrorBanner } from '../../components/error-banner/error-banner';
import { TechniqueLink } from '../../components/technique-link/technique-link';
import { ApiError, ApiService } from '../../core/api.service';
import { MitreTechnique, RulesAnswer } from '../../core/models';
import { LOG_LIMITS, ruleInfo } from '../../core/rule-info';
import { thresholdInfo } from '../../core/threshold-info';

/** One row of the table: a rule with everything that is shown about it. */
interface RuleRow {
  name: string;
  mitre: MitreTechnique | null;
  /** The thresholds that drive the rule: a label for people and the default the API named. */
  thresholds: { label: string; value: number }[];
  /** What the rule looks for, or "" for a rule this dashboard has no sentence for. */
  looksFor: string;
}

/**
 * The Rules screen: every rule of the engine with its ATT&CK label, its
 * threshold and a sentence on what it looks for.
 *
 * The rules, their order, the labels and the default numbers come from the
 * API (GET /api/rules). Only the sentences and the link from a rule to its
 * thresholds are the dashboard's own (core/rule-info.ts).
 */
@Component({
  selector: 'app-rules-page',
  imports: [ErrorBanner, TechniqueLink],
  styleUrl: './rules.css',
  templateUrl: './rules.html',
})
export class RulesPage {
  private readonly api = inject(ApiService);
  /** Ends a call that is still open when the user leaves the screen. */
  private readonly untilLeft = takeUntilDestroyed<RulesAnswer>();

  /** The answer of the API. null until it has arrived. */
  protected readonly answer = signal<RulesAnswer | null>(null);
  protected readonly error = signal('');
  /** What the page is waiting for, or "". */
  protected readonly status = signal('');
  protected readonly limits = LOG_LIMITS;

  /** The rows of the table, in the engine's own rule order. */
  protected readonly rows = computed<RuleRow[]>(() => {
    const answer = this.answer();
    if (answer === null) {
      return [];
    }
    return answer.rules.map((rule) => {
      const info = ruleInfo(rule.name);
      const thresholds = [];
      for (const name of info?.thresholds ?? []) {
        // A threshold the API does not name is left out: its number is the API's to give.
        if (name in answer.thresholds) {
          thresholds.push({ label: thresholdInfo(name).label, value: answer.thresholds[name] });
        }
      }
      return { name: rule.name, mitre: rule.mitre, thresholds, looksFor: info?.looksFor ?? '' };
    });
  });

  /** The default time window in minutes, or null when the API names none. */
  protected readonly timeWindow = computed(() => this.answer()?.thresholds['time_window_minutes'] ?? null);

  /** Ask the API for its rules as soon as the page is made. */
  constructor() {
    this.load();
  }

  /** Load what GET /api/rules answers. */
  protected load(): void {
    this.error.set('');
    this.status.set('Asking the API for its rules ...');
    this.api
      .rules()
      .pipe(this.untilLeft)
      .subscribe({
        next: (answer) => {
          this.answer.set(answer);
          this.status.set('');
        },
        error: (error: ApiError) => {
          this.error.set(error.message);
          this.status.set('');
        },
      });
  }
}
