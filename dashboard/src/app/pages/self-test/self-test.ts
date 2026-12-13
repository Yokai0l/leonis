import { Component, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { ErrorBanner } from '../../components/error-banner/error-banner';
import { ApiError, ApiService } from '../../core/api.service';
import { SelfTestResult, SelfTestScenario } from '../../core/models';
import { caughtByText, framingText, selfTestSummaryText } from '../../core/wording';

/**
 * The Self-test screen: small made-up attacks, each built to slip past one rule,
 * run through the real rules by the API (GET /api/self-test).
 *
 * It shows what "python3 src/main.py --self-test" prints: the table, the
 * summary line, and how the attacks that got through did it.
 */
@Component({
  selector: 'app-self-test-page',
  imports: [ErrorBanner],
  styleUrl: './self-test.css',
  templateUrl: './self-test.html',
})
export class SelfTestPage {
  private readonly api = inject(ApiService);
  /** Ends a call that is still open when the user leaves the screen. */
  private readonly untilLeft = takeUntilDestroyed<SelfTestResult>();

  /** The result of the self-test. null until it has arrived. */
  protected readonly result = signal<SelfTestResult | null>(null);
  protected readonly error = signal('');
  /** What the page is waiting for, or "". */
  protected readonly status = signal('');

  /** The summary line: "13 caught, 5 almost, 5 missed". */
  protected readonly summary = computed(() => {
    const result = this.result();
    return result === null ? '' : selfTestSummaryText(result.summary);
  });

  /** The scenarios that were not caught. Their tricks are what the screen explains. */
  protected readonly gotThrough = computed(() =>
    (this.result()?.scenarios ?? []).filter((scenario) => scenario.verdict !== 'CAUGHT'),
  );

  /** The scenarios that tried to get an innocent address blamed. */
  protected readonly framing = computed(() =>
    (this.result()?.scenarios ?? []).filter((scenario) => scenario.framed_address !== null),
  );

  protected readonly caughtByText = caughtByText;
  protected readonly framingText = framingText;

  /** Run the self-test as soon as the page is made. */
  constructor() {
    this.load();
  }

  /** Ask the API to run the self-test and show its result. */
  protected load(): void {
    this.error.set('');
    this.status.set('Running the self-test ...');
    this.api
      .selfTest()
      .pipe(this.untilLeft)
      .subscribe({
        next: (result) => {
          this.result.set(result);
          this.status.set('');
        },
        error: (error: ApiError) => {
          this.error.set(error.message);
          this.status.set('');
        },
      });
  }

  /** The style class of a verdict: "caught", "almost" or "missed". The word itself is always shown too. */
  protected verdictClass(scenario: SelfTestScenario): string {
    return scenario.verdict.toLowerCase();
  }
}
