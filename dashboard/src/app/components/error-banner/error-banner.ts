import { Component, input } from '@angular/core';

/**
 * One line that says what went wrong. It shows nothing while there is no message.
 *
 * role="alert" makes a screen reader say the line when it appears. The
 * message is shown as text, whatever it holds: an error of the API can
 * repeat something the user typed.
 */
@Component({
  selector: 'app-error-banner',
  template: `
    @if (message()) {
      <p class="notice notice-error" role="alert">{{ message() }}</p>
    }
  `,
})
export class ErrorBanner {
  /** The line to show, or "" for none. */
  readonly message = input('');
}
