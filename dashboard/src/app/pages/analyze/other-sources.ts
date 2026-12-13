import { Component, input, output } from '@angular/core';
import { SampleEntry } from '../../core/models';

/**
 * The two ways to a report that need no upload: a built-in demo log, and a report saved earlier.
 *
 * This component only draws the buttons and says which one was pressed.
 * The Analyze page does the work.
 */
@Component({
  selector: 'app-other-sources',
  styleUrl: './other-sources.css',
  templateUrl: './other-sources.html',
})
export class OtherSources {
  /** The demo logs of the API (GET /api/rules). */
  readonly samples = input.required<SampleEntry[]>();
  /** Whether the page is waiting for the API: the demo buttons are then switched off. */
  readonly busy = input(false);
  /** A demo log was chosen. */
  readonly demo = output<SampleEntry>();
  /** A file was chosen to be opened as a saved report. */
  readonly savedReport = output<File>();

  /** The file dialog was closed with a file: pass it on. */
  protected onPicked(picker: HTMLInputElement): void {
    const file = picker.files?.item(0) ?? null;
    // Emptied, so that choosing the same file again is noticed as a change.
    picker.value = '';
    if (file !== null) {
      this.savedReport.emit(file);
    }
  }
}
