import { Component, input, model, signal } from '@angular/core';
import { formatBytes } from '../../core/wording';

/** Counts the file-drop zones on the page, so that each gets ids of its own for its labels. */
let zonesMade = 0;

/**
 * Say why a file of this size is not taken, or "" when it is fine.
 *
 * maxBytes is the limit of the API (GET /api/rules), or null while it is
 * not known. A file of exactly the limit is accepted, as the API accepts it.
 */
export function sizeRefusal(size: number, maxBytes: number | null): string {
  if (maxBytes !== null && size > maxBytes) {
    return `This file is larger than the limit of ${formatBytes(maxBytes)}.`;
  }
  return '';
}

/**
 * A place to drop one file, which is also a button that opens the file dialog.
 *
 * It shows the name and the size of the chosen file and refuses a file over
 * the limit before anything is sent.
 */
@Component({
  selector: 'app-file-drop',
  styleUrl: './file-drop.css',
  templateUrl: './file-drop.html',
})
export class FileDrop {
  /** What the file is, for example "Log file". */
  readonly label = input.required<string>();
  /** One sentence under the label, for example which kinds of file are read. */
  readonly hint = input('');
  /** The largest file that is taken, in bytes. null for no limit. */
  readonly maxBytes = input<number | null>(null);
  /** The chosen file, or null. The page reads it and can set it back to null. */
  readonly file = model<File | null>(null);

  /** Why the last file was not taken, or "". */
  protected readonly refusal = signal('');
  /** Whether a file is being dragged over the zone right now. */
  protected readonly dragging = signal(false);
  /** The start of the ids of this zone's elements. */
  protected readonly id = `file-drop-${++zonesMade}`;

  /** Write the size of a file for people. */
  protected sizeText(file: File): string {
    return formatBytes(file.size);
  }

  /** Take a file, or refuse it when it is over the limit. */
  take(file: File): void {
    const refusal = sizeRefusal(file.size, this.maxBytes());
    this.refusal.set(refusal);
    this.file.set(refusal === '' ? file : null);
  }

  /** Forget the chosen file ("Remove"). */
  protected remove(): void {
    this.refusal.set('');
    this.file.set(null);
  }

  /** The file dialog was closed with a file. */
  protected onPicked(picker: HTMLInputElement): void {
    const file = picker.files?.item(0) ?? null;
    if (file !== null) {
      this.take(file);
    }
    // Emptied, so that choosing the same file again is noticed as a change.
    picker.value = '';
  }

  /**
   * Something is dragged over the zone.
   *
   * A browser only allows a drop where "dragover" was cancelled; without
   * preventDefault it would open the dropped file in place of the page.
   */
  protected onDragOver(event: DragEvent): void {
    event.preventDefault();
    this.dragging.set(true);
  }

  /** Files were dropped on the zone: the first one is taken. */
  protected onDrop(event: DragEvent): void {
    event.preventDefault();
    this.dragging.set(false);
    const file = event.dataTransfer?.files.item(0) ?? null;
    if (file !== null) {
      this.take(file);
    }
  }
}
