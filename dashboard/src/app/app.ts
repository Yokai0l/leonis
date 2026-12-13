import { Component, ElementRef, inject, signal, viewChild } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { NavigationEnd, Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { ApiService } from './core/api.service';
import { ReportStore } from './core/report.store';

/** What the footer says while the API does not answer. */
export const API_SILENT_TEXT = 'The API does not answer. A saved report can still be opened.';

/**
 * The frame around every screen: the name of the tool, the navigation, the
 * place where the router puts the current screen, and the footer.
 */
@Component({
  imports: [RouterLink, RouterLinkActive, RouterOutlet],
  selector: 'app-root',
  styleUrl: './app.css',
  templateUrl: './app.html',
  // Listeners on the whole window, for files dropped beside a drop zone (see ignoreStrayDrop).
  host: {
    '(window:dragover)': 'ignoreStrayDrop($event)',
    '(window:drop)': 'ignoreStrayDrop($event)',
  },
})
export class App {
  private readonly router = inject(Router);
  /** The navigation shows "Results" only while the store holds a report. */
  protected readonly store = inject(ReportStore);
  /** The <main> element of the template (marked there with #main). */
  private readonly main = viewChild.required<ElementRef<HTMLElement>>('main');
  /** Whether the first screen has been shown. See moveFocusAfterNavigation. */
  private firstScreenShown = false;
  /** What the footer says about the API: its version once it has answered, or that it does not answer. */
  protected readonly apiState = signal('');

  /** Ask the API whether it is there, and start listening for the end of every navigation. */
  constructor() {
    inject(ApiService)
      .health()
      .pipe(takeUntilDestroyed())
      .subscribe({
        next: (health) => this.apiState.set(`API version ${health.version}.`),
        error: () => this.apiState.set(API_SILENT_TEXT),
      });

    // takeUntilDestroyed ends the listening when this component goes away,
    // which only happens in the tests.
    this.router.events.pipe(takeUntilDestroyed()).subscribe((event) => {
      if (event instanceof NavigationEnd) {
        this.moveFocusAfterNavigation();
      }
    });
  }

  /**
   * Put the keyboard focus on the content after a change of screen.
   *
   * A browser does this by itself when it loads a new page. Here the page
   * never reloads, so without this the focus would stay on the link or
   * button that was pressed, and a screen reader would say nothing about
   * the new screen. The first screen is left alone: the browser has just
   * loaded the page and handles that itself.
   */
  private moveFocusAfterNavigation(): void {
    if (!this.firstScreenShown) {
      this.firstScreenShown = true;
      return;
    }
    this.main().nativeElement.focus();
  }

  /**
   * A file is being dragged over the page, or was dropped on it, beside a drop zone.
   *
   * A browser opens a dropped file in place of the page, and a loaded
   * report would be gone. Cancelling the event prevents that, and the
   * drop effect "none" shows the "not allowed" cursor. A drop zone cancels
   * the event itself (see components/file-drop); such an event is left alone.
   */
  protected ignoreStrayDrop(event: DragEvent): void {
    if (event.defaultPrevented) {
      return;
    }
    event.preventDefault();
    if (event.dataTransfer) {
      event.dataTransfer.dropEffect = 'none';
    }
  }

  /**
   * Jump over the navigation to the content (the "Skip to the content" link).
   *
   * The link is not followed the usual way: with the <base href="/"> of
   * index.html, "#main" would mean "the start page, at #main", and the
   * browser would leave the current screen.
   */
  protected skipToContent(event: Event): void {
    event.preventDefault();
    this.main().nativeElement.focus();
  }
}
