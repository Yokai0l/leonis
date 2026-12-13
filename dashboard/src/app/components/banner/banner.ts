import { Component } from '@angular/core';
import { Artwork } from './artwork';
import { CAPTION } from './banner-text';
import { LargeName } from './large-name';

/** What a screen reader says for the whole banner: the name as a word, and the caption. */
export const BANNER_LABEL = `Leonis, ${CAPTION}`;

/**
 * The banner of the tool, as the command line shows it in a terminal: the
 * artwork, the name in large letters and the caption.
 *
 * It looks like a piece of a terminal on purpose: a dark panel in the light
 * and in the dark look of the page, the artwork in blue, the emblem in
 * yellow. Both pictures are drawn as shapes from the terminal's text (see
 * artwork.ts and large-name.ts), so they look the same in every browser.
 *
 * To a screen reader the banner is one picture with the name BANNER_LABEL.
 */
@Component({
  selector: 'app-banner',
  imports: [Artwork, LargeName],
  styleUrl: './banner.css',
  templateUrl: './banner.html',
})
export class Banner {
  protected readonly label = BANNER_LABEL;
  protected readonly caption = CAPTION;
}
