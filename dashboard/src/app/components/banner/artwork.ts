import { Component } from '@angular/core';
import { ARTWORK, EMBLEM, EmblemLine } from './banner-text';

/** One dot of a picture: its column and its row, counted in dots from the top left corner. */
export interface Dot {
  x: number;
  y: number;
}

/** The first and the last of the 256 braille characters. */
const FIRST_BRAILLE = 0x2800;
const LAST_BRAILLE = 0x28ff;

/** A braille character is a cell of dots, this many wide and this many high. */
const CELL_WIDTH = 2;
const CELL_HEIGHT = 4;

/**
 * Where in its cell each of the eight dots of a braille character sits.
 *
 * The number of a braille character is 0x2800 plus one bit for every raised
 * dot. Bit 0 (worth 1) is the first entry of this list, bit 1 (worth 2) the
 * second, and so on. The first three bits go down the left column, the
 * next three down the right column, and the last two are the bottom row,
 * which was added to the alphabet later.
 */
const DOT_PLACES: Dot[] = [
  { x: 0, y: 0 },
  { x: 0, y: 1 },
  { x: 0, y: 2 },
  { x: 1, y: 0 },
  { x: 1, y: 1 },
  { x: 1, y: 2 },
  { x: 0, y: 3 },
  { x: 1, y: 3 },
];

/**
 * Return every raised dot of a picture made of braille characters.
 *
 * Each character of a line is one cell, two dots wide, and each line is
 * four dots high. A space, the empty braille character and any other
 * character raise no dot; they only take the room of one cell.
 */
export function dotsOf(picture: string): Dot[] {
  const dots: Dot[] = [];
  picture.split('\n').forEach((line, lineNumber) => {
    // Array.from splits a text into whole characters.
    Array.from(line).forEach((character, column) => {
      const code = character.codePointAt(0) ?? 0;
      if (code < FIRST_BRAILLE || code > LAST_BRAILLE) {
        return;
      }
      const raised = code - FIRST_BRAILLE;
      DOT_PLACES.forEach((place, bit) => {
        if ((raised & (1 << bit)) !== 0) {
          dots.push({ x: column * CELL_WIDTH + place.x, y: lineNumber * CELL_HEIGHT + place.y });
        }
      });
    });
  });
  return dots;
}

/**
 * Return the "d" of an SVG path that draws every dot.
 *
 * One dot is "M x y h0.01": go to its middle and draw a line so short that
 * only its round ends are seen (the style gives the line round ends and
 * its thickness). The whole picture is then a single path, not thousands
 * of circles. A dot at column 3 has its middle at 3.5, half a dot further.
 */
export function pathOf(dots: Dot[]): string {
  return dots.map((dot) => `M${dot.x + 0.5} ${dot.y + 0.5}h0.01`).join('');
}

/**
 * Return the viewBox that holds the dots and nothing around them: "left top width height".
 *
 * Every line of the artwork starts with empty cells (another picture may
 * have them at any edge); without this the drawing would sit off-centre
 * in its box. No dots give an empty box.
 */
export function viewBoxOf(dots: Dot[]): string {
  if (dots.length === 0) {
    return '0 0 0 0';
  }
  let left = dots[0].x;
  let right = dots[0].x;
  let top = dots[0].y;
  let bottom = dots[0].y;
  for (const dot of dots) {
    left = Math.min(left, dot.x);
    right = Math.max(right, dot.x);
    top = Math.min(top, dot.y);
    bottom = Math.max(bottom, dot.y);
  }
  return `${left} ${top} ${right - left + 1} ${bottom - top + 1}`;
}

/**
 * Say whether a dot belongs to the emblem.
 *
 * The cell of a dot is found by dividing: two dots to a column, four to a
 * line. What is left over of the division by four is the dot's row inside
 * its cell, 0 at the top. An entry of the emblem names a line, a range of
 * columns, and how many rows of that line belong, counted from the top.
 *
 * The drawing can be this exact, down to the single dot. A terminal cannot:
 * it colours whole characters (see emblem_characters in src/banner.py).
 */
export function isInEmblem(dot: Dot, emblem: EmblemLine[]): boolean {
  const column = Math.floor(dot.x / CELL_WIDTH);
  const line = Math.floor(dot.y / CELL_HEIGHT);
  const rowInCell = dot.y % CELL_HEIGHT;
  return emblem.some(
    ([emblemLine, first, last, rows]) =>
      line === emblemLine && column >= first && column <= last && rowInCell < rows,
  );
}

/** The dots of the artwork. The picture never changes, so they are worked out once. */
const ARTWORK_DOTS = dotsOf(ARTWORK);
const EMBLEM_DOTS = ARTWORK_DOTS.filter((dot) => isInEmblem(dot, EMBLEM));
const OTHER_DOTS = ARTWORK_DOTS.filter((dot) => !isInEmblem(dot, EMBLEM));

/**
 * The artwork of the tool, drawn dot by dot.
 *
 * In a terminal the braille characters are the picture. A browser would
 * take them from whatever font has them, and a space and a braille
 * character are rarely equally wide there, so the lines would not line up.
 * Drawing the dots themselves looks the same in every browser.
 *
 * The emblem is a path of its own, so the style sheet can give it another
 * colour than the rest. The picture is decoration: a screen reader skips it.
 */
@Component({
  selector: 'app-artwork',
  styleUrl: './artwork.css',
  template: `<svg class="artwork" [attr.viewBox]="viewBox" aria-hidden="true" focusable="false">
    <path class="picture" [attr.d]="picturePath" />
    <path class="emblem" [attr.d]="emblemPath" />
  </svg>`,
})
export class Artwork {
  protected readonly viewBox = viewBoxOf(ARTWORK_DOTS);
  protected readonly picturePath = pathOf(OTHER_DOTS);
  protected readonly emblemPath = pathOf(EMBLEM_DOTS);
}
