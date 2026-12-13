import { Component } from '@angular/core';
import { NAME_IN_LARGE_LETTERS } from './banner-text';

/** A point inside one character cell. A cell is 1 wide and 2 high, as in a terminal. */
type Point = [x: number, y: number];

/** The character that fills its whole cell. The letters are built from it. */
const FULL_BLOCK = '█';

/** Half the distance between the two lines of a double line. */
const HALF_GAP = 0.17;

/** Where the two lines of a double line run: left and right of the middle (0.5), above and below it (1). */
const LEFT = 0.5 - HALF_GAP;
const RIGHT = 0.5 + HALF_GAP;
const UPPER = 1 - HALF_GAP;
const LOWER = 1 + HALF_GAP;

/**
 * The six double-line characters that draw the shadow of the letters, each
 * as the two lines it is made of. A line is a list of points inside the
 * cell: (0, 0) is the top left corner and (1, 2) the bottom right one.
 *
 * A corner has an outer line, which takes the wide way round the bend, and
 * an inner one. "╔" for example comes up from the bottom and leaves to the
 * right: its outer line goes up on the left and turns right above the
 * middle; its inner line goes up on the right and turns right below it.
 */
const DOUBLE_LINES: Record<string, Point[][]> = {
  '║': [
    [[LEFT, 0], [LEFT, 2]],
    [[RIGHT, 0], [RIGHT, 2]],
  ],
  '═': [
    [[0, UPPER], [1, UPPER]],
    [[0, LOWER], [1, LOWER]],
  ],
  '╔': [
    [[LEFT, 2], [LEFT, UPPER], [1, UPPER]],
    [[RIGHT, 2], [RIGHT, LOWER], [1, LOWER]],
  ],
  '╗': [
    [[RIGHT, 2], [RIGHT, UPPER], [0, UPPER]],
    [[LEFT, 2], [LEFT, LOWER], [0, LOWER]],
  ],
  '╚': [
    [[LEFT, 0], [LEFT, LOWER], [1, LOWER]],
    [[RIGHT, 0], [RIGHT, UPPER], [1, UPPER]],
  ],
  '╝': [
    [[RIGHT, 0], [RIGHT, LOWER], [0, LOWER]],
    [[LEFT, 0], [LEFT, UPPER], [0, UPPER]],
  ],
};

/** Call `use` for every character of a text made of lines, with the column and the top of its cell. */
function forEachCell(text: string, use: (character: string, left: number, top: number) => void): void {
  text.split('\n').forEach((line, lineNumber) => {
    Array.from(line).forEach((character, column) => {
      use(character, column, lineNumber * 2);
    });
  });
}

/**
 * Return the "d" of an SVG path that fills the cell of every full block of a text.
 *
 * One cell is "M left top h1 v2 h-1 z": a rectangle 1 wide and 2 high.
 * All of them are one path, so blocks that touch are filled as one shape
 * and no thin gap shows between them.
 */
export function blocksPathOf(text: string): string {
  let path = '';
  forEachCell(text, (character, left, top) => {
    if (character === FULL_BLOCK) {
      path += `M${left} ${top}h1v2h-1z`;
    }
  });
  return path;
}

/** Round a coordinate to two decimal places, so 0.5 - 0.17 is written 0.33 and not 0.32999999999999996. */
function rounded(value: number): number {
  return Math.round(value * 100) / 100;
}

/**
 * Return the "d" of an SVG path that draws every double-line character of a text.
 *
 * Each of its two lines becomes "M x y L x y ...", moved to the place of
 * the character's cell. Any other character draws nothing.
 */
export function linesPathOf(text: string): string {
  let path = '';
  forEachCell(text, (character, left, top) => {
    for (const line of DOUBLE_LINES[character] ?? []) {
      path += line
        .map(([x, y], position) => `${position === 0 ? 'M' : 'L'}${rounded(left + x)} ${rounded(top + y)}`)
        .join('');
    }
  });
  return path;
}

/** Return the viewBox of a text of character cells: as wide as its longest line, two units high per line. */
export function cellsViewBoxOf(text: string): string {
  const lines = text.split('\n');
  let width = 0;
  for (const line of lines) {
    width = Math.max(width, Array.from(line).length);
  }
  return `0 0 ${width} ${lines.length * 2}`;
}

/** The letters without the line break at their end, which would count as one more, empty line. */
const LETTERS = NAME_IN_LARGE_LETTERS.trimEnd();

/**
 * The name of the tool in large letters, drawn as shapes.
 *
 * In a terminal the letters are text: full blocks, and double lines for
 * their shadow. Shown as text in a browser, thin gaps appear between the
 * lines of blocks, because a font's block is rarely exactly as high as a
 * line. So each block is drawn as a filled rectangle and each double line
 * as two thin lines, which looks the same in every browser.
 *
 * It is decoration: a screen reader skips it (the banner around it carries the name).
 */
@Component({
  selector: 'app-large-name',
  styleUrl: './large-name.css',
  template: `<svg class="large-name" [attr.viewBox]="viewBox" aria-hidden="true" focusable="false">
    <path class="blocks" [attr.d]="blocksPath" />
    <path class="lines" [attr.d]="linesPath" />
  </svg>`,
})
export class LargeName {
  protected readonly viewBox = cellsViewBoxOf(LETTERS);
  protected readonly blocksPath = blocksPathOf(LETTERS);
  protected readonly linesPath = linesPathOf(LETTERS);
}
