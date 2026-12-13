import { TestBed } from '@angular/core/testing';
import { Artwork, Dot, dotsOf, isInEmblem, pathOf, viewBoxOf } from './artwork';
import { ARTWORK, EMBLEM, EmblemLine } from './banner-text';

/** Count the raised dots of a picture straight from the numbers of its characters. */
function raisedBits(picture: string): number {
  let count = 0;
  for (const character of picture) {
    const code = character.codePointAt(0) ?? 0;
    if (code >= 0x2800 && code <= 0x28ff) {
      for (let bit = 0; bit < 8; bit++) {
        if (((code - 0x2800) & (1 << bit)) !== 0) {
          count++;
        }
      }
    }
  }
  return count;
}

/**
 * Count the raised dots of the emblem straight from the text: for each of its lines, the dots in
 * the rows that belong to it. The bits of a braille character's four rows of dots, from the top,
 * are 0x09, 0x12, 0x24 and 0xc0.
 */
function emblemDotsOfTheText(): number {
  const bitsOfRows = [0x09, 0x12, 0x24, 0xc0];
  const lines = ARTWORK.split('\n');
  let count = 0;
  for (const [line, first, last, rows] of EMBLEM) {
    for (const character of Array.from(lines[line]).slice(first, last + 1)) {
      const raised = (character.codePointAt(0) ?? 0) - 0x2800;
      for (const bitsOfRow of bitsOfRows.slice(0, rows)) {
        count += raisedBits(String.fromCodePoint(0x2800 + (raised & bitsOfRow)));
      }
    }
  }
  return count;
}

/** Count the dots a path draws: each starts with "M". */
function dotsDrawn(path: string): number {
  return path.split('M').length - 1;
}

describe('reading the dots of braille characters', () => {
  it('finds no dot in nothing, in spaces, in the empty braille character and in other text', () => {
    for (const picture of ['', ' ', '   \n  ', '\u2800', '\u2800\u2800\n\u2800', 'abc', '=== 12']) {
      expect(dotsOf(picture), JSON.stringify(picture)).toEqual([]);
    }
  });

  it('puts each of the eight dots of a cell in its place', () => {
    const places: [string, Dot][] = [
      ['\u2801', { x: 0, y: 0 }],
      ['\u2802', { x: 0, y: 1 }],
      ['\u2804', { x: 0, y: 2 }],
      ['\u2808', { x: 1, y: 0 }],
      ['\u2810', { x: 1, y: 1 }],
      ['\u2820', { x: 1, y: 2 }],
      ['\u2840', { x: 0, y: 3 }],
      ['\u2880', { x: 1, y: 3 }],
    ];
    for (const [character, place] of places) {
      expect(dotsOf(character), character).toEqual([place]);
    }
  });

  it('reads a full cell as eight dots, two wide and four high', () => {
    const dots = dotsOf('\u28ff');
    expect(dots.length).toBe(8);
    expect(new Set(dots.map((dot) => `${dot.x},${dot.y}`)).size).toBe(8);
    expect(viewBoxOf(dots)).toBe('0 0 2 4');
  });

  it('moves the next character two dots to the right and the next line four dots down', () => {
    expect(dotsOf('\u2801\u2801')).toEqual([{ x: 0, y: 0 }, { x: 2, y: 0 }]);
    expect(dotsOf('\u2801\n\u2801')).toEqual([{ x: 0, y: 0 }, { x: 0, y: 4 }]);
    // A space, the empty braille character and a letter each take the room of one cell.
    expect(dotsOf(' \u2801')).toEqual([{ x: 2, y: 0 }]);
    expect(dotsOf('\u2800\u2801')).toEqual([{ x: 2, y: 0 }]);
    expect(dotsOf('ab\u2801')).toEqual([{ x: 4, y: 0 }]);
    expect(dotsOf('\n\n \u2880')).toEqual([{ x: 3, y: 11 }]);
  });
});

describe('the path and the box of a set of dots', () => {
  it('draws one very short line in the middle of each dot', () => {
    expect(pathOf([])).toBe('');
    expect(pathOf([{ x: 0, y: 0 }])).toBe('M0.5 0.5h0.01');
    expect(pathOf([{ x: 0, y: 0 }, { x: 3, y: 2 }])).toBe('M0.5 0.5h0.01M3.5 2.5h0.01');
  });

  it('makes the box as small as the dots allow', () => {
    expect(viewBoxOf([])).toBe('0 0 0 0');
    expect(viewBoxOf([{ x: 5, y: 7 }])).toBe('5 7 1 1');
    expect(viewBoxOf([{ x: 9, y: 2 }, { x: 4, y: 6 }, { x: 6, y: 0 }])).toBe('4 0 6 7');
  });
});

describe('telling the dots of an emblem from the others', () => {
  it('goes by the cell of a dot: two dots to a column, four to a line', () => {
    // An emblem of one whole cell: line 2, column 3. Its dots are x 6 to 7 and y 8 to 11.
    const emblem: EmblemLine[] = [[2, 3, 3, 4]];
    for (const x of [6, 7]) {
      for (const y of [8, 9, 10, 11]) {
        expect(isInEmblem({ x, y }, emblem), `${x},${y}`).toBe(true);
      }
    }
    for (const dot of [{ x: 5, y: 8 }, { x: 8, y: 8 }, { x: 6, y: 7 }, { x: 6, y: 12 }]) {
      expect(isInEmblem(dot, emblem), `${dot.x},${dot.y}`).toBe(false);
    }
  });

  it('takes the first and the last column of a line, and every line of the list', () => {
    const emblem: EmblemLine[] = [
      [0, 1, 2, 4],
      [1, 0, 0, 4],
    ];
    expect(isInEmblem({ x: 2, y: 0 }, emblem)).toBe(true);
    expect(isInEmblem({ x: 5, y: 3 }, emblem)).toBe(true);
    expect(isInEmblem({ x: 6, y: 0 }, emblem)).toBe(false);
    expect(isInEmblem({ x: 0, y: 4 }, emblem)).toBe(true);
    expect(isInEmblem({ x: 2, y: 4 }, emblem)).toBe(false);
    expect(isInEmblem({ x: 0, y: 0 }, [])).toBe(false);
  });
});

describe('an emblem that ends in the middle of a line', () => {
  it('takes only the rows of dots that belong to it, counted from the top of the line', () => {
    // Line 6 starts at y 24. With 2 rows, y 24 and 25 belong and y 26 and 27 do not.
    const emblem: EmblemLine[] = [[6, 0, 0, 2]];
    expect(isInEmblem({ x: 0, y: 24 }, emblem)).toBe(true);
    expect(isInEmblem({ x: 1, y: 25 }, emblem)).toBe(true);
    expect(isInEmblem({ x: 0, y: 26 }, emblem)).toBe(false);
    expect(isInEmblem({ x: 1, y: 27 }, emblem)).toBe(false);
    // 0 rows take nothing, 4 rows the whole line.
    expect(isInEmblem({ x: 0, y: 24 }, [[6, 0, 0, 0]])).toBe(false);
    expect(isInEmblem({ x: 0, y: 27 }, [[6, 0, 0, 4]])).toBe(true);
  });

  it('takes the first character under the lion and one single dot of the next, and leaves the jacket', () => {
    expect(EMBLEM).toEqual([
      [22, 54, 58, 4],
      [23, 53, 58, 4],
      [24, 55, 55, 4],
      [24, 56, 56, 1],
    ]);
    // Line 24 starts at y 96. Column 55 is dots x 110 and 111; columns 56 to 58 are x 112 to 117.
    const line24 = dotsOf(ARTWORK).filter((dot) => Math.floor(dot.y / 4) === 24);
    const first = line24.filter((dot) => dot.x >= 110 && dot.x <= 111);
    const behind = line24.filter((dot) => dot.x >= 112 && dot.x <= 117);
    expect(first.length).toBe(5);
    expect(first.every((dot) => isInEmblem(dot, EMBLEM))).toBe(true);
    // Of the dots behind, exactly one is the emblem's: the top left dot of column 56,
    // which stands directly to the right of the four dots at the top of column 55.
    expect(behind.filter((dot) => isInEmblem(dot, EMBLEM))).toEqual([{ x: 112, y: 96 }]);
    expect(behind.length).toBeGreaterThan(1);
  });
});

describe('the drawing of the artwork', () => {
  it('has one dot for every raised dot of the text, the emblem in a path of its own', async () => {
    const fixture = TestBed.createComponent(Artwork);
    await fixture.whenStable();
    const drawing = (fixture.nativeElement as HTMLElement).querySelector('svg');

    expect(drawing?.getAttribute('viewBox')).toBe(viewBoxOf(dotsOf(ARTWORK)));
    const picture = drawing?.querySelector('path.picture')?.getAttribute('d') ?? '';
    const emblem = drawing?.querySelector('path.emblem')?.getAttribute('d') ?? '';

    expect(dotsDrawn(emblem)).toBe(emblemDotsOfTheText());
    expect(dotsDrawn(emblem)).toBeGreaterThan(0);
    expect(dotsDrawn(picture) + dotsDrawn(emblem)).toBe(raisedBits(ARTWORK));
  });

  it('is hidden from a screen reader', async () => {
    const fixture = TestBed.createComponent(Artwork);
    await fixture.whenStable();
    const drawing = (fixture.nativeElement as HTMLElement).querySelector('svg');
    expect(drawing?.getAttribute('aria-hidden')).toBe('true');
  });
});
