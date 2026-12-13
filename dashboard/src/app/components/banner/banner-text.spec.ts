import {
  captionOfTheCommandLine,
  emblemOfTheCommandLine,
  pictureOfTheCommandLine,
} from '../../../testing/banner-source';
import { ARTWORK, CAPTION, EMBLEM, NAME_IN_LARGE_LETTERS } from './banner-text';

describe("the dashboard's copy of the banner", () => {
  it('has the artwork of the command line', () => {
    expect(ARTWORK).toBe(pictureOfTheCommandLine('ARTWORK'));
  });

  it('has the large letters of the command line', () => {
    expect(NAME_IN_LARGE_LETTERS).toBe(pictureOfTheCommandLine('NAME_IN_LARGE_LETTERS'));
  });

  it('has the caption of the command line', () => {
    expect(CAPTION).toBe(captionOfTheCommandLine());
  });

  it('has the emblem of the command line', () => {
    const emblem = emblemOfTheCommandLine();
    expect(emblem.length).toBeGreaterThan(0);
    expect(EMBLEM).toEqual(emblem);
  });

  it('holds an artwork of braille characters and spaces, where no line ends with a space', () => {
    for (const line of ARTWORK.split('\n')) {
      expect(line).toBe(line.trimEnd());
      for (const character of line) {
        const code = character.codePointAt(0) ?? 0;
        expect(character === ' ' || (code >= 0x2800 && code <= 0x28ff), `"${character}"`).toBe(true);
      }
    }
  });

  it('places every line of the emblem on drawn cells inside the artwork', () => {
    const lines = ARTWORK.split('\n');
    for (const [line, first, last] of EMBLEM) {
      const cells = Array.from(lines[line]);
      expect(first).toBeLessThanOrEqual(last);
      expect(last).toBeLessThan(cells.length);
      expect(cells[first]).not.toBe(' ');
      expect(cells[last]).not.toBe(' ');
    }
  });
});
