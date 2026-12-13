import { TestBed } from '@angular/core/testing';
import { NAME_IN_LARGE_LETTERS } from './banner-text';
import { blocksPathOf, cellsViewBoxOf, LargeName, linesPathOf } from './large-name';

/** Count how often a character stands in a text. */
function count(text: string, character: string): number {
  return Array.from(text).filter((candidate) => candidate === character).length;
}

describe('drawing full blocks', () => {
  it('fills the cell of each block: 1 wide, 2 high, two units down per line', () => {
    expect(blocksPathOf('')).toBe('');
    expect(blocksPathOf('█')).toBe('M0 0h1v2h-1z');
    expect(blocksPathOf(' █')).toBe('M1 0h1v2h-1z');
    expect(blocksPathOf('██\n █')).toBe('M0 0h1v2h-1zM1 0h1v2h-1zM1 2h1v2h-1z');
  });

  it('draws nothing for any other character', () => {
    expect(blocksPathOf('abc ║═╔╗╚╝\n  ')).toBe('');
  });
});

describe('drawing double lines', () => {
  it('draws a standing and a lying double line as two straight lines through the whole cell', () => {
    expect(linesPathOf('║')).toBe('M0.33 0L0.33 2M0.67 0L0.67 2');
    expect(linesPathOf('═')).toBe('M0 0.83L1 0.83M0 1.17L1 1.17');
  });

  it('draws a corner as an outer and an inner line that both turn once', () => {
    // Comes up from the bottom and leaves to the right.
    expect(linesPathOf('╔')).toBe('M0.33 2L0.33 0.83L1 0.83M0.67 2L0.67 1.17L1 1.17');
    // Comes down from the top and leaves to the left.
    expect(linesPathOf('╝')).toBe('M0.67 0L0.67 1.17L0 1.17M0.33 0L0.33 0.83L0 0.83');
    // Comes up from the bottom and leaves to the left.
    expect(linesPathOf('╗')).toBe('M0.67 2L0.67 0.83L0 0.83M0.33 2L0.33 1.17L0 1.17');
    // Comes down from the top and leaves to the right.
    expect(linesPathOf('╚')).toBe('M0.33 0L0.33 1.17L1 1.17M0.67 0L0.67 0.83L1 0.83');
  });

  it('lets the lines of neighbouring characters meet at the edge of their cells', () => {
    // "╔═" side by side: the upper line of the corner ends at x 1, where the upper line of "═" starts.
    const path = linesPathOf('╔═');
    expect(path).toContain('L1 0.83');
    expect(path).toContain('M1 0.83L2 0.83');
    // "║" above "╚": both lines of the upper cell end at y 2, where the lower cell starts them.
    const column = linesPathOf('║\n╚');
    expect(column).toContain('M0.33 0L0.33 2');
    expect(column).toContain('M0.33 2L0.33 3.17L1 3.17');
    expect(column).toContain('M0.67 0L0.67 2');
    expect(column).toContain('M0.67 2L0.67 2.83L1 2.83');
  });

  it('moves a character to its cell and draws nothing for blocks, spaces and letters', () => {
    expect(linesPathOf(' ║')).toBe('M1.33 0L1.33 2M1.67 0L1.67 2');
    expect(linesPathOf('\n║')).toBe('M0.33 2L0.33 4M0.67 2L0.67 4');
    expect(linesPathOf('█ a')).toBe('');
  });
});

describe('the box of a text of cells', () => {
  it('is as wide as the longest line and two units high per line', () => {
    expect(cellsViewBoxOf('█')).toBe('0 0 1 2');
    expect(cellsViewBoxOf('██\n█')).toBe('0 0 2 4');
    expect(cellsViewBoxOf('█\n███\n')).toBe('0 0 3 6');
  });
});

describe('the name in large letters', () => {
  it('uses only characters that can be drawn: the block, the six double lines and the space', () => {
    for (const character of NAME_IN_LARGE_LETTERS) {
      expect('█║═╔╗╚╝ \n').toContain(character);
    }
  });

  it('is drawn with one rectangle per block and two lines per double-line character, hidden from a screen reader', async () => {
    const fixture = TestBed.createComponent(LargeName);
    await fixture.whenStable();
    const drawing = (fixture.nativeElement as HTMLElement).querySelector('svg');

    expect(drawing?.getAttribute('aria-hidden')).toBe('true');
    // 46 characters wide and 6 lines high.
    expect(drawing?.getAttribute('viewBox')).toBe('0 0 46 12');

    const blocks = drawing?.querySelector('path.blocks')?.getAttribute('d') ?? '';
    expect(blocks.split('M').length - 1).toBe(count(NAME_IN_LARGE_LETTERS, '█'));

    const lines = drawing?.querySelector('path.lines')?.getAttribute('d') ?? '';
    let doubleLineCharacters = 0;
    for (const character of '║═╔╗╚╝') {
      doubleLineCharacters += count(NAME_IN_LARGE_LETTERS, character);
    }
    expect(lines.split('M').length - 1).toBe(doubleLineCharacters * 2);
  });
});
