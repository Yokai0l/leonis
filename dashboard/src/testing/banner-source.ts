/*
  The banner as the command line holds it (leonis/src/banner.py), for the tests.

  The dashboard has a copy of the banner's texts (components/banner/banner-text.ts).
  Reading the Python file here lets a test compare the copy with the original.
*/

import { readFileSync } from 'node:fs';

/** The file, seen from dashboard/, which is where "ng test" runs. */
const BANNER_MODULE = '../src/banner.py';

/** Return the text that stands between `NAME = """\` and the closing three quotes in src/banner.py. */
export function pictureOfTheCommandLine(name: string): string {
  const source = readFileSync(BANNER_MODULE, 'utf8');
  const opening = `${name} = """\\\n`;
  const start = source.indexOf(opening);
  expect(start, `the start of ${name} in src/banner.py`).toBeGreaterThan(-1);
  const textStart = start + opening.length;
  return source.slice(textStart, source.indexOf('"""', textStart));
}

/** Return the caption as src/banner.py writes it: CAPTION = "...". */
export function captionOfTheCommandLine(): string {
  const source = readFileSync(BANNER_MODULE, 'utf8');
  const found = /^CAPTION = "([^"\n]*)"$/m.exec(source);
  expect(found, 'the line CAPTION = "..." in src/banner.py').toBeTruthy();
  return found![1];
}

/** Return the entries of EMBLEM in src/banner.py: one [line, first column, last column, rows] per "(n, n, n, n)", however it is spaced. */
export function emblemOfTheCommandLine(): number[][] {
  const source = readFileSync(BANNER_MODULE, 'utf8');
  const start = source.indexOf('EMBLEM = [\n');
  expect(start, 'the start of EMBLEM in src/banner.py').toBeGreaterThan(-1);
  const list = source.slice(start, source.indexOf(']', start));
  return Array.from(list.matchAll(/\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,?\s*\)/g)).map(
    (entry) => [Number(entry[1]), Number(entry[2]), Number(entry[3]), Number(entry[4])],
  );
}
