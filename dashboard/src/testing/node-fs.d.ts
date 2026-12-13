/*
  The two functions of Node's file module that the tests use.

  The tests run in Node, so they can read the saved outputs of the command
  line (leonis/tests/golden/) straight from the disk. TypeScript only
  knows Node's modules when the package "@types/node" is installed, and the
  dashboard installs nothing beyond what the Angular command line set up.
  So the two functions are described here by hand.
*/
declare module 'node:fs' {
  /** Read a whole file as text. */
  export function readFileSync(path: string, encoding: 'utf8'): string;
  /** List the names of the files in a folder. */
  export function readdirSync(path: string): string[];
}
