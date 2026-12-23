import { globSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { table } from '../../build.mjs';

// The served files are the source. Only the table of them is written.
const site = dirname(dirname(fileURLToPath(import.meta.url)));
const files = globSync('{css,img,js}/**/*.{css,svg,js}', { cwd: site }).sort();
table('portal', [
  ['/favicon.svg', 'src/favicon.svg'],
  // A document without a link to an icon asks for this one.
  ['/favicon.ico', 'src/favicon.svg'],
  ...files.map((file) => [`/${file}`, file]),
]);
