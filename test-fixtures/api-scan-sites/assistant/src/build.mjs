import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { bundle, fresh, page, table, tool } from '../../build.mjs';

const src = dirname(fileURLToPath(import.meta.url));
const names = await bundle('assistant', ['app.jsx', 'app.css']);
page('assistant', 'index.html', 'index.html', names);
table('assistant', [
  ['/', 'index.html'],
  ['/favicon.svg', 'src/favicon.svg'],
  ...names.map((name) => [`/assets/${name}`, `assets/${name}`]),
]);

// The help widget ships on its own: one page with one script and one style sheet.
const out = fresh('assistant', 'help');
await tool('esbuild').build({
  entryPoints: [join(src, 'help/help.js'), join(src, 'help/help.css')],
  outdir: out,
  bundle: true,
  minify: true,
  target: 'es2020',
  legalComments: 'none',
  logLevel: 'warning',
});
writeFileSync(join(out, 'index.html'), readFileSync(join(src, 'help/index.html')));
table('assistant', [['/', 'help/index.html'], ['/help.js', 'help/help.js'], ['/help.css', 'help/help.css']], 'far-files.rs', 8224);
