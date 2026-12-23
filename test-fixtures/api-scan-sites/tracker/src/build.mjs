import { bundle, page, table } from '../../build.mjs';

const names = await bundle('tracker', ['app.jsx', 'app.css']);
page('tracker', 'index.html', 'index.html', names);
table('tracker', [
  ['/', 'index.html'],
  ['/favicon.svg', 'src/favicon.svg'],
  ...names.map((name) => [`/assets/${name}`, `assets/${name}`]),
]);
