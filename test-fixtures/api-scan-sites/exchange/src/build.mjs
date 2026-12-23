import { bundle, page, table } from '../../build.mjs';

const names = await bundle('exchange', ['app.jsx', 'app.css']);
page('exchange', 'index.html', 'index.html', names);
table('exchange', [
  ['/', 'index.html'],
  ['/favicon.svg', 'src/favicon.svg'],
  ...names.map((name) => [`/assets/${name}`, `assets/${name}`]),
]);
