import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fresh, table, tool, tools } from '../../build.mjs';

const source = dirname(fileURLToPath(import.meta.url));
const site = join(source, '..');
const esbuild = tool('esbuild');
const loader = join(source, 'jsx-loader.cjs');
const webpack = tool('webpack');

const stats = await new Promise((done, fail) => {
  webpack({
    mode: 'production',
    context: source,
    target: ['web', 'es2020'],
    entry: { main: './index.jsx' },
    output: {
      path: fresh('delivery', 'static'),
      publicPath: '/static/',
      filename: 'js/[name].[contenthash:8].js',
      chunkFilename: 'js/[id].[contenthash:8].chunk.js',
      cssFilename: 'css/[name].[contenthash:8].css',
      cssChunkFilename: 'css/[id].[contenthash:8].chunk.css',
      uniqueName: 'delivery-web',
    },
    module: {
      rules: [
        { test: /\.jsx$/, use: { loader, options: { esbuild, loader: 'jsx', jsx: 'automatic', jsxImportSource: 'preact', target: 'es2020' } } },
        { test: /\.css$/, type: 'css', use: { loader, options: { esbuild, loader: 'css', minify: true } } },
      ],
    },
    resolve: { modules: [join(tools, 'node_modules')] },
    optimization: { runtimeChunk: 'single' },
    experiments: { css: true },
    performance: false,
    devtool: false,
  }, (error, result) => (error ? fail(error) : done(result)));
});
if (stats.hasErrors()) throw new Error(stats.toString({ all: false, errors: true }));

const { assets, entrypoints } = stats.toJson({ all: false, assets: true, entrypoints: true });
const first = entrypoints.main.assets.map(({ name }) => `/static/${name}`);
const page = readFileSync(join(source, 'index.html'), 'utf8')
  .replace('%styles%', first.filter((name) => name.endsWith('.css')).map((name) => `<link href="${name}" rel="stylesheet">`).join('\n'))
  .replace('%scripts%', first.filter((name) => name.endsWith('.js')).map((name) => `<script defer src="${name}"></script>`).join('\n'));
writeFileSync(join(site, 'index.html'), page);

const names = assets.map(({ name }) => name).filter((name) => /\.(js|css)$/.test(name)).sort();
table('delivery', [
  ['/', 'index.html'],
  ['/favicon.svg', 'src/favicon.svg'],
  ...names.map((name) => [`/static/${name}`, `static/${name}`]),
]);
