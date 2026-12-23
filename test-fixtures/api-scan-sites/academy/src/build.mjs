import { createHash } from 'node:crypto';
import { globSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fresh, table, tool, tools } from '../../build.mjs';
import { drawings } from './covers.mjs';

const src = dirname(fileURLToPath(import.meta.url));
const out = fresh('academy', 'assets');
const release = 'Qe3xV9kTz0bLrYw7mHs2a';
const esbuild = tool('esbuild');

// JSX first. Then one entry per page that registers the page under its route.
const work = mkdtempSync(join(tmpdir(), 'academy-'));
await esbuild.build({
  entryPoints: globSync('{client,components,lib,pages}/**/*.{js,jsx}', { cwd: src }).map((file) => join(src, file)),
  outbase: src,
  outdir: work,
  jsx: 'automatic',
  jsxImportSource: 'preact',
  target: 'es2020',
  logLevel: 'warning',
});
const pages = globSync('pages/**/*.jsx', { cwd: src }).sort().map((file) => {
  const name = file.replace(/(\/index)?\.jsx$/, '') === 'pages' ? 'pages/index' : file.replace(/(\/index)?\.jsx$/, '');
  return { name, file: file.replace('.jsx', '.js'), route: name === 'pages/index' ? '/' : name.slice(5) };
});
mkdirSync(join(work, 'entries'));
const entry = { main: './client/main.js' };
pages.forEach(({ name, file, route }, i) => {
  const code = `(window.__NEXT_P = window.__NEXT_P || []).push([${JSON.stringify(route)}, () => require(${JSON.stringify(`../${file}`)})]);\n`;
  writeFileSync(join(work, `entries/${i}.js`), code);
  entry[name] = { import: `./entries/${i}.js`, dependOn: name === 'pages/_app' ? 'main' : 'pages/_app' };
});

const stats = await new Promise((done, fail) => {
  tool('webpack')({
    mode: 'production',
    context: work,
    target: ['web', 'es2020'],
    entry,
    output: {
      path: out,
      publicPath: '/_next/',
      filename: 'static/chunks/[name]-[contenthash:16].js',
      chunkFilename: 'static/chunks/[name].[contenthash:16].js',
      chunkLoadingGlobal: 'webpackChunk_N_E',
      uniqueName: '_N_E',
    },
    resolve: { modules: [join(tools, 'node_modules')], extensionAlias: { '.jsx': ['.js'] } },
    optimization: {
      runtimeChunk: { name: 'webpack' },
      splitChunks: {
        chunks: 'all',
        cacheGroups: {
          default: false,
          defaultVendors: false,
          framework: { name: 'framework', test: /[\\/]preact[\\/]/, enforce: true },
          shared: { test: /[\\/](components|lib|client)[\\/]/, minChunks: 2, minSize: 0 },
        },
      },
    },
    performance: { hints: false },
  }, (error, result) => (error ? fail(error) : done(result)));
});
if (stats.hasErrors() || stats.hasWarnings()) throw new Error(stats.toString({ colors: false }));
rmSync(work, { recursive: true });

// Which files a route needs beside the ones that every page has.
const { entrypoints } = stats.toJson({ all: false, entrypoints: true });
const filesOf = (name) => entrypoints[name].assets.map((asset) => asset.name).filter((file) => file.endsWith('.js'));
const always = new Set(['main', 'pages/_app'].flatMap(filesOf));
const routes = pages.filter(({ route }) => route !== '/_app');
const manifest = Object.fromEntries(routes.map(({ name, route }) => [route, filesOf(name).filter((file) => !always.has(file))]));
manifest['/_app'] = [...always];
// A written name comes before a parameter.
manifest.sortedPages = Object.keys(manifest).sort((a, b) => a.split('[').length - b.split('[').length || (a < b ? -1 : 1));
mkdirSync(join(out, `static/${release}`));
writeFileSync(join(out, `static/${release}/_buildManifest.js`), `self.__BUILD_MANIFEST=${JSON.stringify(manifest)},self.__BUILD_MANIFEST_CB&&self.__BUILD_MANIFEST_CB();`);
writeFileSync(join(out, `static/${release}/_ssgManifest.js`), 'self.__SSG_MANIFEST=new Set([]),self.__SSG_MANIFEST_CB&&self.__SSG_MANIFEST_CB();');

const { code } = await esbuild.transform(readFileSync(join(src, 'styles.css'), 'utf8'), { loader: 'css', minify: true });
mkdirSync(join(out, 'static/css'));
writeFileSync(join(out, `static/css/${createHash('sha256').update(code).digest('hex').slice(0, 16)}.css`), code);
mkdirSync(join(out, 'covers'));
drawings.forEach(([slug, svg]) => writeFileSync(join(out, `covers/${slug}.svg`), svg));

const list = (pattern, from) => globSync(pattern, { cwd: out }).sort().map((file) => [`${from}${file}`, `assets/${file}`]);
table('academy', [['/favicon.svg', 'src/favicon.svg'], ...list('static/**/*.{js,css}', '/_next/'), ...list('covers/*.svg', '/')]);
