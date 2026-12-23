// Bundles the readable source of a site into the files its server holds.
//
//   npm i --prefix ~/.cache/scan-sites esbuild@0.28.2 webpack@5.114.2 preact@11.3.0 playwright-core@1.66.1
//   SITES_TOOLS=~/.cache/scan-sites node build.mjs <site>
//
// Run by hand after a change of <site>/src. The bundle is checked in and nothing builds
// at run time. `<site>/src/build.mjs` says how the site is bundled and `files.rs` is the
// table of served files that the crate includes.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { homedir } from 'node:os';
import { basename, dirname, extname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
export const tools = process.env.SITES_TOOLS || join(homedir(), '.cache/scan-sites');
export const tool = createRequire(join(tools, 'package.json'));

const kinds = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json',
  '.txt': 'text/plain; charset=utf-8',
};

/** An empty folder of the site for what the bundler writes. */
export function fresh(site, folder) {
  const path = join(root, site, folder);
  rmSync(path, { recursive: true, force: true });
  mkdirSync(path, { recursive: true });
  return path;
}

/** Writes the table of served files: `[address, file]` pairs with the file under the site.
 * The files of another origin get a table of their own: `far-files.rs` with its port. */
export function table(site, files, name = 'files.rs', port = 0) {
  const rows = files.map(([path, file]) => {
    const kind = kinds[extname(file)];
    if (!kind) throw new Error(`no content type for ${file}`);
    const row = `Static {\n        path: "${path}",\n        content_type: "${kind}",\n        body: include_str!("${file}"),\n    }`;
    return port ? `    (${port}, ${row}),\n` : `    ${row},\n`;
  });
  const head = '// Written by build.mjs. Every file this site serves.\n';
  writeFileSync(join(root, site, name), `${head}&[\n${rows.join('')}]\n`);
  const size = files.reduce((sum, [, file]) => sum + readFileSync(join(root, site, file)).length, 0);
  console.log(`${site}: ${files.length} files, ${Math.round(size / 1024)} KB`);
}

/** Split chunks and one style sheet with a hash in each name, as esbuild writes them. */
export async function bundle(site, entries, options = {}) {
  const out = fresh(site, 'assets');
  const { outputs } = (
    await tool('esbuild').build({
      entryPoints: entries.map((entry) => join(root, site, 'src', entry)),
      outdir: out,
      bundle: true,
      splitting: true,
      minify: true,
      format: 'esm',
      target: 'es2020',
      jsx: 'automatic',
      jsxImportSource: 'preact',
      nodePaths: [join(tools, 'node_modules')],
      entryNames: '[name]-[hash]',
      chunkNames: '[name]-[hash]',
      legalComments: 'none',
      metafile: true,
      logLevel: 'warning',
      ...options,
    })
  ).metafile;
  return Object.keys(outputs).map((file) => basename(file)).sort();
}

/** Puts the hashed names into a page: `%main.js%` becomes `/assets/main-AB12CD34.js`. */
export function page(site, from, to, names) {
  const html = readFileSync(join(root, site, 'src', from), 'utf8').replace(/%([\w-]+)(\.\w+)%/g, (_, name, kind) => {
    const file = names.find((file) => file.startsWith(`${name}-`) && file.endsWith(kind));
    if (!file) throw new Error(`no bundle for ${name}${kind}`);
    return `/assets/${file}`;
  });
  writeFileSync(join(root, site, to), html);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  // Not awaited: the build of a site imports this file and waits for it.
  import(pathToFileURL(join(root, process.argv[2], 'src/build.mjs'))).catch((error) => {
    console.error(error);
    process.exit(1);
  });
}
