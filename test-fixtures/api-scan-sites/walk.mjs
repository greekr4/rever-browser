// Walks through a site like a person does and records what the site logged.
//
//   SITES_TOOLS=~/.cache/scan-sites node walk.mjs <site> [--bin FILE] [--shots DIR] [--disk] [--keep]
//
// `<site>/src/walk.mjs` holds the steps. The log goes to `<site>/walk.txt` with a line in
// front of each step, and `scan-sites check` holds it against the answer key.
//   --bin FILE    the scan-sites binary. Default: target/debug/scan-sites
//   --shots DIR   a screenshot of each main page goes there
//   --disk        files come from the folder and not from the binary, to look at a change
//   --keep        writes no walk.txt
import { spawn, execFileSync } from 'node:child_process';
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { tool } from './build.mjs';

const root = dirname(fileURLToPath(import.meta.url));
const [site, ...flags] = process.argv.slice(2);
const flag = (name) => (flags.includes(name) ? flags[flags.indexOf(name) + 1] : undefined);
const bin = resolve(flag('--bin') || join(root, '../../target/debug/scan-sites'));
const shots = flag('--shots');
const key = JSON.parse(readFileSync(join(root, site, 'ground-truth.json'), 'utf8'));
const log = join(mkdtempSync(join(tmpdir(), `walk-${site}-`)), 'hits.log');
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

const { hostname, port } = new URL(key.url);
const listening = () =>
  new Promise((done) => {
    const socket = connect(Number(port), hostname, () => socket.end(() => done(true)));
    socket.on('error', () => done(false));
  });
if (await listening()) throw new Error(`port ${port} is taken: stop the other copy first`);
const server = spawn(bin, [site, '--hits', log], { stdio: ['ignore', 'ignore', 'inherit'] });
process.on('exit', () => server.kill());
for (let tries = 0; !existsSync(log); tries += 1) {
  if (tries > 100) throw new Error('the site did not start');
  await sleep(50);
}

const browser = await tool('playwright-core').chromium.launch({
  // A page that comes from the disk has no address and may not ask a server on this machine.
  args: flags.includes('--disk') ? ['--disable-features=LocalNetworkAccessChecks'] : [],
});
const context = await browser.newContext({ viewport: { width: 1360, height: 860 }, acceptDownloads: true });
const trouble = [];
context.on('weberror', (error) => trouble.push(`page error: ${error.error().message}`));
context.on('console', (message) => {
  if (message.type() === 'error') trouble.push(`console: ${message.text()} (${message.location().url})`);
});
context.on('requestfailed', (request) => {
  const why = request.failure()?.errorText;
  if (why !== 'net::ERR_ABORTED') trouble.push(`failed: ${request.method()} ${request.url()} ${why}`);
});
if (flags.includes('--disk')) {
  const served = new Map();
  for (const name of ['files.rs', 'far-files.rs']) {
    const path = join(root, site, name);
    if (!existsSync(path)) continue;
    const rows = readFileSync(path, 'utf8').matchAll(/(?:\((\d+), )?Static \{\s+path: "([^"]+)",\s+content_type: "([^"]+)",\s+body: include_str!\("([^"]+)"/g);
    for (const [, far, address, contentType, file] of rows) {
      served.set(`${far || port}${address}`, { contentType, path: join(root, site, file) });
    }
  }
  await context.route('**/*', (route) => {
    const url = new URL(route.request().url());
    // A site with a shell answers it for every page.
    const shell = route.request().resourceType() === 'document' && served.get(`${url.port}/`);
    const file = route.request().method() === 'GET' && (served.get(url.port + url.pathname) || shell);
    return file ? route.fulfill(file) : route.fallback();
  });
}
context.setDefaultTimeout(8000);
const page = await context.newPage();

/** Waits until the site logged nothing new for a moment. A page that polls gets 3 seconds. */
async function settle(quiet = 450, most = 3000) {
  let size = -1;
  let since = Date.now();
  for (const start = Date.now(); Date.now() - start < most; await sleep(50)) {
    const now = readFileSync(log).length;
    if (now !== size) [size, since] = [now, Date.now()];
    else if (Date.now() - since > quiet) return;
  }
}
const mark = (kind, text) => appendFileSync(log, `# ${kind} ${text}\n`);
const count = () => readFileSync(log, 'utf8').split('\n').length;
async function step(kind, text, run) {
  await settle();
  mark(kind, text);
  const before = count();
  try {
    await run();
  } catch (error) {
    error.message = `${kind} ${text}: ${error.message}`;
    if (shots) await page.screenshot({ path: join(shots, 'failed.png') }).catch(() => {});
    throw error;
  }
  await settle();
  const sent = readFileSync(log, 'utf8').split('\n').slice(before - 1).filter(Boolean);
  console.log(`${kind} ${text}`);
  for (const line of sent) console.log(`    ${line.split(' ').slice(1, 4).join(' ')} ${line.split(' ').slice(6).join(' ')}`);
}
if (shots) mkdirSync(shots, { recursive: true });

const walk = (await import(pathToFileURL(join(root, site, 'src/walk.mjs')))).default;
let failed;
try {
  await walk({
    page,
    context,
    sleep,
    settle,
    /** Opens an address and touches nothing. */
    load: (path, on = page) => step('load', path, () => on.goto(new URL(path, key.url).href)),
    /** Anything a person does on a page, in the words of a person. */
    act: (text, run) => step('act', text, run),
    /** One screenshot of a main page. */
    shot: async (name, on = page) => {
      if (shots) await on.screenshot({ path: join(shots, `${name}.png`) });
    },
  });
  await settle();
} catch (error) {
  failed = error;
}
await browser.close();
server.kill();

const files = execFileSync(bin, ['digest', site], { encoding: 'utf8' }).trim();
const text = `# files ${files}\n${readFileSync(log, 'utf8')}`;
const recorded = flags.includes('--keep') || failed ? join(dirname(log), 'walk.txt') : join(root, site, 'walk.txt');
writeFileSync(recorded, text);
console.log(`\nwalk: ${recorded}`);
for (const line of new Set(trouble)) console.log(`trouble  ${line}`);
if (failed) throw failed;
try {
  console.log(execFileSync(bin, ['walk', site, recorded, join(root, site, 'ground-truth.json')], { encoding: 'utf8' }));
} catch (error) {
  console.log(error.stderr?.toString() || error.message);
  process.exitCode = 1;
}
