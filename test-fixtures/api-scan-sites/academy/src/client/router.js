import { loadPage, matchRoute, registered } from './page-loader.js';

const boot = JSON.parse(document.getElementById('__NEXT_DATA__').textContent);
export const config = boot.runtimeConfig;

const listeners = new Set();
const ready = new Map();
let turn = 0;
let view = null;

const tell = (change) => {
  view = { ...view, ...change };
  listeners.forEach((listener) => listener(view));
};

function dataHref(url, params) {
  const query = new URLSearchParams(params);
  url.searchParams.forEach((value, name) => query.append(name, value));
  const path = url.pathname === '/' ? '/index' : url.pathname;
  return `/_next/data/${boot.buildId}${path}.json${query.size ? `?${query}` : ''}`;
}

async function fetchProps(url, params, early) {
  const headers = { 'x-nextjs-data': '1' };
  if (early) headers.purpose = 'prefetch';
  const answer = await fetch(dataHref(url, params), { headers });
  if (!answer.ok) throw new Error('Failed to load the props of the page');
  return (await answer.json()).pageProps;
}

async function load(href, early) {
  const url = new URL(href, location.href);
  const found = await matchRoute(url.pathname);
  if (!found) throw new Error(`No page for ${url.pathname}`);
  const page = await loadPage(found.route);
  const props = page.__N_SSP ? await fetchProps(url, found.query, early) : {};
  return { ...found, href: url.pathname + url.search, Component: page.default, props };
}

async function go(href, { back = false, notice = '' } = {}) {
  turn += 1;
  const mine = turn;
  const loading = ready.get(href) || load(href);
  ready.delete(href);
  tell({ busy: true });
  let next;
  try {
    next = await loading;
  } catch {
    // The server knows better: a new release or a session that ended.
    if (mine === turn) location.href = href;
    return;
  }
  if (mine !== turn) return;
  if (next.props.__N_REDIRECT) {
    go(next.props.__N_REDIRECT, { back });
    return;
  }
  if (back) {
    // The way back can lead to a redirect. The address follows it.
    history.replaceState(history.state, '', next.href);
  } else {
    history.replaceState({ ...history.state, y: scrollY }, '');
    history.pushState({}, '', next.href);
  }
  tell({ ...next, id: mine, notice, busy: false, y: (back && history.state && history.state.y) || 0 });
}

export const router = {
  push: (href, options) => go(href, options),
  /** Takes the place of the page that is open. */
  replace: (href) => go(href, { back: true }),
  /** Loads the chunk and the props of a page so that a click has nothing left to do. */
  prefetch(href) {
    if (ready.has(href) || href === location.pathname + location.search) return;
    const loading = load(href, true);
    loading.catch(() => ready.delete(href));
    ready.set(href, loading);
  },
  /** What was loaded early may be out of date after a change. */
  forget: () => ready.clear(),
  /** Another address for the page that is open. */
  shallow: (href) => history.replaceState(history.state, '', href),
  listen(listener) {
    listeners.add(listener);
    return () => listeners.delete(listener);
  },
};

addEventListener('popstate', () => go(location.pathname + location.search, { back: true }));

export async function first() {
  const [{ default: App }, page] = await Promise.all([registered('/_app'), registered(boot.page)]);
  view = {
    id: 0,
    route: boot.page,
    query: boot.query,
    href: location.pathname + location.search,
    Component: page.default,
    props: boot.props.pageProps,
    notice: '',
    busy: false,
    y: 0,
  };
  return { App, view };
}
