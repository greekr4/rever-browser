import { render } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import { boot, setSession } from './lib/client.js';
import { onState } from './lib/feed.js';
import { useSession } from './lib/hooks.js';
import { go, usePath } from './lib/router.js';

const routes = [
  [/^\/$/, () => import('./pages/markets.jsx')],
  [/^\/trade\/([A-Z]+-USD)$/, () => import('./pages/trade.jsx')],
  [/^\/convert$/, () => import('./pages/convert.jsx')],
  [/^\/fees$/, () => import('./pages/fees.jsx')],
  [/^\/wallet$/, () => import('./pages/wallet.jsx')],
  [/^\/orders$/, () => import('./pages/orders.jsx')],
  [/^\/login$/, () => import('./pages/login.jsx')],
];
if (boot.flags.futures) routes.push([/^\/futures\/([A-Z]+-PERP)$/, () => import('./pages/futures.jsx')]);

function Account() {
  const session = useSession();
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!open) return undefined;
    const shut = () => setOpen(false);
    addEventListener('click', shut);
    return () => removeEventListener('click', shut);
  }, [open]);
  if (!session) return <a class="enter" href="/login">Log in</a>;
  return (
    <div class="account">
      <button type="button" aria-expanded={open} onClick={(event) => { event.stopPropagation(); setOpen(!open); }}>{session.name}</button>
      {open && (
        <div class="menu">
          <p>{session.email}</p>
          <a href="/wallet">Wallet</a>
          <a href="/orders">Orders</a>
          <button type="button" onClick={() => { setSession(null); go('/'); }}>Log out</button>
        </div>
      )}
    </div>
  );
}

function Shell() {
  const path = usePath();
  const [page, setPage] = useState(null);
  const [line, setLine] = useState('idle');
  useEffect(() => onState(setLine), []);
  useEffect(() => {
    let live = true;
    const [match, load] = routes.map(([pattern, open]) => [path.match(pattern), open]).find(([found]) => found) || [];
    if (!match) { setPage({ path, View: Lost }); return undefined; }
    load().then((module) => live && setPage({ path, View: module.default, name: match[1] }));
    return () => { live = false; };
  }, [path]);
  const link = (href, name, on = path === href) => <a href={href} aria-current={on ? 'page' : undefined}>{name}</a>;
  return (
    <>
      <header class="top">
        <a class="brand" href="/">
          <svg viewBox="0 0 32 32" width="26" height="26" aria-hidden="true"><rect width="32" height="32" rx="7" fill="#1b3fae" /><path d="M8 12h12l-4-4M24 20H12l4 4" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" /></svg>
          Exchange
        </a>
        <nav>
          {link('/', 'Markets')}
          {link('/trade/ALD-USD', 'Trade', path.startsWith('/trade/'))}
          {boot.flags.futures && link('/futures/ALD-PERP', 'Futures', path.startsWith('/futures/'))}
          {link('/convert', 'Convert')}
          {link('/fees', 'Fees')}
        </nav>
        {line === 'offline' && <span class="offline" role="status">Prices paused</span>}
        <Account />
      </header>
      {page ? <page.View key={page.path} name={page.name} /> : <main class="page" aria-busy="true" />}
      <footer class="foot">
        <p>Coins can lose all their value. Only trade what you can afford to lose.</p>
        <p>Release {boot.release}</p>
      </footer>
    </>
  );
}

const Lost = () => (
  <main class="page narrow"><h1>There is no page here</h1><p>The address may have changed. <a href="/">See all markets</a></p></main>
);

render(<Shell />, document.getElementById('root'));
