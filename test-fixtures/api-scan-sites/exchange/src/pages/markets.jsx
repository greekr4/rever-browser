import { useEffect, useRef, useState } from 'preact/hooks';
import { get } from '../lib/client.js';
import { useLoad, useTopic } from '../lib/hooks.js';
import { day, large, percent, price, slope } from '../lib/format.js';
import { go } from '../lib/router.js';
import { Coin } from '../parts/coin.jsx';
import { Failure, Rows, Spark } from '../parts/bits.jsx';

const STARS = 'exchange.stars';
const heads = [['name', 'Coin'], ['last', 'Price'], ['change', '24 h'], ['volume', 'Volume in USD']];

function Notices() {
  const [rows, setRows] = useState([]);
  const [next, setNext] = useState(null);
  const more = (cursor) => get('/notices', { cursor }).then((page) => {
    setRows((old) => [...old, ...page.notices]);
    setNext(page.next);
  }, () => {});
  useEffect(() => { more(); }, []);
  return (
    <aside class="panel notices">
      <h2>Announcements</h2>
      <ul>
        {rows.map((row) => <li key={row.id}><time>{day(row.at)}</time><b>{row.title}</b><p>{row.text}</p></li>)}
      </ul>
      {next && <button type="button" class="plain" onClick={() => more(next)}>Older announcements</button>}
    </aside>
  );
}

export default function Markets() {
  const { data, error, again, set } = useLoad(() => get('/markets'), []);
  const [text, setText] = useState('');
  const [sort, setSort] = useState(['volume', -1]);
  const [only, setOnly] = useState(false);
  const [stars, setStars] = useState(() => JSON.parse(localStorage.getItem(STARS) || '[]'));
  const [lines, setLines] = useState({});
  const table = useRef(null);
  const asked = useRef(new Set());

  useTopic('tickers', ({ tickers }) => {
    if (!data) return;
    const now = new Map(tickers.map((row) => [row.symbol, row]));
    set({ markets: data.markets.map((row) => ({ ...row, ...now.get(row.symbol) })) });
  });

  const wanted = text.trim().toLowerCase();
  const rows = ((data && data.markets) || [])
    .filter((row) => (!wanted || `${row.base} ${row.name}`.toLowerCase().includes(wanted)) && (!only || stars.includes(row.symbol)))
    .sort((a, b) => (sort[0] === 'name' ? a.name.localeCompare(b.name) : a[sort[0]] - b[sort[0]]) * sort[1]);
  const shown = rows.map((row) => row.symbol).join();

  // The lines come for the rows a person can see. All rows of one turn share a call.
  useEffect(() => {
    if (!table.current) return undefined;
    let queue = [];
    let timer = 0;
    const watch = new IntersectionObserver((entries) => {
      entries.filter((entry) => entry.isIntersecting).forEach(({ target }) => {
        const { symbol } = target.dataset;
        if (asked.current.has(symbol)) return;
        asked.current.add(symbol);
        queue.push(symbol);
        clearTimeout(timer);
        timer = setTimeout(() => {
          get('/markets/sparklines', { symbols: queue.join() }).then(({ lines: got }) => setLines((old) => ({ ...old, ...got })), () => {});
          queue = [];
        }, 80);
      });
    });
    table.current.querySelectorAll('tr[data-symbol]').forEach((row) => watch.observe(row));
    return () => { watch.disconnect(); clearTimeout(timer); };
  }, [shown]);

  const star = (symbol) => {
    const next = stars.includes(symbol) ? stars.filter((one) => one !== symbol) : [...stars, symbol];
    setStars(next);
    localStorage.setItem(STARS, JSON.stringify(next));
  };
  const best = data ? [...data.markets].sort((a, b) => b.change - a.change).slice(0, 3) : [];
  return (
    <main class="page markets">
      <section>
        <h1>Markets</h1>
        <div class="movers">
          {best.map((row) => (
            <a class="panel" href={`/trade/${row.symbol}`} key={row.symbol}>
              <Coin code={row.base} size={34} /><span><b>{row.name}</b><small>{price(row.last)} USD</small></span><strong class="up">{percent(row.change)}</strong>
            </a>
          ))}
        </div>
        <div class="tools">
          <input type="search" placeholder="Find a coin" aria-label="Find a coin" value={text} onInput={(event) => setText(event.target.value)} />
          <button type="button" class="plain" aria-pressed={only} onClick={() => setOnly(!only)}>Favorites</button>
        </div>
        {error ? <Failure error={error} again={again} /> : (
          <table class="grid" ref={table}>
            <thead>
              <tr>
                <th aria-label="Favorite" />
                {heads.map(([field, name]) => (
                  <th key={field} aria-sort={sort[0] === field ? (sort[1] > 0 ? 'ascending' : 'descending') : undefined}>
                    <button type="button" onClick={() => setSort([field, sort[0] === field ? -sort[1] : field === 'name' ? 1 : -1])}>{name}</button>
                  </th>
                ))}
                <th>Last 7 days</th>
              </tr>
            </thead>
            <tbody>
              {!data && <Rows count={12} columns={6} />}
              {rows.map((row) => (
                <tr key={row.symbol} data-symbol={row.symbol} onClick={() => go(`/trade/${row.symbol}`)}>
                  <td>
                    <button type="button" class="star" aria-pressed={stars.includes(row.symbol)} aria-label={`Favorite ${row.name}`} onClick={(event) => { event.stopPropagation(); star(row.symbol); }}>
                      <svg viewBox="0 0 20 20" width="18" height="18"><path d="M10 2.5l2.3 4.8 5.2.7-3.8 3.6.9 5.2L10 14.3l-4.6 2.5.9-5.2L2.5 8l5.2-.7z" /></svg>
                    </button>
                  </td>
                  <td><a href={`/trade/${row.symbol}`} onClick={(event) => event.stopPropagation()}><Coin code={row.base} /><b>{row.name}</b> <small>{row.base}</small></a></td>
                  <td>{price(row.last)}</td>
                  <td class={slope(row.change)}>{percent(row.change)}</td>
                  <td>{large(row.volume)}</td>
                  <td><Spark values={lines[row.symbol]} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {data && !rows.length && <p class="empty">{only ? 'You have no favorites yet. Mark a coin with the star.' : `No coin matches "${text}".`}</p>}
      </section>
      <Notices />
    </main>
  );
}
