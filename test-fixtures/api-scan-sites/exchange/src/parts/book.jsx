import { useEffect, useState } from 'preact/hooks';
import { get } from '../lib/client.js';
import { listen } from '../lib/feed.js';
import { amount, clock, places, price } from '../lib/format.js';

/** Puts the changed levels into one side of the book. A level of zero is gone. */
function merge(side, changes, order) {
  const levels = new Map(side);
  changes.forEach(([at, size]) => (Number(size) ? levels.set(at, size) : levels.delete(at)));
  return [...levels].sort((a, b) => order * (a[0] - b[0])).slice(0, 11);
}

function Side({ levels, kind, pick }) {
  let sum = 0;
  const rows = levels.map(([at, size]) => {
    sum += Number(size);
    return [at, size, sum];
  });
  if (kind === 'ask') rows.reverse();
  return rows.map(([at, size, total]) => (
    <button type="button" class={`level ${kind}`} key={at} onClick={() => pick(at)} title="Use this price">
      <i style={{ width: `${(total / sum) * 100}%` }} />
      <span>{price(Number(at))}</span><span>{amount(Number(size), 3)}</span><span>{amount(total, 2)}</span>
    </button>
  ));
}

export default function Book({ symbol, last, pick }) {
  const [book, setBook] = useState(null);
  const [trades, setTrades] = useState([]);
  const [tab, setTab] = useState('book');
  useEffect(() => {
    let live = true;
    let early = [];
    let ready = false;
    const apply = (old, { bids, asks, seq }) => ({ seq, bids: merge(old.bids, bids, -1), asks: merge(old.asks, asks, 1) });
    setBook(null);
    setTrades([]);
    // Changes that come before the whole book wait for it.
    const quiet = listen(`book:${symbol}`, (message) => {
      if (ready) setBook((old) => apply(old, message));
      else early.push(message);
    });
    get('/depth', { symbol, limit: 11 }).then((whole) => {
      if (!live) return;
      ready = true;
      setBook(early.filter(({ seq }) => seq > whole.seq).reduce(apply, whole));
      early = [];
    }, () => {});
    get('/trades', { symbol, limit: 30 }).then(({ trades: rows }) => live && setTrades(rows), () => {});
    const hush = listen(`trades:${symbol}`, ({ trades: rows }) => setTrades((old) => [...rows, ...old].slice(0, 30)));
    return () => { live = false; quiet(); hush(); };
  }, [symbol]);
  const gap = book && book.asks.length && book.bids.length ? book.asks[0][0] - book.bids[0][0] : 0;
  return (
    <section class="panel book" aria-label="Order book and trades">
      <div class="tabs">
        <button type="button" aria-pressed={tab === 'book'} onClick={() => setTab('book')}>Order book</button>
        <button type="button" aria-pressed={tab === 'trades'} onClick={() => setTab('trades')}>Trades</button>
      </div>
      {tab === 'book' ? (
        <div class="levels">
          <p class="heads"><span>Price</span><span>Amount</span><span>Total</span></p>
          {book ? <Side levels={book.asks} kind="ask" pick={pick} /> : null}
          <p class="mid"><b>{last ? price(last) : ' '}</b><span>Spread {gap ? gap.toFixed(places(book.bids[0][0])) : ''}</span></p>
          {book ? <Side levels={book.bids} kind="bid" pick={pick} /> : null}
        </div>
      ) : (
        <div class="levels">
          <p class="heads"><span>Price</span><span>Amount</span><span>Time</span></p>
          {trades.map((trade) => (
            <p class={`level ${trade.side === 'buy' ? 'bid' : 'ask'}`} key={trade.id}>
              <span>{price(Number(trade.price))}</span><span>{amount(Number(trade.quantity), 3)}</span><span>{clock(trade.at)}</span>
            </p>
          ))}
        </div>
      )}
    </section>
  );
}
