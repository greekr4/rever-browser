import { useEffect, useState } from 'preact/hooks';
import { get, remove } from '../lib/client.js';
import { useLoad, useSession, useTopic } from '../lib/hooks.js';
import { amount, large, moment, percent, price, slope } from '../lib/format.js';
import { go } from '../lib/router.js';
import { Failure } from '../parts/bits.jsx';
import Book from '../parts/book.jsx';
import Chart from '../parts/chart.jsx';
import { Coin } from '../parts/coin.jsx';
import Ticket from '../parts/ticket.jsx';

function Open({ symbol, turn }) {
  const session = useSession();
  const { data, error, set, again } = useLoad(() => (session ? get('/orders', { status: 'open', symbol }, { signed: true }) : null), [session, symbol, turn]);
  const [busy, setBusy] = useState('');
  if (!session) return <p class="empty">Log in to see your open orders.</p>;
  if (error) return <Failure error={error} again={again} />;
  if (!data) return <p class="empty">Loading</p>;
  if (!data.orders.length) return <p class="empty">You have no open orders in this market.</p>;
  const cancel = async (id) => {
    setBusy(id);
    await remove(`/orders/${id}`, { signed: true }).then(() => set({ orders: data.orders.filter((order) => order.id !== id) }), () => again());
    setBusy('');
  };
  return (
    <table class="grid thin">
      <thead><tr><th>Placed</th><th>Side</th><th>Price</th><th>Amount</th><th>Filled</th><th /></tr></thead>
      <tbody>
        {data.orders.map((order) => (
          <tr key={order.id}>
            <td>{moment(order.at)}</td>
            <td class={order.side === 'buy' ? 'up' : 'down'}>{order.side === 'buy' ? 'Buy' : 'Sell'}</td>
            <td>{price(Number(order.price))}</td>
            <td>{amount(Number(order.quantity))}</td>
            <td>{amount(Number(order.filled))}</td>
            <td><button type="button" class="plain" disabled={busy === order.id} onClick={() => cancel(order.id)}>Cancel</button></td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function About({ code }) {
  const { data, error, again } = useLoad(() => get(`/assets/${code}`), [code]);
  if (error) return <Failure error={error} again={again} />;
  if (!data) return <p class="empty">Loading</p>;
  return (
    <div class="about">
      <p>{data.about}</p>
      <dl>
        <div><dt>Coins in use</dt><dd>{large(data.supply)}</dd></div>
        <div><dt>Most there can be</dt><dd>{data.limit ? large(data.limit) : 'No limit'}</dd></div>
        <div><dt>Started</dt><dd>{data.started}</dd></div>
        <div><dt>Block time</dt><dd>{data.blockSeconds} seconds</dd></div>
      </dl>
    </div>
  );
}

export default function Trade({ name: symbol }) {
  const { data, error, again, set } = useLoad(() => get('/markets'), []);
  const [wanted, setWanted] = useState(null);
  const [tab, setTab] = useState('open');
  const [turn, setTurn] = useState(0);
  const market = data && data.markets.find((row) => row.symbol === symbol);
  useTopic(`trades:${symbol}`, ({ trades }) => {
    if (data) set({ markets: data.markets.map((row) => (row.symbol === symbol ? { ...row, last: Number(trades[0].price) } : row)) });
  });
  useEffect(() => { if (market) document.title = `${price(market.last)} ${market.base} | Exchange`; }, [market && market.last]);
  useEffect(() => () => { document.title = 'Exchange'; }, []);
  if (error) return <main class="page"><Failure error={error} again={again} /></main>;
  if (data && !market) return <main class="page narrow"><h1>There is no such market</h1><p><a href="/">See all markets</a></p></main>;
  return (
    <main class="desk">
      <section class="panel pair">
        {market && <Coin code={market.base} size={34} />}
        <label>
          <span class="hidden">Market</span>
          <select value={symbol} onChange={(event) => go(`/trade/${event.target.value}`)}>
            {data ? data.markets.map((row) => <option key={row.symbol} value={row.symbol}>{row.base} / USD</option>) : <option>{symbol}</option>}
          </select>
        </label>
        {market && (
          <>
            <strong class={slope(market.change)}>{price(market.last)}</strong>
            <dl>
              <div><dt>24 h change</dt><dd class={slope(market.change)}>{percent(market.change)}</dd></div>
              <div><dt>24 h high</dt><dd>{price(market.high)}</dd></div>
              <div><dt>24 h low</dt><dd>{price(market.low)}</dd></div>
              <div><dt>24 h volume</dt><dd>{large(market.volume)} USD</dd></div>
            </dl>
          </>
        )}
      </section>
      <Book symbol={symbol} last={market && market.last} pick={(at) => setWanted({ price: at })} />
      <section class="panel"><Chart symbol={symbol} /></section>
      {market ? <Ticket market={market} wanted={wanted} onPlaced={() => setTurn(turn + 1)} /> : <section class="panel ticket" />}
      <section class="panel lower">
        <div class="tabs">
          <button type="button" aria-pressed={tab === 'open'} onClick={() => setTab('open')}>Open orders</button>
          <button type="button" aria-pressed={tab === 'about'} onClick={() => setTab('about')}>About {market ? market.name : ''}</button>
        </div>
        {tab === 'open' ? <Open symbol={symbol} turn={turn} /> : <About code={symbol.split('-')[0]} />}
      </section>
    </main>
  );
}
