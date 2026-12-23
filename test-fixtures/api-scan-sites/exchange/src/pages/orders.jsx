import { useEffect, useState } from 'preact/hooks';
import { boot, get, post, remove } from '../lib/client.js';
import { useSession } from '../lib/hooks.js';
import { amount, moment, price } from '../lib/format.js';
import { go } from '../lib/router.js';
import { Failure } from '../parts/bits.jsx';

const names = { filled: 'Filled', canceled: 'Canceled', open: 'Open' };

export default function Orders() {
  const session = useSession();
  const [tab, setTab] = useState('open');
  const [rows, setRows] = useState(null);
  const [next, setNext] = useState(null);
  const [error, setError] = useState(null);
  const load = (cursor) => get('/orders', { status: tab, cursor }, { signed: true }).then((page) => {
    setRows((old) => (cursor ? [...old, ...page.orders] : page.orders));
    setNext(page.next);
  }, setError);
  useEffect(() => {
    if (!session) { go('/login?next=/orders', true); return; }
    setRows(null);
    setError(null);
    load();
  }, [tab, session]);
  const cancel = (id) => remove(`/orders/${id}`, { signed: true }).then(() => setRows(rows.filter((row) => row.id !== id)), setError);
  const cancelAll = () => post('/orders/cancel-all', { symbol: null }, { signed: true }).then(() => load(), setError);
  return (
    <main class="page">
      <h1>Orders</h1>
      <section class="panel">
        <div class="tabs">
          <button type="button" aria-pressed={tab === 'open'} onClick={() => setTab('open')}>Open</button>
          <button type="button" aria-pressed={tab === 'closed'} onClick={() => setTab('closed')}>History</button>
          {boot.flags.bulk && tab === 'open' && <button type="button" class="plain" onClick={cancelAll}>Cancel all</button>}
        </div>
        {error && <Failure error={error} />}
        {rows && !rows.length && <p class="empty">Nothing here yet. <a href="/">Find a market</a></p>}
        {rows && rows.length > 0 && (
          <table class="grid thin">
            <thead><tr><th>Placed</th><th>Market</th><th>Side</th><th>Type</th><th>Price</th><th>Amount</th><th>State</th><th /></tr></thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.id}>
                  <td>{moment(row.at)}</td>
                  <td><a href={`/trade/${row.symbol}`}>{row.symbol.replace('-', ' / ')}</a></td>
                  <td class={row.side === 'buy' ? 'up' : 'down'}>{row.side === 'buy' ? 'Buy' : 'Sell'}</td>
                  <td>{row.type === 'limit' ? 'Limit' : 'Market'}</td>
                  <td>{price(Number(row.price))}</td>
                  <td>{amount(Number(row.quantity))}</td>
                  <td>{names[row.status]}</td>
                  <td>{row.status === 'open' && <button type="button" class="plain" onClick={() => cancel(row.id)}>Cancel</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {next && <button type="button" class="plain wide" onClick={() => load(next)}>Show older orders</button>}
      </section>
    </main>
  );
}
