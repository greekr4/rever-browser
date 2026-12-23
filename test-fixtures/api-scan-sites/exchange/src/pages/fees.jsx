import { useState } from 'preact/hooks';
import { get } from '../lib/client.js';
import { useLoad } from '../lib/hooks.js';
import { amount, large } from '../lib/format.js';
import { Coin } from '../parts/coin.jsx';
import { Failure, Rows } from '../parts/bits.jsx';

function Networks({ code }) {
  const { data, error, again } = useLoad(() => get(`/assets/${code}/networks`), [code]);
  if (error) return <Failure error={error} again={again} />;
  if (!data) return <p class="empty">Loading</p>;
  return (
    <table class="grid thin inner">
      <thead><tr><th>Network</th><th>Fee per withdrawal</th><th>Smallest withdrawal</th><th>Confirmations</th></tr></thead>
      <tbody>
        {data.networks.map((row) => (
          <tr key={row.id}><td>{row.name}</td><td>{amount(Number(row.fee), 5)} {code}</td><td>{amount(Number(row.minimum), 5)} {code}</td><td>{row.confirmations}</td></tr>
        ))}
      </tbody>
    </table>
  );
}

export default function Fees() {
  const { data, error, again } = useLoad(() => get('/fees'), []);
  const [open, setOpen] = useState('');
  if (error) return <main class="page"><Failure error={error} again={again} /></main>;
  return (
    <main class="page narrow">
      <h1>Fees</h1>
      <p class="lead">You pay less the more you trade. The level follows your volume of the last 30 days.</p>
      <section class="panel">
        <h2>Trading</h2>
        <table class="grid thin">
          <thead><tr><th>Level</th><th>30 day volume in USD</th><th>Limit order</th><th>Market order</th></tr></thead>
          <tbody>
            {!data && <Rows count={5} columns={4} />}
            {data && data.levels.map((row) => <tr key={row.level}><td>{row.level}</td><td>{row.from ? `From ${large(row.from)}` : 'Any'}</td><td>{row.maker}%</td><td>{row.taker}%</td></tr>)}
          </tbody>
        </table>
      </section>
      <section class="panel">
        <h2>Withdrawals</h2>
        <p>Deposits are free. Open a coin to see what each network costs.</p>
        <ul class="folds">
          {data && data.assets.map((row) => (
            <li key={row.asset}>
              <button type="button" aria-expanded={open === row.asset} onClick={() => setOpen(open === row.asset ? '' : row.asset)}>
                <Coin code={row.asset} size={22} /><b>{row.name}</b><small>{row.asset}</small><span>{row.networks} {row.networks === 1 ? 'network' : 'networks'}</span>
              </button>
              {open === row.asset && <Networks code={row.asset} />}
            </li>
          ))}
        </ul>
      </section>
    </main>
  );
}
