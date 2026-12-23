import { get } from '../lib/client.js';
import { useLoad } from '../lib/hooks.js';
import { moment, percent } from '../lib/format.js';
import { Failure } from '../parts/bits.jsx';

export default function Futures({ name: symbol }) {
  const { data, error, again } = useLoad(() => get(`/futures/${symbol}/funding`, { limit: 24 }), [symbol]);
  return (
    <main class="page narrow">
      <h1>{symbol.replace('-', ' ')}</h1>
      {error && <Failure error={error} again={again} />}
      <section class="panel">
        <h2>Funding</h2>
        <table class="grid thin">
          <thead><tr><th>Time</th><th>Rate</th></tr></thead>
          <tbody>{data && data.rates.map((row) => <tr key={row.at}><td>{moment(row.at)}</td><td>{percent(row.rate)}</td></tr>)}</tbody>
        </table>
      </section>
    </main>
  );
}
