import { useEffect, useState } from 'preact/hooks';
import { boot, get, post } from '../lib/client.js';
import { useLoad, useSession } from '../lib/hooks.js';
import { amount, usd } from '../lib/format.js';
import { go } from '../lib/router.js';
import { Coin } from '../parts/coin.jsx';
import { Dialog, Failure, Rows } from '../parts/bits.jsx';

function Withdraw({ row, onClose, onDone }) {
  const { data } = useLoad(() => get(`/assets/${row.asset}/networks`), [row.asset]);
  const [network, setNetwork] = useState('');
  const [address, setAddress] = useState('');
  const [size, setSize] = useState('');
  const [review, setReview] = useState(false);
  const [problem, setProblem] = useState('');
  const way = data && (data.networks.find((one) => one.id === network) || data.networks[0]);
  const next = (event) => {
    event.preventDefault();
    if (address.trim().length < 12) setProblem('This address is too short.');
    else if (!(Number(size) >= Number(way.minimum))) setProblem(`Withdraw at least ${way.minimum} ${row.asset}.`);
    else if (Number(size) > Number(row.free)) setProblem('That is more than you hold.');
    else { setProblem(''); setReview(true); }
  };
  const send = () => post('/withdrawals', { asset: row.asset, network: way.id, address: address.trim(), amount: size }, { signed: true })
    .then(onDone, (error) => { setProblem(error.message); setReview(false); });
  return (
    <Dialog title={`Withdraw ${row.name}`} onClose={onClose}>
      {review ? (
        <>
          <dl class="sheet">
            <div><dt>Amount</dt><dd>{size} {row.asset}</dd></div>
            <div><dt>Network</dt><dd>{way.name}</dd></div>
            <div><dt>To</dt><dd class="address">{address}</dd></div>
            <div><dt>Network fee</dt><dd>{way.fee} {row.asset}</dd></div>
          </dl>
          <p class="notice">A withdrawal cannot be taken back. Check the address once more.</p>
          <div class="actions"><button type="button" class="plain" onClick={() => setReview(false)}>Go back</button><button type="button" class="main" onClick={send}>Withdraw now</button></div>
        </>
      ) : (
        <form class="stack" onSubmit={next}>
          <label>Network<select value={network} onChange={(event) => setNetwork(event.target.value)}>{data && data.networks.map((one) => <option key={one.id} value={one.id}>{one.name}</option>)}</select></label>
          <label>Address<input value={address} autocomplete="off" spellcheck={false} onInput={(event) => setAddress(event.target.value)} /></label>
          <label>Amount<input inputMode="decimal" value={size} autocomplete="off" onInput={(event) => setSize(event.target.value)} /></label>
          <p>You hold {amount(Number(row.free), 6)} {row.asset}.</p>
          {problem && <p class="failure" role="alert">{problem}</p>}
          <button class="main" disabled={!way}>Continue</button>
        </form>
      )}
    </Dialog>
  );
}

function Keys() {
  const { data } = useLoad(() => get('/account/api-keys', null, { signed: true }), []);
  return (
    <section class="panel">
      <h2>API keys</h2>
      <ul>{data && data.keys.map((key) => <li key={key.id}>{key.label} <small>{key.scope.join(' and ')}</small></li>)}</ul>
    </section>
  );
}

export default function Wallet() {
  const session = useSession();
  const { data, error, again } = useLoad(() => (session ? get('/account/balances', null, { signed: true }) : null), [session]);
  const [hide, setHide] = useState(false);
  const [away, setAway] = useState(null);
  const [done, setDone] = useState('');
  useEffect(() => { if (!session) go('/login?next=/wallet', true); }, [session]);
  const rows = data ? data.balances.filter((row) => !hide || Number(row.value) >= 1) : [];
  return (
    <main class="page">
      <h1>Wallet</h1>
      <section class="panel worth">
        <p>Everything you hold</p>
        <strong>{data ? usd(Number(data.total)) : ' '}</strong>
        <label class="tick"><input type="checkbox" checked={hide} onChange={(event) => setHide(event.target.checked)} /> Hide amounts below $1</label>
      </section>
      {done && <p class="success" role="status">{done}</p>}
      {error && <Failure error={error} again={again} />}
      <section class="panel">
        <table class="grid">
          <thead><tr><th>Coin</th><th>Available</th><th>In orders</th><th>Value</th><th /></tr></thead>
          <tbody>
            {!data && !error && <Rows count={6} columns={5} />}
            {rows.map((row) => (
              <tr key={row.asset}>
                <td><span class="cell"><Coin code={row.asset} /><b>{row.name}</b> <small>{row.asset}</small></span></td>
                <td>{amount(Number(row.free), 6)}</td>
                <td>{amount(Number(row.locked), 6)}</td>
                <td>{usd(Number(row.value))}</td>
                <td class="acts">
                  {row.asset !== 'USD' && <><a class="plain" href={`/trade/${row.asset}-USD`}>Trade</a><button type="button" class="plain" onClick={() => { setDone(''); setAway(row); }}>Withdraw</button></>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      {boot.flags.keys && <Keys />}
      {away && <Withdraw row={away} onClose={() => setAway(null)} onDone={() => { setAway(null); setDone(`Your ${away.name} is on its way.`); again(); }} />}
    </main>
  );
}
