import { useEffect, useState } from 'preact/hooks';
import { get } from '../lib/client.js';
import { useLoad, useStill } from '../lib/hooks.js';
import { amount, usd } from '../lib/format.js';

export default function Convert() {
  const { data } = useLoad(() => get('/markets'), []);
  const [from, setFrom] = useState('ALD');
  const [to, setTo] = useState('EMB');
  const [size, setSize] = useState('');
  const [quote, setQuote] = useState(null);
  const [problem, setProblem] = useState('');
  const still = useStill(`${from}|${to}|${size.trim()}`, 350);
  useEffect(() => {
    const [source, target, sum] = still.split('|');
    setQuote(null);
    setProblem('');
    if (!sum) return undefined;
    if (!(Number(sum) > 0)) { setProblem('Enter an amount above zero.'); return undefined; }
    if (source === target) { setProblem('Pick two different coins.'); return undefined; }
    const stop = new AbortController();
    get('/convert/quote', { from: source, to: target, amount: sum }, { signal: stop.signal })
      .then(setQuote, (error) => error.name !== 'AbortError' && setProblem(error.message));
    return () => stop.abort();
  }, [still]);
  const coins = (data ? data.markets : []).map((row) => <option key={row.base} value={row.base}>{row.name} ({row.base})</option>);
  return (
    <main class="page narrow">
      <h1>Convert</h1>
      <p class="lead">One price for the whole amount. No order book and no surprise.</p>
      <form class="panel swap" onSubmit={(event) => event.preventDefault()}>
        <div class="leg">
          <label for="size">You give</label>
          <input id="size" inputMode="decimal" placeholder="0" autocomplete="off" value={size} onInput={(event) => setSize(event.target.value)} />
          <select aria-label="Coin you give" value={from} onChange={(event) => setFrom(event.target.value)}>{coins}</select>
        </div>
        <button type="button" class="flip" aria-label="Swap the two coins" onClick={() => { setFrom(to); setTo(from); }}>
          <svg viewBox="0 0 20 20" width="18" height="18"><path d="M6 3v13M6 16l-3-3M6 16l3-3M14 17V4M14 4l-3 3M14 4l3 3" fill="none" stroke="currentColor" stroke-width="1.7" /></svg>
        </button>
        <div class="leg">
          <span class="label">You get</span>
          <output>{quote ? amount(Number(quote.receive), 6) : '0'}</output>
          <select aria-label="Coin you get" value={to} onChange={(event) => setTo(event.target.value)}>{coins}</select>
        </div>
        {problem && <p class="failure" role="alert">{problem}</p>}
        <dl>
          <div><dt>Rate</dt><dd>{quote ? `1 ${quote.from} = ${amount(Number(quote.rate), 6)} ${quote.to}` : 'Enter an amount'}</dd></div>
          <div><dt>Fee</dt><dd>{quote ? usd(Number(quote.fee)) : usd(0)}</dd></div>
          <div><dt>Price holds for</dt><dd>{quote ? `${quote.holdsSeconds} seconds` : '30 seconds'}</dd></div>
        </dl>
        <a class="main" href={`/trade/${to}-USD`}>Open the {to} market</a>
      </form>
    </main>
  );
}
