import { useEffect, useState } from 'preact/hooks';
import { get, post } from '../lib/client.js';
import { useSession, useStill } from '../lib/hooks.js';
import { amount, price, usd } from '../lib/format.js';
import { Dialog } from './bits.jsx';

const number = (text) => Number(String(text).replace(',', '.'));

export default function Ticket({ market, wanted, onPlaced }) {
  const session = useSession();
  const [side, setSide] = useState('buy');
  const [type, setType] = useState('limit');
  const [at, setAt] = useState('');
  const [size, setSize] = useState('');
  const [held, setHeld] = useState(null);
  const [check, setCheck] = useState(null);
  const [problem, setProblem] = useState('');
  const [review, setReview] = useState(false);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState('');

  useEffect(() => { setAt(String(market.last)); setSize(''); setCheck(null); setDone(''); }, [market.symbol]);
  useEffect(() => { if (wanted) { setType('limit'); setAt(String(wanted.price)); } }, [wanted]);
  useEffect(() => {
    if (!session) { setHeld(null); return; }
    get('/account/balances', null, { signed: true }).then(({ balances }) => setHeld(balances), () => {});
  }, [session, done]);

  const free = (code) => Number(((held || []).find((row) => row.asset === code) || { free: 0 }).free);
  const form = JSON.stringify({ symbol: market.symbol, side, type, quantity: size.trim(), price: type === 'limit' ? at.trim() : undefined });
  const still = useStill(form, 450);
  useEffect(() => {
    const order = JSON.parse(still);
    setCheck(null);
    if (!order.quantity) { setProblem(''); return undefined; }
    // What the form can tell on its own does not go to the server.
    if (!(number(order.quantity) > 0)) { setProblem('Enter an amount above zero.'); return undefined; }
    if (order.type === 'limit' && !(number(order.price) > 0)) { setProblem('Enter a price above zero.'); return undefined; }
    setProblem('');
    const stop = new AbortController();
    post('/orders/preview', order, { signal: stop.signal }).then(setCheck, (error) => error.name !== 'AbortError' && setProblem(error.message));
    return () => stop.abort();
  }, [still]);

  const short = session && held && check && (side === 'buy' ? Number(check.total) > free('USD') : number(size) > free(market.base));
  const ready = session && check && still === form && !problem && !short;

  async function place() {
    setBusy(true);
    try {
      const order = await post('/orders', JSON.parse(form), { signed: true });
      setDone(order.status === 'filled' ? 'Your order was filled.' : 'Your order is open.');
      setSize('');
      onPlaced();
    } catch (error) {
      setProblem(error.message);
    }
    setBusy(false);
    setReview(false);
  }
  const share = (part) => {
    const each = type === 'limit' ? number(at) : market.last;
    const most = side === 'buy' ? (free('USD') / each) * 0.998 : free(market.base);
    setSize(String(Math.floor(most * part * 10000) / 10000));
  };
  return (
    <section class="panel ticket" aria-label="Place an order">
      <div class="sides">
        <button type="button" class="buy" aria-pressed={side === 'buy'} onClick={() => setSide('buy')}>Buy</button>
        <button type="button" class="sell" aria-pressed={side === 'sell'} onClick={() => setSide('sell')}>Sell</button>
      </div>
      <form onSubmit={(event) => { event.preventDefault(); if (ready) setReview(true); }}>
        <div class="tabs small">
          <button type="button" aria-pressed={type === 'limit'} onClick={() => setType('limit')}>Limit</button>
          <button type="button" aria-pressed={type === 'market'} onClick={() => setType('market')}>Market</button>
        </div>
        {type === 'limit' ? (
          <label class="field"><span>Price</span><input inputMode="decimal" value={at} onInput={(event) => setAt(event.target.value)} autocomplete="off" /><em>USD</em></label>
        ) : (
          <p class="field fixed"><span>Price</span><b>Best available</b></p>
        )}
        <label class="field"><span>Amount</span><input inputMode="decimal" value={size} placeholder="0" onInput={(event) => setSize(event.target.value)} autocomplete="off" /><em>{market.base}</em></label>
        <div class="parts" role="group" aria-label="Share of your balance">
          {[25, 50, 75, 100].map((part) => <button type="button" key={part} disabled={!held} onClick={() => share(part / 100)}>{part}%</button>)}
        </div>
        <dl>
          <div><dt>Available</dt><dd>{held ? (side === 'buy' ? usd(free('USD')) : `${amount(free(market.base))} ${market.base}`) : 'Log in to see'}</dd></div>
          <div><dt>Order value</dt><dd>{check ? usd(Number(check.value)) : usd(0)}</dd></div>
          <div><dt>Fee ({check ? check.feeRate : market.fee}%)</dt><dd>{check ? usd(Number(check.fee)) : usd(0)}</dd></div>
          <div class="sum"><dt>Total</dt><dd>{check ? usd(Number(check.total)) : usd(0)}</dd></div>
        </dl>
        {problem && <p class="failure" role="alert">{problem}</p>}
        {short && <p class="failure" role="alert">That is more than you hold.</p>}
        {check && check.warnings.map((text) => <p class="notice" key={text}>{text}</p>)}
        {done && !size && <p class="success" role="status">{done}</p>}
        {session ? (
          <button class={`main ${side}`} disabled={!ready}>{side === 'buy' ? 'Buy' : 'Sell'} {market.base}</button>
        ) : (
          <a class="main" href={`/login?next=/trade/${market.symbol}`}>Log in to trade</a>
        )}
      </form>
      {review && (
        <Dialog title="Review your order" onClose={() => setReview(false)}>
          <dl class="sheet">
            <div><dt>Order</dt><dd>{side === 'buy' ? 'Buy' : 'Sell'} {size} {market.base}</dd></div>
            <div><dt>Type</dt><dd>{type === 'limit' ? `Limit at ${price(number(at))} USD` : 'Market'}</dd></div>
            <div><dt>Fee</dt><dd>{usd(Number(check.fee))}</dd></div>
            <div class="sum"><dt>Total</dt><dd>{usd(Number(check.total))}</dd></div>
          </dl>
          <div class="actions">
            <button type="button" class="plain" onClick={() => setReview(false)}>Go back</button>
            <button type="button" class={`main ${side}`} disabled={busy} onClick={place}>Place order</button>
          </div>
        </Dialog>
      )}
    </section>
  );
}
