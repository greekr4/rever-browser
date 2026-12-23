import { useEffect, useState } from 'preact/hooks';
import { enabled } from '../lib/runtime.js';
import { minutes, money } from '../lib/format.js';
import { useFocus } from '../lib/hooks.js';
import { lazy } from '../lib/lazy.jsx';
import { basket, change, redeem } from '../state/basket.js';
import { Food } from './food.jsx';
import { Stepper, Trouble } from './bits.jsx';

const Group = lazy(() => import('./group-dialog.jsx'));

function VoucherForm({ onDone }) {
  const [code, setCode] = useState('');
  const [error, setError] = useState(null);
  const field = useFocus();
  const send = async (event) => {
    event.preventDefault();
    try {
      await redeem(code.trim());
      onDone();
    } catch (problem) {
      setError(problem);
    }
  };
  return (
    <form class="voucher" onSubmit={send}>
      <input aria-label="Voucher code" placeholder="Voucher code" autocomplete="off" value={code} onInput={(event) => setCode(event.target.value)} ref={field} />
      <button class="second" disabled={!code.trim()}>Apply</button>
      {error && <Trouble error={error} />}
    </form>
  );
}

function Voucher() {
  const [open, setOpen] = useState(false);
  if (open) return <VoucherForm onDone={() => setOpen(false)} />;
  return <button type="button" class="link" onClick={() => setOpen(true)}>Add a voucher code</button>;
}

export function Sums({ now }) {
  const row = (name, value, kind) => <div class={kind}><dt>{name}</dt><dd>{value}</dd></div>;
  return (
    <dl class="sums">
      {row('Food', money(now.food))}
      {row('Delivery', now.delivery ? money(now.delivery) : 'Free')}
      {row('Service fee', money(now.service))}
      {now.discount > 0 && row(now.voucher.code, `−${money(now.discount)}`, 'good')}
      {row('Total', money(now.total), 'total')}
    </dl>
  );
}

/** The dishes somebody picked so far. The order service counts them up after each change. */
export function Basket({ checkout = true }) {
  const now = basket.use();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [group, setGroup] = useState(false);
  const id = now && now.id;
  useEffect(() => { if (id) setError(null); }, [id]);
  const turn = async (line, quantity) => {
    setBusy(true);
    setError(null);
    try {
      await change(line.id, quantity);
    } catch (problem) {
      setError(problem);
    }
    setBusy(false);
  };
  if (!now || !now.lines.length) {
    return (
      <div class="basket empty">
        <div class="picture"><Food art="burrito" bare /></div>
        <h2>Your basket is hungry</h2>
        <p>Pick a dish and it lands here.</p>
        {error && <Trouble error={error} />}
      </div>
    );
  }
  return (
    <div class="basket">
      <h2>Your basket</h2>
      <p class="from"><a href={`/place/${now.place.slug}`}>{now.place.name}</a> <span>{minutes(now.place.minutes)}</span></p>
      <ul>
        {now.lines.map((line) => (
          <li key={line.id}>
            <div><b>{line.name}</b><span>{money(line.total)}</span></div>
            <p>{line.choices.join(' and ')}{line.note && <em>{line.note}</em>}</p>
            <Stepper name={line.name} value={line.quantity} disabled={busy} onChange={(quantity) => turn(line, quantity)} />
          </li>
        ))}
      </ul>
      {error && <Trouble error={error} />}
      {now.voucher ? <p class="applied"><b>{now.voucher.code}</b> {now.voucher.text}</p> : enabled('vouchers') && <Voucher />}
      {enabled('groupOrders') && <button type="button" class="link" onClick={() => setGroup(true)}>Order with friends</button>}
      {group && <Group basket={now} onClose={() => setGroup(false)} />}
      <Sums now={now} />
      {checkout && (now.missing
        ? <p class="missing">Add {money(now.missing)} more to order from {now.place.name}.</p>
        : <a class="main" href="/checkout">Go to checkout</a>)}
    </div>
  );
}
