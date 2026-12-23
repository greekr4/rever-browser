import { useEffect, useRef, useState } from 'preact/hooks';
import { getAddresses, getSlots, placeOrder } from '../services/orders.js';
import { clock, minutes, money } from '../lib/format.js';
import { useRequest, useTitle } from '../lib/hooks.js';
import { go } from '../lib/router.js';
import { address, session } from '../state/session.js';
import { basket, basketReady, forgetBasket } from '../state/basket.js';
import { Basket } from '../components/basket.jsx';
import { Trouble } from '../components/bits.jsx';

const freshKey = () => `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;

function Radio({ name, value, chosen, onChoose, children }) {
  return <label class="choice boxed"><input type="radio" name={name} checked={value === chosen} onChange={() => onChoose(value)} /><span>{children}</span></label>;
}

function Form({ now, customer }) {
  const to = address.get();
  const saved = useRequest(getAddresses, []);
  const times = useRequest(() => getSlots(now.id), [now.id]);
  const [where, setWhere] = useState(to ? 'other' : 'home');
  const [line, setLine] = useState(to ? to.line : '');
  const [hint, setHint] = useState('');
  const [phone, setPhone] = useState(customer.phone);
  const [slot, setSlot] = useState('now');
  const [payment, setPayment] = useState(customer.payments[0].id);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  // One key for one checkout: a second click or a retry never pays twice.
  const key = useRef(freshKey());
  const rows = (saved.data && saved.data.addresses) || [];
  const home = rows.find((row) => row.id === where);

  useEffect(() => {
    const same = to && rows.find((row) => row.line === to.line);
    if (same) setWhere(same.id);
  }, [saved.data]);

  const pay = async (event) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const order = await placeOrder({
        basket: now.id, address: home ? home.line : line, hint: hint || (home && home.hint) || undefined, phone, slot, payment,
      }, key.current);
      forgetBasket();
      go(`/track/${order.id}`, { replace: true });
    } catch (refusal) {
      if (refusal.code === 'unknown_basket') forgetBasket();
      setError(refusal);
      setBusy(false);
    }
  };
  return (
    <form class="checkout" onSubmit={pay}>
      <fieldset>
        <legend>Where to</legend>
        {rows.map((row) => <Radio key={row.id} name="where" value={row.id} chosen={where} onChoose={setWhere}><b>{row.label}</b>{row.line}</Radio>)}
        <Radio name="where" value="other" chosen={where} onChoose={setWhere}><b>Another address</b>{to && where === 'other' ? to.areaName : 'We ride anywhere in town'}</Radio>
        {where === 'other' && <label class="stacked">Street and house number<input required value={line} onInput={(event) => setLine(event.target.value)} /></label>}
        <div class="pair">
          <label class="stacked">Note for the rider<input value={hint} maxLength={120} placeholder={(home && home.hint) || 'Third door on the left'} onInput={(event) => setHint(event.target.value)} /></label>
          <label class="stacked">Phone<input type="tel" required value={phone} onInput={(event) => setPhone(event.target.value)} /></label>
        </div>
      </fieldset>
      <fieldset>
        <legend>When</legend>
        <div class="slots">
          {times.data ? times.data.slots.map((one) => (
            <label key={one.id} class={one.id === 'now' ? 'slot first' : 'slot'}><input type="radio" name="slot" checked={slot === one.id} onChange={() => setSlot(one.id)} /><span>{one.id === 'now' ? <><b>As soon as we can</b> {minutes(now.place.minutes)}</> : `${clock(one.from)} to ${clock(one.to)}`}</span></label>
          )) : times.error ? <Trouble error={times.error} retry={times.retry} /> : <div class="ghost lines" aria-hidden="true" />}
        </div>
      </fieldset>
      <fieldset>
        <legend>How to pay</legend>
        {customer.payments.map((one) => <Radio key={one.id} name="payment" value={one.id} chosen={payment} onChoose={setPayment}><b>{one.name}</b>{one.id === 'card' ? 'We charge it when the kitchen says yes' : 'Please have the right amount ready'}</Radio>)}
      </fieldset>
      {error && <Trouble error={error} />}
      <button class="main" disabled={busy || now.missing > 0}>{payment === 'card' ? 'Pay' : 'Order for'} {money(now.total)}</button>
      {now.missing > 0 && <p class="missing">Add {money(now.missing)} more to order from {now.place.name}.</p>}
    </form>
  );
}

export default function Checkout() {
  useTitle('Checkout');
  const who = session.use();
  const now = basket.use();
  const ready = useRequest(() => basketReady().then(() => true), []);
  if (!ready.data) return <main class="page" aria-busy="true" />;
  if (!now || !now.lines.length) {
    return <main class="page lost"><h1>Nothing to pay for yet</h1><p>Your basket is empty. Pick something good first.</p><a class="main" href={address.get() ? `/area/${address.get().area}` : '/'}>Find food</a></main>;
  }
  return (
    <main class="page with-basket">
      <div>
        <h1>Almost at the table</h1>
        {who ? <Form key={now.id} now={now} customer={who.customer} /> : (
          <section class="card gate"><h2>Who is it for?</h2><p>Log in to finish your order. Your basket stays as it is.</p><a class="main" href="/login?next=/checkout">Log in</a></section>
        )}
      </div>
      <aside class="basket-column shown"><Basket checkout={false} /></aside>
    </main>
  );
}
