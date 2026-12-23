import { useState } from 'preact/hooks';
import { getOrders } from '../services/orders.js';
import { enabled } from '../lib/runtime.js';
import { clock, day, listing, money } from '../lib/format.js';
import { lazy } from '../lib/lazy.jsx';
import { usePages, useTitle } from '../lib/hooks.js';
import { go } from '../lib/router.js';
import { again } from '../state/basket.js';
import { Ghosts, Trouble } from '../components/bits.jsx';
import { Food } from '../components/food.jsx';
import { Bike } from '../components/icons.jsx';
import { Members } from '../components/members.jsx';

const Rate = lazy(() => import('../components/rate-courier.jsx'));
const names = { confirmed: 'Confirmed', cooking: 'In the kitchen', on_the_way: 'On its way', delivered: 'Delivered' };

function Order({ order }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const live = order.status !== 'delivered';
  const repeat = async () => {
    setBusy(true);
    try {
      await again(order.id);
      go('/checkout');
    } catch (refusal) {
      setError(refusal);
      setBusy(false);
    }
  };
  return (
    <li class={live ? 'order live' : 'order'}>
      <div class="picture"><Food art={order.place.art} tone={order.place.tone} /></div>
      <div>
        <h2><a href={`/place/${order.place.slug}`}>{order.place.name}</a> <span class={live ? 'badge live' : 'badge'}>{live && <Bike size={16} />}{names[order.status]}</span></h2>
        <p class="when">{day(order.at)} at {clock(order.at)}</p>
        <ul>{listing(order.lines).map((text) => <li key={text}>{text}</li>)}</ul>
        {enabled('courierRating') && !live && <Rate order={order.id} />}
        {error && <Trouble error={error} />}
      </div>
      <div class="sum">
        <b>{money(order.total)}</b>
        {live ? <a class="main" href={`/track/${order.id}`}>Follow the bike</a> : <button type="button" class="second" disabled={busy} onClick={repeat}>Order again</button>}
      </div>
    </li>
  );
}

function List() {
  const list = usePages(getOrders, 'orders', []);
  return (
    <main class="page narrow">
      <h1>Your orders</h1>
      {list.error && <Trouble error={list.error} retry={list.retry} />}
      <ul class="orders">
        {list.rows.map((order) => <Order key={order.id} order={order} />)}
        {list.busy && !list.rows.length && <Ghosts count={4} kind="order" />}
      </ul>
      {list.next && <button type="button" class="second" disabled={list.busy} onClick={list.more}>Show older orders</button>}
    </main>
  );
}

export default function Orders() {
  useTitle('Your orders');
  return <Members>{() => <List />}</Members>;
}
